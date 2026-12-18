"""GitJournal backend: blob snapshots, same rollback contract."""

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from txguard import GitJournal, Guard, register_builtins

GIT = shutil.which("git")


def git(root: Path, *args: str) -> str:
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=str(root))
    result = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, env=env
    )
    assert result.returncode == 0, result.stderr.decode()
    return result.stdout.decode().strip()


@unittest.skipUnless(GIT, "git not installed")
class GitJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        git(self.root, "init", "-q")
        git(self.root, "config", "user.email", "t@example.com")
        git(self.root, "config", "user.name", "Test")
        (self.root / "tracked.txt").write_text("original\n")
        (self.root / "gone.txt").write_text("delete me\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "init")
        (self.root / "untracked.txt").write_text("untracked original\n")
        self.guard = Guard(self.root, file_journal="git")
        register_builtins(self.guard)

    def tearDown(self):
        self.tmp.cleanup()

    def test_edit_create_delete_rollback_hash_match(self):
        head_before = git(self.root, "rev-parse", "HEAD")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="tracked.txt", content="agent edit\n")
            tx.call("fs_write", path="untracked.txt", content="agent edit\n")
            tx.call("fs_write", path="created.txt", content="new file\n")
            tx.call("fs_delete", path="gone.txt")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual((self.root / "tracked.txt").read_text(), "original\n")
        self.assertEqual(
            (self.root / "untracked.txt").read_text(), "untracked original\n"
        )
        self.assertFalse((self.root / "created.txt").exists())
        self.assertEqual((self.root / "gone.txt").read_text(), "delete me\n")
        # History and index untouched by snapshot/rollback.
        self.assertEqual(git(self.root, "rev-parse", "HEAD"), head_before)
        self.assertEqual(git(self.root, "status", "--porcelain"),
                         "?? untracked.txt")

    def test_concurrent_edit_preserved_then_force(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="tracked.txt", content="agent\n")
        (self.root / "tracked.txt").write_text("human concurrent\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any("concurrent edit preserved" in c
                            for c in report.conflicts))
        self.assertEqual((self.root / "tracked.txt").read_text(),
                         "human concurrent\n")

    def test_staged_index_untouched(self):
        (self.root / "tracked.txt").write_text("staged version\n")
        git(self.root, "add", "tracked.txt")
        index_before = git(self.root, "ls-files", "-s")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="tracked.txt", content="agent\n")
        tx.rollback()
        self.assertEqual(git(self.root, "ls-files", "-s"), index_before)
        self.assertEqual((self.root / "tracked.txt").read_text(),
                         "staged version\n")

    def test_executable_bit_restored(self):
        script = self.root / "run.sh"
        script.write_text("#!/bin/sh\necho hi\n")
        script.chmod(0o755)
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="run.sh", content="#!/bin/sh\necho bye\n")
            script.chmod(0o644)
        tx.rollback()
        self.assertEqual(script.read_text(), "#!/bin/sh\necho hi\n")
        if os.name == "posix":
            self.assertTrue(script.stat().st_mode & stat.S_IXUSR)

    def test_snapshot_dedupes_committed_blob(self):
        journal = GitJournal(self.root)
        snap = journal.snapshot(self.root / "tracked.txt")
        committed = git(self.root, "rev-parse", "HEAD:tracked.txt")
        self.assertEqual(snap.oid, committed)
        self.assertTrue(journal.matches(self.root / "tracked.txt", snap))
        diff = journal.diff("tracked.txt", snap, self.root / "gone.txt")
        self.assertIn("-original", diff)
        self.assertIn("+delete me", diff)

    def test_unborn_branch_repo(self):
        fresh = Path(self.tmp.name) / "fresh"
        fresh.mkdir()
        git(fresh, "init", "-q")
        (fresh / "a.txt").write_text("one\n")
        guard = Guard(fresh, file_journal="git")
        register_builtins(guard)
        self.assertIsNone(guard.file_journal.head_at_open)
        with guard.transaction() as tx:
            tx.call("fs_write", path="a.txt", content="two\n")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((fresh / "a.txt").read_text(), "one\n")

    def test_snapshot_exact_bytes_under_autocrlf(self):
        # Regression: hash-object without --no-filters applies the
        # clean filter, so under core.autocrlf=true (Windows Git
        # default) a CRLF file snapshotted as LF and rollback
        # restored different bytes than the original.
        git(self.root, "config", "core.autocrlf", "true")
        crlf = self.root / "crlf.txt"
        crlf.write_bytes(b"line one\r\nline two\r\n")
        journal = GitJournal(self.root)
        snap = journal.snapshot(crlf)
        self.assertEqual(journal.read(snap), b"line one\r\nline two\r\n")
        self.assertTrue(journal.matches(crlf, snap))
        crlf.write_bytes(b"agent\r\n")
        journal.restore(crlf, snap)
        self.assertEqual(crlf.read_bytes(), b"line one\r\nline two\r\n")


    @unittest.skipUnless(os.name == "posix", "permission modes are POSIX state")
    def test_full_mode_restored_not_just_exec_bit(self):
        cfg = self.root / "cfg.txt"
        cfg.write_text("c\n")
        cfg.chmod(0o640)
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="cfg.txt", content="agent\n")
            cfg.chmod(0o777)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o640)

    def test_non_repo_and_unknown_backend_rejected(self):
        plain = Path(self.tmp.name) / "plain"
        plain.mkdir()
        with self.assertRaises(ValueError):
            Guard(plain, file_journal="git")
        with self.assertRaises(ValueError):
            Guard(plain, file_journal="bogus")


if __name__ == "__main__":
    unittest.main()
