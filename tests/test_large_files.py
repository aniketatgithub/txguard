"""Large/sparse files are streamed or capped, never loaded whole.

Regression coverage for the recorder hole where _snapshot_file
read the entire file before applying the 2 MB oversize check:
a 400 MB sparse file added ~382 MB of RSS, and a multi-GB one
would OOM the hook (which fails open, journaling nothing). The
same unbounded reads sat in state_hash, Guard after-images and
rollback current-state, the git backend restore/diff, and the
hardlink sibling check.
"""

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from txguard import GitJournal, Guard, Tool, register_builtins
from txguard.core import MEMORY_SNAPSHOT_MAX_BYTES
from txguard.journal import Journal, hash_file, read_capped, scan_file

GIT = shutil.which("git")
SPARSE = MEMORY_SNAPSHOT_MAX_BYTES + 1_000_000


def make_sparse(path: Path, size: int) -> None:
    with path.open("wb") as fh:
        fh.truncate(size)


def zeros_hash(size: int) -> str:
    h = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = min(remaining, 1_048_576)
        h.update(b"\x00" * chunk)
        remaining -= chunk
    return h.hexdigest()


class StreamingHelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_file_drops_bytes_past_cap_keeps_hash(self):
        p = self.root / "big.bin"
        make_sparse(p, 5_000_000)
        digest, size, data = scan_file(p, 2_000_000)
        self.assertEqual(size, 5_000_000)
        self.assertIsNone(data)
        self.assertEqual(digest, zeros_hash(5_000_000))
        self.assertEqual(hash_file(p), digest)
        self.assertIsNone(read_capped(p, 2_000_000))

    def test_journal_snapshot_oversize_sparse(self):
        ws = self.root / "ws"
        ws.mkdir()
        p = ws / "big.bin"
        make_sparse(p, 64_000_000)
        journal = Journal(self.root / "journal")
        snap = journal._snapshot_file(p)
        self.assertTrue(snap["oversize"])
        self.assertIsNone(snap["blob"])
        self.assertEqual(snap["hash"], zeros_hash(64_000_000))
        state, truncated = journal._manifest(ws)
        self.assertFalse(truncated)
        self.assertTrue(state[str(p)]["oversize"])


class GuardLargeFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        (self.root / "small.txt").write_text("small\n")
        self.guard = register_builtins(Guard(self.root))

        def truncate(path: str, size: int) -> str:
            self.guard._snapshot_file(path)
            make_sparse(self.root / path, size)
            return "truncated"

        self.guard.register(Tool(
            "truncate", "Resize a file.", truncate, mutating=True))

    def tearDown(self):
        self.tmp.cleanup()

    def test_state_hash_sparse_stable_and_size_sensitive(self):
        make_sparse(self.root / "big.bin", SPARSE)
        before = self.guard.state_hash()
        self.assertEqual(self.guard.state_hash(), before)
        make_sparse(self.root / "big.bin", SPARSE + 1)
        self.assertNotEqual(self.guard.state_hash(), before)

    def test_prior_over_cap_named_not_undoable(self):
        make_sparse(self.root / "big.bin", SPARSE)
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="big.bin")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(
            any("memory-backend snapshot cap" in c
                for c in report.conflicts), report.conflicts)
        self.assertFalse((self.root / "big.bin").exists())

    def test_created_sparse_file_rolls_back_clean(self):
        with self.guard.transaction() as tx:
            tx.call("truncate", path="created.bin", size=SPARSE)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertFalse((self.root / "created.bin").exists())

    def test_small_prior_restored_over_sparse_after_image(self):
        with self.guard.transaction() as tx:
            tx.call("truncate", path="small.txt", size=SPARSE)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((self.root / "small.txt").read_text(), "small\n")

    def test_concurrent_sparse_edit_preserved(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="small.txt", content="agent\n")
        make_sparse(self.root / "small.txt", SPARSE)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            (self.root / "small.txt").stat().st_size, SPARSE)


@unittest.skipUnless(GIT, "git not installed")
class GitLargeFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
                   HOME=str(self.root))
        subprocess.run(["git", "-C", str(self.root), "init", "-q"],
                       check=True, env=env)
        self.guard = register_builtins(
            Guard(self.root, file_journal="git"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_sparse_prior_restores_via_git_backend(self):
        p = self.root / "big.bin"
        make_sparse(p, SPARSE)
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="big.bin")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(p.stat().st_size, SPARSE)
        self.assertEqual(hash_file(p), zeros_hash(SPARSE))

    def test_diff_omitted_for_large_file(self):
        p = self.root / "big.bin"
        make_sparse(p, 3_000_000)
        journal = GitJournal(self.root)
        snap = journal.snapshot(p)
        self.assertEqual(journal.sha256_of(snap), zeros_hash(3_000_000))
        self.assertEqual(journal.diff("big.bin", snap, p), "")
        make_sparse(p, 3_000_001)
        self.assertIn("diff omitted",
                      journal.diff("big.bin", snap, p))


if __name__ == "__main__":
    unittest.main()
