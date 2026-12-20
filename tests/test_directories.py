"""Directories are journaled state, not invisible scaffolding.

Regression coverage for the hole where creating, removing, or
chmod-ing an empty directory recorded zero changes in the hook
journal and hash-matched in a Guard transaction, a file swapped for
a directory could not undo, and a directory swapped for a file
undid to nothing. The workspace root itself is a directory entry
too: chmod-ing or tagging the root recorded zero changes and
hash-matched. Undo removes only empty directories: contents a
human added inside a directory the agent created are a conflict,
never a recursive delete.
"""

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from txguard import Guard, Journal, register_builtins

GIT = shutil.which("git")
POSIX = os.name == "posix"


class JournalDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.ws = base / "workspace"
        self.ws.mkdir()
        self.journal = Journal(base / "journal-home")

    def tearDown(self):
        self.tmp.cleanup()

    def bash(self, act):
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": "Bash", "tool_input": {"command": "x"}}
        self.journal.record_pre(payload)
        act()
        return self.journal.record_post(payload)

    def test_mkdir_empty_recorded_and_undone(self):
        entry = self.bash(lambda: (self.ws / "newdir").mkdir())
        self.assertEqual(len(entry["changes"]), 1)
        self.assertTrue(entry["changes"][0]["after_dir"])
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertFalse((self.ws / "newdir").exists())

    def test_rmdir_empty_recorded_and_undone(self):
        (self.ws / "keep").mkdir()
        entry = self.bash(lambda: (self.ws / "keep").rmdir())
        self.assertEqual(len(entry["changes"]), 1)
        self.assertTrue(entry["changes"][0]["before_dir"])
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertTrue((self.ws / "keep").is_dir())

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_chmod_dir_recorded_and_undone(self):
        target = self.ws / "d"
        target.mkdir()
        os.chmod(target, 0o755)
        entry = self.bash(lambda: os.chmod(target, 0o777))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)

    def test_nested_mkdir_undone_deepest_first(self):
        entry = self.bash(lambda: (self.ws / "a/b/c").mkdir(parents=True))
        self.assertEqual(len(entry["changes"]), 3)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertFalse((self.ws / "a").exists())

    def test_file_swapped_for_dir_undo_restores_file(self):
        target = self.ws / "x"
        target.write_text("hi")

        def swap():
            target.unlink()
            target.mkdir()

        entry = self.bash(swap)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertEqual(target.read_text(), "hi")

    def test_dir_swapped_for_file_undo_restores_dir(self):
        target = self.ws / "x"
        target.mkdir()

        def swap():
            target.rmdir()
            target.write_text("hi")

        entry = self.bash(swap)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertTrue(target.is_dir())

    def test_target_write_created_parents_undone(self):
        target = self.ws / "a/b/c.txt"
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": "Write",
                   "tool_input": {"file_path": str(target)}}
        self.journal.record_pre(payload)
        target.parent.mkdir(parents=True)
        target.write_text("hi")
        entry = self.journal.record_post(payload)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse((self.ws / "a").exists())

    def test_human_file_inside_created_dir_blocks_undo(self):
        entry = self.bash(lambda: (self.ws / "newdir").mkdir())
        (self.ws / "newdir" / "human.txt").write_text("mine")
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(
            (self.ws / "newdir" / "human.txt").read_text(), "mine")

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_chmod_workspace_root_recorded_and_undone(self):
        # The root is a directory entry too: chmod 777 . hands
        # every file inside to whoever the new mode admits, and a
        # root-blind manifest recorded zero changes for it.
        os.chmod(self.ws, 0o755)
        entry = self.bash(lambda: os.chmod(self.ws, 0o777))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertEqual(entry["changes"][0]["path"], str(self.ws))
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(stat.S_IMODE(self.ws.stat().st_mode), 0o755)

    def test_xattr_on_workspace_root_recorded_and_undone(self):
        if not hasattr(os, "setxattr"):
            self.skipTest("no xattrs on this platform")
        try:
            os.setxattr(self.ws, "user.tag", b"before")
        except OSError:
            self.skipTest("xattrs not supported here")
        entry = self.bash(
            lambda: os.setxattr(self.ws, "user.tag", b"evil"))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(os.getxattr(self.ws, "user.tag"), b"before")

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_human_chmod_root_after_agent_is_conflict(self):
        os.chmod(self.ws, 0o755)
        entry = self.bash(lambda: os.chmod(self.ws, 0o700))
        os.chmod(self.ws, 0o777)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(stat.S_IMODE(self.ws.stat().st_mode), 0o777)

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_targets_mode_journals_workspace_root(self):
        os.chmod(self.ws, 0o755)
        target = self.ws / "a.txt"
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": "Write",
                   "tool_input": {"file_path": str(target)}}
        self.journal.record_pre(payload)
        target.write_text("hi")
        os.chmod(self.ws, 0o777)
        entry = self.journal.record_post(payload)
        paths = {c["path"] for c in entry["changes"]}
        self.assertIn(str(self.ws), paths)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(stat.S_IMODE(self.ws.stat().st_mode), 0o755)
        self.assertFalse(target.exists())

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_human_chmod_after_agent_is_conflict(self):
        target = self.ws / "d"
        target.mkdir()
        os.chmod(target, 0o755)
        entry = self.bash(lambda: os.chmod(target, 0o700))
        os.chmod(target, 0o777)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o777)


class GuardDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        self.guard = register_builtins(Guard(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def test_empty_dir_changes_state_hash(self):
        before = self.guard.state_hash()
        (self.root / "empty").mkdir()
        self.assertNotEqual(self.guard.state_hash(), before)

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_dir_chmod_changes_state_hash(self):
        target = self.root / "d"
        target.mkdir()
        before = self.guard.state_hash()
        os.chmod(target, 0o777)
        self.assertNotEqual(self.guard.state_hash(), before)

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_root_chmod_changes_state_hash(self):
        os.chmod(self.root, 0o755)
        before = self.guard.state_hash()
        os.chmod(self.root, 0o777)
        self.assertNotEqual(self.guard.state_hash(), before)

    @unittest.skipUnless(POSIX, "POSIX modes only")
    def test_concurrent_root_chmod_preserved_and_reported(self):
        os.chmod(self.root, 0o755)
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            os.chmod(self.root, 0o777)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any("file ." in c for c in report.conflicts))
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o777)

    def test_fs_write_created_parents_roll_back(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="a/b/c.txt", content="hi")
        self.assertTrue((self.root / "a/b/c.txt").is_file())
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertFalse((self.root / "a").exists())

    def test_human_file_in_created_parent_blocks_that_dir(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="a/b/c.txt", content="hi")
        (self.root / "a" / "human.txt").write_text("mine")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual((self.root / "a" / "human.txt").read_text(),
                         "mine")
        self.assertFalse((self.root / "a/b").exists())

    def test_concurrent_human_mkdir_preserved_and_reported(self):
        (self.root / "seed.txt").write_text("seed")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            (self.root / "human-dir").mkdir()
        report = tx.rollback()
        self.assertTrue((self.root / "human-dir").is_dir())
        self.assertTrue(any("human-dir" in c for c in report.conflicts))

    def _fake_gitdir(self):
        gitdir = self.root / ".git"
        (gitdir / "hooks").mkdir(parents=True)
        (gitdir / "info").mkdir()
        (gitdir / "objects").mkdir()
        (gitdir / "refs" / "heads").mkdir(parents=True)
        (gitdir / "config").write_text("[core]\n\trepositoryformatversion = 0\n")
        return gitdir

    def test_git_control_surface_changes_state_hash(self):
        # The hook journal covers .git config/hooks; Guard must too,
        # or a planted hook hash-matches a rollback. Objects and
        # refs churn on ordinary git commands and stay out.
        gitdir = self._fake_gitdir()
        before = self.guard.state_hash()
        (gitdir / "objects" / "ab").mkdir()
        (gitdir / "objects" / "ab" / "cdef").write_bytes(b"blob")
        (gitdir / "refs" / "heads" / "side").write_text("0" * 40 + "\n")
        self.assertEqual(self.guard.state_hash(), before)
        hook = gitdir / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\necho planted\n")
        self.assertNotEqual(self.guard.state_hash(), before)
        hook.unlink()
        self.assertEqual(self.guard.state_hash(), before)
        config = gitdir / "config"
        st = config.stat()
        config.write_text("[core]\n\thooksPath = /tmp/elsewhere\n")
        self.assertNotEqual(self.guard.state_hash(), before)
        config.write_text("[core]\n\trepositoryformatversion = 0\n")
        os.utime(config, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.guard.state_hash(), before)

    def test_concurrent_planted_hook_preserved_and_reported(self):
        gitdir = self._fake_gitdir()
        hook = gitdir / "hooks" / "pre-commit"
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            hook.write_text("#!/bin/sh\necho human\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(".git/hooks/pre-commit" in c
                            for c in report.conflicts))
        self.assertTrue(hook.is_file())

    def test_concurrent_alternates_preserved_and_reported(self):
        # An alternates file planted mid-transaction redirects
        # object lookup; rollback must name it, not hash-match.
        gitdir = self._fake_gitdir()
        (gitdir / "objects" / "info").mkdir()
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            (gitdir / "objects" / "info" / "alternates").write_text(
                "/tmp/attacker-objects\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(".git/objects/info/alternates" in c
                            for c in report.conflicts))
        self.assertTrue(
            (gitdir / "objects" / "info" / "alternates").is_file())

    def test_concurrent_replace_ref_preserved_and_reported(self):
        # A replace ref planted mid-transaction rewrites what
        # history shows; rollback must name it, not hash-match.
        gitdir = self._fake_gitdir()
        (gitdir / "refs" / "replace").mkdir(parents=True)
        replaced = "a" * 40
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            (gitdir / "refs" / "replace" / replaced).write_text(
                "b" * 40 + "\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(".git/refs/replace/" + replaced in c
                            for c in report.conflicts))
        self.assertTrue(
            (gitdir / "refs" / "replace" / replaced).is_file())

    def test_concurrent_rerere_postimage_preserved_and_reported(self):
        # A rerere postimage planted mid-transaction decides how
        # a future conflict resolves; rollback must name it, not
        # hash-match.
        gitdir = self._fake_gitdir()
        entry_id = "c" * 40
        (gitdir / "rr-cache" / entry_id).mkdir(parents=True)
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            (gitdir / "rr-cache" / entry_id / "postimage").write_text(
                "planted resolution\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(
            ".git/rr-cache/" + entry_id + "/postimage" in c
            for c in report.conflicts))
        self.assertTrue(
            (gitdir / "rr-cache" / entry_id / "postimage").is_file())

    def test_concurrent_rebase_todo_preserved_and_reported(self):
        # A git-rebase-todo planted mid-transaction runs its exec
        # lines on the user's next rebase --continue; rollback
        # must name it, not hash-match.
        gitdir = self._fake_gitdir()
        (gitdir / "rebase-merge").mkdir()
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            (gitdir / "rebase-merge" / "git-rebase-todo").write_text(
                "exec touch /tmp/pwned\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(
            ".git/rebase-merge/git-rebase-todo" in c
            for c in report.conflicts))
        self.assertTrue(
            (gitdir / "rebase-merge" / "git-rebase-todo").is_file())

    def test_concurrent_merge_head_preserved_and_reported(self):
        # A MERGE_HEAD planted mid-transaction turns the user's
        # next commit into a merge commit with the planted
        # parent; rollback must name it, not hash-match.
        gitdir = self._fake_gitdir()
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            (gitdir / "MERGE_HEAD").write_text("b" * 40 + "\n")
            (gitdir / "ORIG_HEAD").write_text("c" * 40 + "\n")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(".git/MERGE_HEAD" in c
                            for c in report.conflicts))
        self.assertTrue(any(".git/ORIG_HEAD" in c
                            for c in report.conflicts))
        self.assertTrue((gitdir / "MERGE_HEAD").is_file())
        self.assertTrue((gitdir / "ORIG_HEAD").is_file())

    def test_git_pointer_file_changes_state_hash(self):
        pointer = self.root / ".git"
        pointer.write_text("gitdir: ../elsewhere/.git/worktrees/ws\n")
        before = self.guard.state_hash()
        pointer.write_text("gitdir: ../attacker/.git/worktrees/ws\n")
        self.assertNotEqual(self.guard.state_hash(), before)


@unittest.skipUnless(GIT, "git not available")
class GitBackendDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        subprocess.run([GIT, "init", "-q", str(self.root)], check=True)
        self.guard = register_builtins(
            Guard(self.root, file_journal="git"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_fs_write_created_parents_roll_back(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="a/b/c.txt", content="hi")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertFalse((self.root / "a").exists())

    def test_concurrent_git_config_change_preserved_and_reported(self):
        # Git-backend rollback writes blob objects under .git, which
        # must stay hash-neutral, but a config change in the same
        # window is concurrent state: preserved and named.
        config = self.root / ".git" / "config"
        original = config.read_text()
        if "filemode = true" in original:
            flipped = original.replace("filemode = true",
                                       "filemode = false")
        else:
            flipped = original.replace("filemode = false",
                                       "filemode = true")
        self.assertNotEqual(flipped, original)
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="seed.txt", content="agent")
            config.write_text(flipped)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any(".git/config" in c
                            for c in report.conflicts))
        self.assertEqual(config.read_text(), flipped)


if __name__ == "__main__":
    unittest.main()
