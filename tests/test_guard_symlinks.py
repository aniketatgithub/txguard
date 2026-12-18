"""Guard transactions treat a symlink as its own state.

Regression coverage for the hole where state_hash followed links:
retargeting a link to a same-content file and planting a dangling
link were hash-invisible, an outside target's edit polluted the
workspace hash, and fs_delete deleted the target instead of the link.
The hook journal already recorded links this way; the Guard
transaction and the git backend now match it.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from txguard import Guard, register_builtins

GIT = shutil.which("git")


@unittest.skipUnless(hasattr(os, "symlink"), "symlinks unsupported")
class GuardSymlinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        (self.root / "a.txt").write_text("same")
        (self.root / "b.txt").write_text("same")
        self.link = self.root / "link"
        self.link.symlink_to("a.txt")
        self.guard = register_builtins(Guard(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def test_retarget_to_same_content_changes_hash(self):
        before = self.guard.state_hash()
        self.link.unlink()
        self.link.symlink_to("b.txt")
        self.assertNotEqual(self.guard.state_hash(), before)

    def test_dangling_link_is_visible_and_outside_target_is_not(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("v1")
        self.link.unlink()
        self.link.symlink_to(outside)
        before = self.guard.state_hash()
        outside.write_text("v2 changed outside the workspace")
        self.assertEqual(self.guard.state_hash(), before)
        self.link.unlink()
        self.assertNotEqual(self.guard.state_hash(), before)

    def test_fs_delete_removes_link_not_target_and_rollback_restores(self):
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="link")
        self.assertFalse(self.link.is_symlink())
        self.assertEqual((self.root / "a.txt").read_text(), "same")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(os.readlink(self.link), "a.txt")

    def test_write_through_link_rolls_back_target_bytes(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="link", content="changed")
        self.assertEqual((self.root / "a.txt").read_text(), "changed")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((self.root / "a.txt").read_text(), "same")
        self.assertEqual(os.readlink(self.link), "a.txt")

    def test_write_through_dangling_link_rollback_removes_created_target(self):
        self.link.unlink()
        self.link.symlink_to("new.txt")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="link", content="created")
        self.assertEqual((self.root / "new.txt").read_text(), "created")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertFalse((self.root / "new.txt").exists())
        self.assertEqual(os.readlink(self.link), "new.txt")

    def test_concurrent_retarget_is_preserved(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="link", content="agent")
        self.link.unlink()
        self.link.symlink_to("b.txt")
        report = tx.rollback()
        self.assertTrue(report.conflicts)
        self.assertEqual(os.readlink(self.link), "b.txt")
        self.assertEqual((self.root / "a.txt").read_text(), "same")

    def test_untouched_link_replaced_by_file_is_concurrent(self):
        with self.guard.transaction() as tx:
            self.link.unlink()
            self.link.write_text("planted")
        report = tx.rollback()
        self.assertTrue(
            any("link" in c for c in report.conflicts), report.conflicts)


@unittest.skipUnless(GIT and hasattr(os, "symlink"), "git/symlinks unavailable")
class GitBackendSymlinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=str(self.root))
        subprocess.run(["git", "-C", str(self.root), "init", "-q"],
                       check=True, capture_output=True, env=env)
        (self.root / "a.txt").write_text("same")
        self.link = self.root / "link"
        self.link.symlink_to("a.txt")
        self.guard = register_builtins(Guard(self.root, file_journal="git"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_delete_link_and_write_through_roll_back(self):
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="link")
        self.assertEqual((self.root / "a.txt").read_text(), "same")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(os.readlink(self.link), "a.txt")

        with self.guard.transaction() as tx:
            tx.call("fs_write", path="link", content="changed")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((self.root / "a.txt").read_text(), "same")
        self.assertEqual(os.readlink(self.link), "a.txt")


if __name__ == "__main__":
    unittest.main()
