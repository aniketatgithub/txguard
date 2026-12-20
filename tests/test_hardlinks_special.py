"""Hardlinks and special files are journaled state, not blind spots.

Regression coverage for two false-clean undos: planting a FIFO undid
to a clean report with the FIFO still there (and deleting one was
misreported as oversize), and editing through a hardlink to a file
outside the workspace undid clean while the outside file stayed
modified and the link was silently broken. A planted hardlink also
copied the outside file's bytes into the journal blobs.
"""

import os
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from txguard import Blocked, Guard, Journal, register_builtins
from txguard.git_journal import GitJournal
from txguard.journal import special_type

GIT = shutil.which("git")
POSIX = os.name == "posix" and hasattr(os, "mkfifo") and hasattr(os, "link")


@unittest.skipUnless(POSIX, "POSIX device nodes only")
class DeviceIdentityTests(unittest.TestCase):
    def test_device_nodes_record_major_minor(self):
        # /dev/null (1:3) and /dev/zero (1:5) at the same mode are
        # different devices; a kind-only record made swapping one
        # for the other hash-identical on every surface that
        # compares the special string.
        null, zero = Path("/dev/null"), Path("/dev/zero")
        if not (null.exists() and zero.exists()
                and stat.S_ISCHR(null.lstat().st_mode)
                and stat.S_ISCHR(zero.lstat().st_mode)):
            self.skipTest("no /dev/null + /dev/zero char devices")
        for path in (null, zero):
            st = path.lstat()
            self.assertEqual(
                special_type(path),
                f"char-device:{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}")
        self.assertNotEqual(special_type(null), special_type(zero))


@unittest.skipUnless(POSIX, "POSIX hardlinks/FIFOs only")
class JournalSpecialTests(unittest.TestCase):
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

    def test_fifo_create_recorded_and_undone(self):
        entry = self.bash(lambda: os.mkfifo(self.ws / "pipe"))
        self.assertEqual(entry["changes"][0]["after_special"], "fifo")
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse(os.path.lexists(self.ws / "pipe"))

    def test_fifo_remove_undone_with_mode(self):
        pipe = self.ws / "pipe"
        os.mkfifo(pipe)
        os.chmod(pipe, 0o640)
        entry = self.bash(pipe.unlink)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertTrue(stat.S_ISFIFO(pipe.lstat().st_mode))
        self.assertEqual(stat.S_IMODE(pipe.lstat().st_mode), 0o640)

    def test_file_fifo_swaps_undo_both_ways(self):
        target = self.ws / "x"
        target.write_text("hi")

        def to_fifo():
            target.unlink()
            os.mkfifo(target)

        entry = self.bash(to_fifo)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(target.read_text(), "hi")

        def to_file():
            target.unlink()
            target.write_text("yo")

        # x is a file now; make it a FIFO first, then swap to file.
        target.unlink()
        os.mkfifo(target)
        entry = self.bash(to_file)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertTrue(stat.S_ISFIFO(target.lstat().st_mode))

    def test_socket_remove_is_explicit_conflict(self):
        sock_path = self.ws / "sock"
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(sock_path))
        sock.close()
        entry = self.bash(sock_path.unlink)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertIn("socket", report.conflicts[0])
        self.assertFalse(os.path.lexists(sock_path))


@unittest.skipUnless(POSIX, "POSIX hardlinks/FIFOs only")
class JournalHardlinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.ws = base / "workspace"
        self.ws.mkdir()
        self.journal = Journal(base / "journal-home")
        self.outside = base / "outside.txt"

    def tearDown(self):
        self.tmp.cleanup()

    def bash(self, act):
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": "Bash", "tool_input": {"command": "x"}}
        self.journal.record_pre(payload)
        act()
        return self.journal.record_post(payload)

    def blob_bytes(self):
        blobs = self.journal.blobs
        return [p.read_bytes() for p in blobs.iterdir()] \
            if blobs.exists() else []

    def test_planted_outside_hardlink_copies_no_bytes(self):
        self.outside.write_text("secret-v1")
        entry = self.bash(lambda: os.link(self.outside,
                                          self.ws / "alias.txt"))
        self.assertNotIn(b"secret-v1", self.blob_bytes())
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse((self.ws / "alias.txt").exists())
        self.assertEqual(self.outside.read_text(), "secret-v1")

    def test_edit_through_outside_hardlink_not_false_clean(self):
        self.outside.write_text("secret-v1")
        os.link(self.outside, self.ws / "alias.txt")
        target = self.ws / "alias.txt"
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": "Write",
                   "tool_input": {"file_path": str(target)}}
        self.journal.record_pre(payload)
        target.write_text("modified")
        entry = self.journal.record_post(payload)
        self.assertNotIn(b"secret-v1", self.blob_bytes())
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertIn("hardlinked", report.conflicts[0])

    def test_internal_pair_edit_undo_restores_both_same_inode(self):
        (self.ws / "a.txt").write_text("v1")
        os.link(self.ws / "a.txt", self.ws / "b.txt")
        entry = self.bash(lambda: (self.ws / "a.txt").write_text("v2"))
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual((self.ws / "a.txt").read_text(), "v1")
        self.assertEqual((self.ws / "b.txt").read_text(), "v1")
        self.assertEqual((self.ws / "a.txt").stat().st_ino,
                         (self.ws / "b.txt").stat().st_ino)

    def test_internal_pair_delete_one_undo_relinks(self):
        (self.ws / "a.txt").write_text("v1")
        os.link(self.ws / "a.txt", self.ws / "b.txt")
        entry = self.bash(lambda: (self.ws / "a.txt").unlink())
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual((self.ws / "a.txt").stat().st_ino,
                         (self.ws / "b.txt").stat().st_ino)

    def test_planted_internal_hardlink_undo_clean(self):
        (self.ws / "zzz.txt").write_text("v1")
        entry = self.bash(lambda: os.link(self.ws / "zzz.txt",
                                          self.ws / "aaa.txt"))
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse((self.ws / "aaa.txt").exists())
        self.assertEqual((self.ws / "zzz.txt").stat().st_nlink, 1)

    def test_link_added_outside_journal_is_conflict(self):
        (self.ws / "a.txt").write_text("v1")
        entry = self.bash(lambda: os.link(self.ws / "a.txt",
                                          self.outside))
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertIn("hardlink added outside", report.conflicts[0])


@unittest.skipUnless(POSIX, "POSIX hardlinks/FIFOs only")
class GuardSpecialHardlinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        self.guard = register_builtins(Guard(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def test_fifo_visible_in_hash_and_delete_rolls_back(self):
        os.mkfifo(self.root / "pipe")
        before = self.guard.state_hash()
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="pipe")
        self.assertNotEqual(self.guard.state_hash(), before)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(stat.S_ISFIFO((self.root / "pipe").lstat().st_mode))

    def test_fs_read_write_refuse_fifo(self):
        os.mkfifo(self.root / "pipe")
        with self.assertRaises(Blocked):
            self.guard.call("fs_read", path="pipe")
        with self.assertRaises(Blocked):
            self.guard.call("fs_write", path="pipe", content="x")

    def test_hardlink_delete_rollback_relinks(self):
        (self.root / "a.txt").write_text("v1")
        os.link(self.root / "a.txt", self.root / "b.txt")
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="a.txt")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((self.root / "a.txt").stat().st_ino,
                         (self.root / "b.txt").stat().st_ino)

    def test_outside_hardlink_delete_rollback_conflicts(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("v1")
        os.link(outside, self.root / "alias.txt")
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="alias.txt")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any("hardlink" in c for c in report.conflicts),
                        report.conflicts)
        self.assertEqual(outside.read_text(), "v1")

    def test_hardlink_edit_rollback_restores_both(self):
        (self.root / "a.txt").write_text("v1")
        os.link(self.root / "a.txt", self.root / "b.txt")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="a.txt", content="v2")
        self.assertEqual((self.root / "b.txt").read_text(), "v2")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((self.root / "b.txt").read_text(), "v1")
        self.assertEqual((self.root / "a.txt").stat().st_ino,
                         (self.root / "b.txt").stat().st_ino)


@unittest.skipUnless(POSIX and GIT, "POSIX + git only")
class GitSpecialHardlinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        subprocess.run([GIT, "init", "-q", str(self.root)], check=True)
        self.guard = register_builtins(
            Guard(self.root, file_journal=GitJournal(self.root)))

    def tearDown(self):
        self.tmp.cleanup()

    def test_fifo_delete_rollback_recreates(self):
        os.mkfifo(self.root / "pipe")
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="pipe")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(stat.S_ISFIFO((self.root / "pipe").lstat().st_mode))

    def test_hardlink_delete_rollback_relinks(self):
        (self.root / "a.txt").write_text("v1")
        os.link(self.root / "a.txt", self.root / "b.txt")
        with self.guard.transaction() as tx:
            tx.call("fs_delete", path="a.txt")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual((self.root / "a.txt").stat().st_ino,
                         (self.root / "b.txt").stat().st_ino)


if __name__ == "__main__":
    unittest.main()
