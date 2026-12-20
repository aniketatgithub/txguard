"""mtime, recorded xattrs, ownership, and inode flags are state.

A touch-only edit (mtime reset to hide a change, build-cache
poisoning), a stripped xattr, a chown handing the file to
another uid/gid, a POSIX ACL granting a named user access the
mode bits do not show, a file capability grant, or a chattr flag
change (immutable/append stripped or planted, nodump/noatime),
all with no byte/mode/mtime change, used to record zero changes
and undo clean. Directory mtime is excluded (contents churn
it); atime/ctime are never journaled.
"""

import os
try:
    import fcntl
except ImportError:
    fcntl = None
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from txguard import GitJournal, Guard, Journal, register_builtins

HAS_XATTR = hasattr(os, "listxattr")
OLD_NS = 1_000_000_000_000_000_000
NEW_NS = 1_700_000_000_000_000_000


def chown_target(path: Path):
    """(uid, gid) this process can chown to and back, else None.

    Root can hand a file to any uid; a regular user can only move
    the group among groups they belong to. CI runners often have
    one group, so ownership tests skip there and run where the
    chown is actually possible."""
    if os.name != "posix":
        return None
    st = path.stat()
    if os.geteuid() == 0:
        return (st.st_uid + 1000, st.st_gid + 1000)
    for gid in os.getgroups():
        if gid != st.st_gid:
            return (st.st_uid, gid)
    return None


def set_meta(path: Path, tag: bytes = b"original", ns: int = OLD_NS):
    if HAS_XATTR:
        os.setxattr(path, "user.tag", tag)
    os.utime(path, ns=(ns, ns))


# cap_net_bind_service=+ep, as the kernel stores it.
CAPABILITY = bytes.fromhex(
    "0100000200040000000000000000000000000000")


def acl_blob(path: Path) -> bytes:
    """POSIX ACL granting a named user read on a 0o644 file, mask
    equal to the group bits so the mode does not move."""
    entries = [(0x01, 6, 0xFFFFFFFF),
               (0x02, 4, path.stat().st_uid + 1000),
               (0x04, 4, 0xFFFFFFFF),
               (0x10, 4, 0xFFFFFFFF),
               (0x20, 4, 0xFFFFFFFF)]
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", *e) for e in entries)


FLAG_NODUMP = 0x40
FLAG_NOATIME = 0x80


def get_flags(path: Path) -> int:
    fd = os.open(path, os.O_RDONLY)
    try:
        return struct.unpack(
            "i", fcntl.ioctl(fd, 0x80086601, struct.pack("i", 0)))[0]
    finally:
        os.close(fd)


def set_flags(path: Path, value: int):
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, 0x40086602, struct.pack("i", value))
    finally:
        os.close(fd)


def try_flags(test, path: Path) -> int:
    """Current flags, skipping where chattr is not usable here
    (non-Linux, or a filesystem without FS_IOC_GETFLAGS)."""
    if fcntl is None:
        test.skipTest("no fcntl")
    try:
        base = get_flags(path)
        set_flags(path, base | FLAG_NODUMP)
        set_flags(path, base)
    except OSError:
        test.skipTest("cannot set inode flags here")
    return base


def try_setxattr(test, path: Path, name: str, value: bytes):
    if not HAS_XATTR:
        test.skipTest("no os.listxattr")
    try:
        os.setxattr(path, name, value)
    except OSError:
        test.skipTest(f"cannot set {name} here")


class HookMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.ws = base / "workspace"
        self.ws.mkdir()
        self.journal = Journal(base / "journal-home")

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, mutate, tool="Bash", target=None):
        tool_input = {"file_path": str(target)} if target else {}
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": tool, "tool_input": tool_input}
        self.journal.record_pre(payload)
        mutate()
        return self.journal.record_post(payload)

    def test_touch_and_xattr_strip_recorded_and_undone(self):
        f = self.ws / "a.txt"
        f.write_text("hello\n")
        set_meta(f)

        def mutate():
            if HAS_XATTR:
                os.removexattr(f, "user.tag")
            os.utime(f, ns=(NEW_NS, NEW_NS))

        entry = self.run_tool(mutate)
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(f.stat().st_mtime_ns, OLD_NS)
        if HAS_XATTR:
            self.assertEqual(os.getxattr(f, "user.tag"), b"original")

    def test_identical_rewrite_is_mtime_change_inode_preserved(self):
        f = self.ws / "a.txt"
        f.write_text("same\n")
        set_meta(f)
        inode = f.stat().st_ino
        entry = self.run_tool(lambda: f.write_text("same\n"),
                              tool="Write", target=f)
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(f.stat().st_mtime_ns, OLD_NS)
        self.assertEqual(f.stat().st_ino, inode)

    def test_edit_with_mtime_reset_and_xattr_strip_undone(self):
        f = self.ws / "a.txt"
        f.write_text("v1\n")
        set_meta(f)

        def mutate():
            f.write_text("agent\n")
            if HAS_XATTR:
                os.removexattr(f, "user.tag")
            os.utime(f, ns=(OLD_NS, OLD_NS))  # hide the edit

        entry = self.run_tool(mutate, tool="Write", target=f)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(f.read_text(), "v1\n")
        self.assertEqual(f.stat().st_mtime_ns, OLD_NS)
        if HAS_XATTR:
            self.assertEqual(os.getxattr(f, "user.tag"), b"original")

    def test_human_touch_after_agent_is_conflict(self):
        f = self.ws / "a.txt"
        f.write_text("v1\n")
        set_meta(f)
        entry = self.run_tool(lambda: f.write_text("agent\n"),
                              tool="Write", target=f)
        os.utime(f, ns=(NEW_NS, NEW_NS))  # human touch after
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(f.read_text(), "agent\n")  # not clobbered
        forced = self.journal.undo(entry["id"], force=True)
        self.assertTrue(forced.clean, forced.conflicts)
        self.assertEqual(f.read_text(), "v1\n")
        self.assertEqual(f.stat().st_mtime_ns, OLD_NS)

    @unittest.skipUnless(HAS_XATTR, "no os.listxattr")
    def test_dir_xattr_strip_undone_dir_mtime_churn_not_recorded(self):
        d = self.ws / "sub"
        d.mkdir()
        os.setxattr(d, "user.tag", b"dirtag")
        entry = self.run_tool(lambda: (d / "new.txt").write_text("x\n"))
        paths = {Path(c["path"]).name for c in entry["changes"]}
        self.assertEqual(paths, {"new.txt"})  # no dir mtime noise
        self.journal.undo(entry["id"])
        entry = self.run_tool(lambda: os.removexattr(d, "user.tag"))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(os.getxattr(d, "user.tag"), b"dirtag")

    def test_symlink_touch_undone_target_touch_not_undoable(self):
        target = self.ws / "real.txt"
        target.write_text("real\n")
        link = self.ws / "link.txt"
        link.symlink_to("real.txt")
        if os.utime in os.supports_follow_symlinks:
            os.utime(link, ns=(OLD_NS, OLD_NS), follow_symlinks=False)
            entry = self.run_tool(
                lambda: os.utime(link, ns=(NEW_NS, NEW_NS),
                                 follow_symlinks=False))
            self.assertEqual(len(entry["changes"]), 1)
            report = self.journal.undo(entry["id"])
            self.assertTrue(report.clean, report.conflicts)
            self.assertEqual(link.lstat().st_mtime_ns, OLD_NS)
        # Touch through the link in target mode (manifest mode
        # journals the target as its own entry and undoes it):
        # recorded, named not undoable.
        entry = self.run_tool(
            lambda: os.utime(target, ns=(NEW_NS, NEW_NS)),
            tool="Write", target=link)
        self.assertTrue(entry["changes"])
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertTrue(any("symlink" in c for c in report.conflicts))

    @unittest.skipUnless(HAS_XATTR, "no os.listxattr")
    def test_oversize_xattrs_detected_not_undoable(self):
        f = self.ws / "a.txt"
        f.write_text("hello\n")
        try:
            os.setxattr(f, "user.a", b"x" * 40_000)
            os.setxattr(f, "user.b", b"y" * 40_000)
        except OSError:
            self.skipTest("filesystem rejects large xattrs")
        os.utime(f, ns=(OLD_NS, OLD_NS))
        entry = self.run_tool(lambda: os.removexattr(f, "user.a"))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertTrue(any("xattrs" in c for c in report.conflicts))


    def test_chown_recorded_undone_and_human_chown_conflicts(self):
        f = self.ws / "a.txt"
        f.write_text("hello\n")
        target = chown_target(f)
        if target is None:
            self.skipTest("cannot chown away and back here")
        before = (f.stat().st_uid, f.stat().st_gid)
        entry = self.run_tool(lambda: os.chown(f, *target))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertEqual(entry["changes"][0]["before_owner"],
                         list(before))
        self.assertEqual(entry["changes"][0]["after_owner"],
                         list(target))
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual((f.stat().st_uid, f.stat().st_gid), before)
        # A human chown after the agent's edit is a conflict, same
        # rule as a human chmod: undo must not hand the file back
        # over the human's change.
        entry = self.run_tool(lambda: f.write_text("agent\n"),
                              tool="Write", target=f)
        os.chown(f, *target)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(f.read_text(), "agent\n")


    def test_acl_grant_recorded_undone_and_human_grant_conflicts(self):
        f = self.ws / "a.txt"
        f.write_text("hello\n")
        os.chmod(f, 0o644)
        blob = acl_blob(f)
        try_setxattr(self, f, "system.posix_acl_access", blob)
        os.removexattr(f, "system.posix_acl_access")
        entry = self.run_tool(
            lambda: os.setxattr(f, "system.posix_acl_access", blob))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertNotIn("system.posix_acl_access", os.listxattr(f))
        self.assertEqual(f.stat().st_mode & 0o7777, 0o644)
        # A human ACL grant after the agent's edit is a conflict:
        # undo must not strip access the human just granted.
        entry = self.run_tool(lambda: f.write_text("agent\n"),
                              tool="Write", target=f)
        os.setxattr(f, "system.posix_acl_access", blob)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(f.read_text(), "agent\n")
        self.assertEqual(
            os.getxattr(f, "system.posix_acl_access"), blob)

    def test_capability_grant_recorded_and_undone(self):
        f = self.ws / "run.sh"
        f.write_text("#!/bin/sh\n")
        os.chmod(f, 0o755)
        # Setting a capability needs CAP_SETFCAP; skip where this
        # process cannot, the grant is still recorded where it can.
        try_setxattr(self, f, "security.capability", CAPABILITY)
        os.removexattr(f, "security.capability")
        entry = self.run_tool(
            lambda: os.setxattr(f, "security.capability", CAPABILITY))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertNotIn("security.capability", os.listxattr(f))

    def test_flag_change_recorded_undone_and_human_change_conflicts(self):
        f = self.ws / "a.txt"
        f.write_text("hello\n")
        base = try_flags(self, f)
        entry = self.run_tool(
            lambda: set_flags(f, base | FLAG_NODUMP))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(get_flags(f) & FLAG_NODUMP, 0)
        # A human flag change after the agent's edit is a
        # conflict: undo must not strip flags the human just set.
        entry = self.run_tool(lambda: f.write_text("agent\n"),
                              tool="Write", target=f)
        set_flags(f, get_flags(f) | FLAG_NOATIME)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(f.read_text(), "agent\n")
        self.assertTrue(get_flags(f) & FLAG_NOATIME)

    def test_dir_flag_change_recorded_and_undone(self):
        d = self.ws / "sub"
        d.mkdir()
        base = try_flags(self, d)
        entry = self.run_tool(
            lambda: set_flags(d, base | FLAG_NODUMP))
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual(get_flags(d) & FLAG_NODUMP, 0)


class GuardMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        (self.root / "app.py").write_text("x = 1\n")
        set_meta(self.root / "app.py")
        self.guard = Guard(self.root)
        register_builtins(self.guard)

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_rollback_restores_mtime_and_xattr(self):
        before = self.guard.state_hash()
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            if HAS_XATTR:
                os.removexattr(self.root / "app.py", "user.tag")
        report = tx.rollback()
        self.assertTrue(report.clean, report.conflicts)
        self.assertTrue(report.hash_match)
        self.assertEqual(self.guard.state_hash(), before)
        self.assertEqual((self.root / "app.py").stat().st_mtime_ns,
                         OLD_NS)
        if HAS_XATTR:
            self.assertEqual(
                os.getxattr(self.root / "app.py", "user.tag"),
                b"original")

    def test_shell_touch_on_journaled_file_rolled_back(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            tx.call("shell", command="touch -d @1700000000 app.py")
        report = tx.rollback()
        # Shell stays non-rollbackable as a tool; the journaled
        # file's meta still rolls back and the hash verifies.
        self.assertEqual(report.conflicts, [])
        self.assertTrue(report.hash_match)
        self.assertEqual((self.root / "app.py").stat().st_mtime_ns,
                         OLD_NS)

    def test_untouched_xattr_strip_is_concurrent_conflict(self):
        if not HAS_XATTR:
            self.skipTest("no os.listxattr")
        (self.root / "other.txt").write_text("other\n")
        os.setxattr(self.root / "other.txt", "user.tag", b"keep")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            os.removexattr(self.root / "other.txt", "user.tag")
        report = tx.rollback()
        self.assertFalse(report.clean)
        self.assertTrue(any("other.txt" in c
                            for c in report.conflicts))
        # Preserved, not silently restored: it was never journaled.
        with self.assertRaises(OSError):
            os.getxattr(self.root / "other.txt", "user.tag")

    def test_human_touch_after_tx_meta_restored_no_conflict(self):
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
        os.utime(self.root / "app.py", ns=(NEW_NS, NEW_NS))
        report = tx.rollback()
        self.assertEqual(report.conflicts, [])
        self.assertTrue(report.hash_match)
        self.assertEqual((self.root / "app.py").stat().st_mtime_ns,
                         OLD_NS)


    def test_chown_on_journaled_file_rolled_back(self):
        f = self.root / "app.py"
        target = chown_target(f)
        if target is None:
            self.skipTest("cannot chown away and back here")
        before = (f.stat().st_uid, f.stat().st_gid)
        os.chmod(f, 0o4755)  # setuid: chown clears it, undo reapply
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            os.chown(f, *target)
        report = tx.rollback()
        self.assertEqual(report.conflicts, [])
        self.assertTrue(report.hash_match)
        self.assertEqual((f.stat().st_uid, f.stat().st_gid), before)
        self.assertEqual(f.stat().st_mode & 0o7777, 0o4755)

    def test_untouched_chown_is_concurrent_conflict(self):
        other = self.root / "other.txt"
        other.write_text("other\n")
        target = chown_target(other)
        if target is None:
            self.skipTest("cannot chown away and back here")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            os.chown(other, *target)
        report = tx.rollback()
        self.assertFalse(report.clean)
        self.assertFalse(report.hash_match)
        self.assertTrue(any("other.txt" in c
                            for c in report.conflicts))
        # Preserved, not silently handed back: never journaled.
        self.assertEqual((other.stat().st_uid, other.stat().st_gid),
                         target)


    def test_acl_on_journaled_file_rolled_back(self):
        f = self.root / "app.py"
        os.chmod(f, 0o644)
        blob = acl_blob(f)
        try_setxattr(self, f, "system.posix_acl_access", blob)
        before = self.guard.state_hash()
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            if "system.posix_acl_access" in os.listxattr(f):
                os.removexattr(f, "system.posix_acl_access")
        report = tx.rollback()
        self.assertEqual(report.conflicts, [])
        self.assertTrue(report.hash_match)
        self.assertEqual(self.guard.state_hash(), before)
        self.assertEqual(
            os.getxattr(f, "system.posix_acl_access"), blob)

    def test_untouched_capability_grant_is_concurrent_conflict(self):
        other = self.root / "run.sh"
        other.write_text("#!/bin/sh\n")
        os.chmod(other, 0o755)
        try_setxattr(self, other, "security.capability", CAPABILITY)
        os.removexattr(other, "security.capability")
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            os.setxattr(other, "security.capability", CAPABILITY)
        report = tx.rollback()
        self.assertFalse(report.clean)
        self.assertFalse(report.hash_match)
        self.assertTrue(any("run.sh" in c
                            for c in report.conflicts))
        # Preserved, not silently stripped: never journaled.
        self.assertEqual(
            os.getxattr(other, "security.capability"), CAPABILITY)

    def test_flag_on_journaled_file_rolled_back(self):
        f = self.root / "app.py"
        base = try_flags(self, f)
        before = self.guard.state_hash()
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            set_flags(f, base | FLAG_NODUMP)
        report = tx.rollback()
        self.assertEqual(report.conflicts, [])
        self.assertTrue(report.hash_match)
        self.assertEqual(self.guard.state_hash(), before)
        self.assertEqual(get_flags(f) & FLAG_NODUMP, 0)

    def test_untouched_flag_change_is_concurrent_conflict(self):
        other = self.root / "other.txt"
        other.write_text("other\n")
        base = try_flags(self, other)
        with self.guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="x = 2\n")
            set_flags(other, base | FLAG_NODUMP)
        report = tx.rollback()
        self.assertFalse(report.clean)
        self.assertFalse(report.hash_match)
        self.assertTrue(any("other.txt" in c
                            for c in report.conflicts))
        # Preserved, not silently cleared: never journaled.
        self.assertTrue(get_flags(other) & FLAG_NODUMP)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class GitMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.root.mkdir()
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
                   HOME=str(self.root))
        subprocess.run(["git", "-C", str(self.root), "init", "-q"],
                       check=True, env=env, capture_output=True)
        (self.root / "tracked.txt").write_text("original\n")
        set_meta(self.root / "tracked.txt")

    def tearDown(self):
        self.tmp.cleanup()

    def test_snapshot_matches_and_restore_meta(self):
        journal = GitJournal(self.root)
        f = self.root / "tracked.txt"
        snap = journal.snapshot(f)
        self.assertTrue(journal.matches(f, snap))
        os.utime(f, ns=(NEW_NS, NEW_NS))
        if HAS_XATTR:
            os.removexattr(f, "user.tag")
        # Bytes-only match still holds; exact match does not.
        self.assertTrue(journal.matches(f, snap, include_mode=False))
        self.assertFalse(journal.matches(f, snap))
        journal.restore(f, snap)
        self.assertTrue(journal.matches(f, snap))
        self.assertEqual(f.stat().st_mtime_ns, OLD_NS)
        if HAS_XATTR:
            self.assertEqual(os.getxattr(f, "user.tag"), b"original")

    def test_guard_git_rollback_restores_meta_hash_match(self):
        guard = Guard(self.root, file_journal="git")
        register_builtins(guard)
        before = guard.state_hash()
        with guard.transaction() as tx:
            tx.call("fs_write", path="tracked.txt",
                    content="agent edit\n")
            if HAS_XATTR:
                os.removexattr(self.root / "tracked.txt", "user.tag")
        report = tx.rollback()
        self.assertTrue(report.clean, report.conflicts)
        self.assertTrue(report.hash_match)
        self.assertEqual(guard.state_hash(), before)
        self.assertEqual(
            (self.root / "tracked.txt").stat().st_mtime_ns, OLD_NS)

    def test_chown_snapshot_matches_and_restore(self):
        journal = GitJournal(self.root)
        f = self.root / "tracked.txt"
        target = chown_target(f)
        if target is None:
            self.skipTest("cannot chown away and back here")
        before = (f.stat().st_uid, f.stat().st_gid)
        snap = journal.snapshot(f)
        os.chown(f, *target)
        self.assertTrue(journal.matches(f, snap, include_mode=False))
        self.assertFalse(journal.matches(f, snap))
        journal.restore(f, snap)
        self.assertTrue(journal.matches(f, snap))
        self.assertEqual((f.stat().st_uid, f.stat().st_gid), before)


    def test_acl_snapshot_matches_and_restore(self):
        journal = GitJournal(self.root)
        f = self.root / "tracked.txt"
        os.chmod(f, 0o644)
        blob = acl_blob(f)
        try_setxattr(self, f, "system.posix_acl_access", blob)
        snap = journal.snapshot(f)
        os.removexattr(f, "system.posix_acl_access")
        self.assertTrue(journal.matches(f, snap, include_mode=False))
        self.assertFalse(journal.matches(f, snap))
        journal.restore(f, snap)
        self.assertTrue(journal.matches(f, snap))
        self.assertEqual(
            os.getxattr(f, "system.posix_acl_access"), blob)

    def test_flag_snapshot_matches_and_restore(self):
        journal = GitJournal(self.root)
        f = self.root / "tracked.txt"
        base = try_flags(self, f)
        snap = journal.snapshot(f)
        set_flags(f, base | FLAG_NODUMP)
        self.assertTrue(journal.matches(f, snap, include_mode=False))
        self.assertFalse(journal.matches(f, snap))
        journal.restore(f, snap)
        self.assertTrue(journal.matches(f, snap))
        self.assertEqual(get_flags(f) & FLAG_NODUMP, 0)


if __name__ == "__main__":
    unittest.main()
