"""Flight-recorder journal: hook-driven, outside the workspace.

A coding agent's own hooks (Claude Code PreToolUse/PostToolUse, or any
harness that can run a command with a JSON payload on stdin) call
``txguard hook pre`` before a mutating tool runs and ``txguard hook
post`` after. The pre hook snapshots the before-state of the files the
tool is about to touch (or, for shell and other unscoped tools, a
bounded manifest of the workspace); the post hook diffs and appends
one entry to an append-only JSONL journal. ``txguard log`` lists what
happened; ``txguard undo <id>`` restores the before-state, refusing to
clobber a file that changed again after the agent touched it.

The journal lives outside the workspace by construction (default
``~/.local/share/txguard``, override with ``TXGUARD_HOME``): an agent
that deletes or rewrites its workspace cannot take the recorder with
it, and a journal root inside the workspace is refused. Raw tool
inputs are never stored: commands and file contents can carry secrets,
so entries keep only tool name, paths, hashes, and content-addressed
before-image blobs needed for undo. Hooks never block the agent: a
journal failure is reported on stderr and the hook still exits 0.
This is a recorder, not a firewall; enforcement lives in ``core``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import re
import os
import stat
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None  # type: ignore[assignment]

MAX_FILE_BYTES = 2_000_000
MAX_XATTR_BYTES = 65_536  # stored recorded-xattr values per path
MAX_MANIFEST_FILES = 5_000
MAX_MANIFEST_BYTES = 50_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox"}
TARGET_KEYS = ("file_path", "notebook_path", "path")
GENESIS = "0" * 64  # prev value of the first hash-chained record


def default_root() -> Path:
    env = os.environ.get("TXGUARD_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".local" / "share" / "txguard"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_CHUNK = 1_048_576


def hash_file(path: Path) -> str:
    """SHA-256 of a file, streamed: a sparse multi-GB file must not
    be loaded into memory to be recorded (the recorder would OOM
    and, failing open, journal nothing)."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def read_capped(path: Path, cap: int) -> Optional[bytes]:
    """File bytes if at most ``cap``, else None. Reads at most
    cap+1 bytes, so a file growing past the cap mid-read (or a
    tampered oversize blob) is never loaded whole."""
    with path.open("rb") as fh:
        data = fh.read(cap + 1)
    return data if len(data) <= cap else None


def scan_file(path: Path, cap: int) -> tuple[str, int, Optional[bytes]]:
    """One streaming pass: (sha256, size, bytes-or-None).

    Bytes are kept only while the total fits ``cap``; past it the
    pass keeps hashing and drops the buffer, so memory stays
    bounded by cap + one chunk whatever the file size."""
    h = hashlib.sha256()
    size = 0
    buf: Optional[bytearray] = bytearray()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
            size += len(chunk)
            if buf is not None:
                if size <= cap:
                    buf += chunk
                else:
                    buf = None
    return h.hexdigest(), size, bytes(buf) if buf is not None else None


def special_type(path: Path) -> Optional[str]:
    """FIFO/socket/device kind of a non-file path, else None.

    A special file is state: planting a FIFO, deleting one, or
    swapping a file for one must register, and nothing may ever
    read_bytes() it (opening a FIFO blocks). A device node also
    carries its major/minor numbers: /dev/null (1:3) swapped for
    /dev/zero (1:5) at the same mode is a different device, and a
    kind-only record reported that swap hash-identical."""
    try:
        st = path.lstat()
    except OSError:
        return None
    mode = st.st_mode
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return f"char-device:{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
    if stat.S_ISBLK(mode):
        return f"block-device:{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
    if stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode):
        return None
    return "other"


def link_id(st: os.stat_result) -> Optional[str]:
    """Opaque identity of a hardlinked inode (None when nlink == 1).

    Hashed so the journal does not carry raw device/inode numbers;
    equality is all undo needs to find a surviving sibling link."""
    if st.st_nlink <= 1:
        return None
    return inode_id(st)


def inode_id(st: os.stat_result) -> str:
    """Opaque inode identity regardless of link count. Sibling
    search needs this: after one link is deleted the survivor's
    count drops to 1, but it is still the same inode."""
    return _sha(f"{st.st_dev}:{st.st_ino}".encode())[:16]


def link_mtime_ns(path: Path) -> Optional[int]:
    """Symlink mtime where it can be restored, else None.

    Windows cannot utime a link itself (follow_symlinks=False is
    unavailable), so link mtime is not journaled state there:
    recording it would make every recreated link fail hash
    verification for a timestamp nobody can put back."""
    if os.utime not in os.supports_follow_symlinks:
        return None
    return path.lstat().st_mtime_ns


def owner_state(path: Path) -> Optional[tuple]:
    """(uid, gid) of a path itself (never through a link), or None
    off POSIX. Ownership is journaled state like mode: a chown
    hands the file to another principal with no byte, mode, or
    mtime change, so an owner-blind journal records zero changes
    and undo claims clean while the file stays handed over."""
    if os.name != "posix":
        return None
    try:
        st = path.lstat()
    except OSError:
        return None
    return (st.st_uid, st.st_gid)


def owner_tuple(owner) -> Optional[tuple]:
    """Normalize a stored owner (JSON list or tuple) for compare."""
    if owner is None:
        return None
    return (int(owner[0]), int(owner[1]))


def restore_owner(path: Path, owner) -> None:
    """Put back the recorded (uid, gid); no-op when already there
    or not recorded. Raises OSError when this process cannot hand
    ownership back (a non-root undo cannot restore a uid the agent
    changed, only a group it belongs to): callers name that as a
    conflict instead of claiming a clean undo. Run before chmod:
    chown clears setuid/setgid bits, so mode must be reapplied
    after, and before restore_meta so mtime lands last."""
    wanted = owner_tuple(owner)
    if wanted is None or os.name != "posix":
        return
    if owner_state(path) == wanted:
        return
    os.lchown(path, wanted[0], wanted[1])


# Inode flags (chattr) are journaled state like mode and ownership:
# clearing immutable/append removes a protection no byte, mode, or
# mtime change shows, and setting them locks a file (or a whole
# directory) against the owner's own undo, so a flag-blind journal
# records zero changes and claims clean with the lock or the
# stripped protection left in place. Only the user-settable bits
# are recorded; filesystem-managed status bits (extents, index,
# inline data, verity, encryption) move as a side effect of
# ordinary writes and are not state anyone set. Immutable/append
# set and clear need CAP_LINUX_IMMUTABLE, so a restore this
# process cannot perform raises and callers name it a conflict,
# never a clean undo. Linux-only (FS_IOC_GETFLAGS); a filesystem
# or platform without it, a symlink (flags are not settable on a
# link), a special file, or a path this process cannot open for
# reading returns None: flags are not state there.
_FS_IOC_GETFLAGS = 0x80086601
_FS_IOC_SETFLAGS = 0x40086602
_FLAG_IMMUTABLE = 0x00000010
_FLAG_APPEND = 0x00000020
_BLOCKING_FLAGS = _FLAG_IMMUTABLE | _FLAG_APPEND
_JOURNALED_FLAGS = (
    0x00000001  # secure deletion
    | 0x00000002  # undelete
    | 0x00000004  # compress
    | 0x00000008  # synchronous updates
    | _FLAG_IMMUTABLE
    | _FLAG_APPEND
    | 0x00000040  # nodump
    | 0x00000080  # noatime
    | 0x00000400  # nocompress
    | 0x00004000  # journal data
    | 0x00008000  # notail
    | 0x00010000  # dirsync
    | 0x00020000  # topdir
    | 0x00800000  # nocow
    | 0x02000000  # dax
    | 0x20000000  # project inheritance
    | 0x40000000  # casefold
)


def _flags_ioctl(path: Path, request: int, value: int) -> int:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        out = fcntl.ioctl(fd, request, struct.pack("i", value))
        return struct.unpack("i", out)[0] & 0xFFFFFFFF
    finally:
        os.close(fd)


def flags_state(path: Path) -> Optional[int]:
    """Journaled inode flags of a file/directory, or None where
    they cannot be read (see the mask comment above)."""
    if fcntl is None or os.name != "posix":
        return None
    try:
        mode = path.lstat().st_mode
    except OSError:
        return None
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        return None
    try:
        return _flags_ioctl(path, _FS_IOC_GETFLAGS, 0) \
            & _JOURNALED_FLAGS
    except OSError:
        return None


def clear_blocking_flags(path: Path, wanted: Optional[int]) -> None:
    """Clear immutable/append bits the recorded state does not
    carry, before any byte/mode/owner/xattr restore: those bits
    block writes, chmod, chown, utime, and unlink itself, so the
    rest of undo cannot run until they are gone. ``wanted`` None
    means not recorded (legacy entry, unsupported filesystem):
    never strip a protection the journal never saw. Raises
    OSError when this process lacks CAP_LINUX_IMMUTABLE to clear
    a bit the agent set; callers name that a conflict and leave
    the file untouched."""
    if wanted is None:
        return
    current = flags_state(path)
    if current is None:
        return
    extra = current & _BLOCKING_FLAGS & ~wanted
    if not extra:
        return
    raw = _flags_ioctl(path, _FS_IOC_GETFLAGS, 0)
    _flags_ioctl(path, _FS_IOC_SETFLAGS, raw & ~extra)


def restore_flags(path: Path, wanted: Optional[int]) -> None:
    """Make the journaled flag bits exactly ``wanted`` (None:
    no-op, not recorded), preserving filesystem-managed bits.
    Run last in a restore: reapplying immutable/append before
    bytes/mode/mtime land would block the restore itself."""
    if wanted is None:
        return
    current = flags_state(path)
    if current == wanted:
        return
    if current is None:
        # Recorded readable, now unreadable: claiming clean would
        # leave whatever flags are there unjudged.
        raise OSError(f"cannot read inode flags of {path}")
    raw = _flags_ioctl(path, _FS_IOC_GETFLAGS, 0)
    _flags_ioctl(path, _FS_IOC_SETFLAGS,
                 (raw & ~_JOURNALED_FLAGS) | (wanted & _JOURNALED_FLAGS))


# Privilege-granting xattrs recorded alongside user.*: a POSIX ACL
# hands named users/groups access the mode bits do not show, and
# security.capability hands an executable file capabilities (the
# setuid family). Both used to be invisible: granting either
# recorded zero changes and undo claimed clean with the grant left
# in place. ACLs are owner-manageable; capability set/remove needs
# CAP_SETFCAP, so a restore this process cannot perform raises and
# callers name it a conflict, never a clean undo. Other security.*
# (SELinux/IMA labels) and trusted.* stay unrecorded.
PRIVILEGED_XATTRS = ("security.capability",
                     "system.posix_acl_access",
                     "system.posix_acl_default")
# Stored-pair sentinel (not a real xattr name) marking that the
# privileged names above were recorded, so their absence in
# ``stored`` means "none present", not "legacy journal that never
# looked": undoing a legacy entry must not strip a pre-existing
# ACL/capability it never recorded.
_PRIVILEGED_RECORDED = "txguard:privileged-xattrs-recorded"


def xattr_state(path: Path) -> tuple[Optional[tuple], Optional[str], bool]:
    """Recorded extended attributes: (stored, digest, oversize).

    Covers user.* plus PRIVILEGED_XATTRS (POSIX ACLs, file
    capabilities). ``stored`` is a sorted tuple of (name, base64
    value) pairs when the total value bytes fit MAX_XATTR_BYTES,
    else None with ``oversize`` True: the change is still detected
    via ``digest`` (SHA-256 over name/value pairs) but the values
    are not copied into the journal, so undo names it not-undoable
    instead of claiming success. A listed name whose value cannot
    be read is digested as unreadable and also sets ``oversize``:
    presence changes are detected, values are not invented.
    Platforms without os.listxattr (macOS, Windows) return
    (None, None, False): xattrs are simply not state there.
    A symlink's own xattrs are never read (user.* on a link is not
    settable on Linux); callers pass real files/directories only.
    """
    if not hasattr(os, "listxattr"):
        return None, None, False
    try:
        names = sorted(n for n in os.listxattr(path)
                       if n.startswith("user.")
                       or n in PRIVILEGED_XATTRS)
    except OSError:
        return None, None, False
    pairs = []
    unreadable = False
    for name in names:
        try:
            pairs.append((name, os.getxattr(path, name)))
        except OSError:
            pairs.append((name, None))
            unreadable = True
    h = hashlib.sha256()
    total = 0
    for name, value in pairs:
        h.update(name.encode())
        h.update(b"\x00")
        h.update(b"\x01unreadable" if value is None else value)
        h.update(b"\x00")
        total += len(value or b"")
    if unreadable or total > MAX_XATTR_BYTES:
        return None, h.hexdigest(), True
    stored = tuple((n, base64.b64encode(v).decode("ascii"))
                   for n, v in pairs)
    return stored + ((_PRIVILEGED_RECORDED, ""),), h.hexdigest(), False


def apply_xattrs(path: Path, stored: Optional[tuple]) -> None:
    """Make path's recorded xattrs exactly ``stored`` (None: no-op,
    meaning not recorded on this platform or oversize).

    Privileged names go first: a capability restore this process
    lacks privilege for fails before anything else changes, so the
    conflict callers name leaves the file as it was. Legacy stored
    tuples without the sentinel only exact-match user.*."""
    if stored is None or not hasattr(os, "listxattr"):
        return
    privileged_recorded = any(n == _PRIVILEGED_RECORDED
                              for n, _ in stored)
    wanted = {n: base64.b64decode(v) for n, v in stored
              if n != _PRIVILEGED_RECORDED}
    current = os.listxattr(path)
    for name in PRIVILEGED_XATTRS:
        if not privileged_recorded:
            break
        if name in current and name not in wanted:
            os.removexattr(path, name)
        if name in wanted:
            os.setxattr(path, name, wanted[name])
    for name in current:
        if name.startswith("user.") and name not in wanted:
            os.removexattr(path, name)
    for name, value in wanted.items():
        if name not in PRIVILEGED_XATTRS:
            os.setxattr(path, name, value)


def restore_meta(path: Path, mtime_ns: Optional[int],
                 stored_xattrs: Optional[tuple],
                 follow_symlinks: bool = True) -> None:
    """Restore recorded xattrs then mtime (utime last: writing bytes
    and setting xattrs must not leave a fresh mtime behind). The
    current atime is preserved: atime is not journaled state,
    because reading a file (the recorder included) updates it."""
    if follow_symlinks:
        apply_xattrs(path, stored_xattrs)
    if mtime_ns is None:
        return
    try:
        atime_ns = (path.stat() if follow_symlinks
                    else path.lstat()).st_atime_ns
        os.utime(path, ns=(atime_ns, mtime_ns),
                 follow_symlinks=follow_symlinks)
    except (OSError, NotImplementedError):
        if follow_symlinks:
            raise
        # Some platforms cannot utime a link itself; the link
        # target text is still restored, mtime is best-effort there.


@dataclass
class UndoReport:
    entry_id: str
    restored: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    already_undone: bool = False

    @property
    def clean(self) -> bool:
        return not self.conflicts


class Journal:
    def __init__(self, root: Optional[Path | str] = None):
        self.root = Path(root).expanduser() if root else default_root()
        self.log_path = self.root / "journal.jsonl"
        self.blobs = self.root / "blobs"
        self.pending_dir = self.root / "pending"
        self.lock_path = self.root / ".journal.lock"
        self._repaired = False

    # -- storage -----------------------------------------------------
    @staticmethod
    def _chmod(path: Path, mode: int) -> None:
        if os.name != "posix" or path.is_symlink():
            return
        try:
            if stat.S_IMODE(path.stat().st_mode) != mode:
                path.chmod(mode)
        except OSError:
            pass

    def tree_links(self) -> list[str]:
        """Journal-tree entries that are symlinks, by name.

        txguard creates journal.jsonl, blobs/, pending/, and the
        lock file itself, so none of them is ever a symlink in a
        healthy tree. A planted link there is followed by every
        open/chmod/write below: blobs/ aimed at a victim directory
        gets it chmodded 0700 with every file inside repaired to
        0600 and plaintext before-images written into it, and a
        journal.jsonl link appends journal lines into the target
        file. The root itself may be a user-configured symlink
        (TXGUARD_HOME); its children may not.
        """
        return [path.name for path in
                (self.log_path, self.blobs, self.pending_dir,
                 self.lock_path)
                if path.is_symlink()]

    def _check_tree_links(self) -> None:
        links = self.tree_links()
        if links:
            raise ValueError(
                "journal tree entry is a symlink: "
                + ", ".join(links)
                + f" (in {self.root}); txguard never creates these "
                "as links and will not follow one into another "
                "file or directory; remove the link by hand first")

    def _ensure(self) -> None:
        # Before-image blobs are plaintext file bytes (an edited .env
        # included), so the tree is owner-only on POSIX: dirs 0700,
        # files 0600. Existing trees are repaired best-effort on open.
        self._check_tree_links()
        for directory in (self.root, self.blobs, self.pending_dir):
            directory.mkdir(parents=True, exist_ok=True)
            self._chmod(directory, 0o700)
        if self.log_path.exists():
            self._chmod(self.log_path, 0o600)
        if not self._repaired:  # full child repair once per process
            self._repaired = True
            for directory in (self.blobs, self.pending_dir):
                for child in directory.iterdir():
                    if child.is_file() and not child.is_symlink():
                        self._chmod(child, 0o600)

    @contextlib.contextmanager
    def _locked(self):
        """Cross-process lock serializing journal appends and rewrites.

        Parallel tool calls mean parallel hook processes. Without a
        lock, two post hooks can both read the same last line, chain
        their records to it, and fork the hash chain, so doctor then
        reports tampering that never happened (and a prune rewrite
        racing an append can drop the appended entry). The lock is
        held only for the append/rewrite itself, never while
        snapshotting, so hooks still overlap where it is safe.
        """
        self.root.mkdir(parents=True, exist_ok=True)
        self._chmod(self.root, 0o700)
        self._check_tree_links()
        fh = self.lock_path.open("a+b")
        try:
            self._chmod(self.lock_path, 0o600)
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            elif msvcrt is not None:
                # Never read or write the locked byte: Windows byte
                # locks are mandatory, so touching it while another
                # process holds the lock raises PermissionError.
                # LK_LOCK also gives up after ~10s of contention, so
                # retry non-blocking locks against a longer deadline.
                deadline = time.monotonic() + 120
                while True:
                    fh.seek(0)
                    try:
                        msvcrt.locking(fh.fileno(),
                                       msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                elif msvcrt is not None:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            fh.close()

    def _check_outside(self, workspace: Path) -> None:
        root = self.root.resolve()
        ws = workspace.resolve()
        if root == ws or ws in root.parents:
            raise ValueError(
                f"journal root {root} is inside workspace {ws}; "
                "the recorder must live outside the workspace "
                "(set TXGUARD_HOME elsewhere)"
            )

    def _is_own_state(self, path: Path) -> bool:
        """True for paths inside the journal root itself.

        The recorder never journals its own state: a tool call
        aimed at journal.jsonl, a blob, or a pending snapshot would
        otherwise store a before-image of the journal in the
        journal, and undoing that entry would rewrite recorder
        state (an old journal.jsonl restored over newer entries
        erases history into a prefix that still verifies). A
        symlink elsewhere pointing into the root is not own state:
        the link itself is journaled, and a write through it is
        already recorded as not undoable."""
        roots = {Path(os.path.abspath(self.root)),
                 self.root.resolve()}
        candidates = {Path(os.path.abspath(path))}
        if not path.is_symlink():
            candidates.add(path.resolve())
        return any(candidate == root or root in candidate.parents
                   for candidate in candidates for root in roots)

    def _store_blob(self, data: bytes) -> str:
        digest = _sha(data)
        path = self.blobs / digest
        if path.is_symlink() or not path.exists():
            tmp = self.blobs / f".{digest}.{uuid.uuid4().hex[:8]}.tmp"
            tmp.write_bytes(data)
            self._chmod(tmp, 0o600)
            tmp.replace(path)
        return digest

    def _last_line_hash(self) -> str:
        if not self.log_path.exists():
            return GENESIS
        last = ""
        with self.log_path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line.rstrip("\n")
        return _sha(last.encode("utf-8")) if last else GENESIS

    def _append(self, record: dict) -> None:
        # Hash chain: prev is the SHA-256 of the previous raw line, so
        # editing or deleting a past entry breaks verification at the
        # next line. Detectable, not impossible (see docs/TRUST.md).
        # Reading the last line and appending must be one critical
        # section across processes, or parallel hooks fork the chain.
        with self._locked():
            self._ensure()
            record = dict(record)
            record["prev"] = self._last_line_hash()
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._chmod(self.log_path, 0o600)

    def _raw_lines(self) -> list[str]:
        self._check_tree_links()
        if not self.log_path.exists():
            return []
        return [line for line in
                self.log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()]

    def records(self) -> list[dict]:
        out = []
        for line in self._raw_lines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # verify_chain() reports the corrupt line
        return out

    def verify_chain(self) -> dict:
        """Check the hash chain; legacy (pre-chain) prefix is allowed."""
        lines = self._raw_lines()
        result = {"ok": True, "lines": len(lines), "chained": 0,
                  "legacy": 0, "broken_line": None, "reason": ""}
        prev_hash = GENESIS
        chained_started = False
        for number, line in enumerate(lines, start=1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                result.update(ok=False, broken_line=number,
                              reason="corrupt JSON line")
                return result
            prev = record.get("prev") if isinstance(record, dict) else None
            if prev is None:
                if chained_started:
                    result.update(ok=False, broken_line=number,
                                  reason="record after chain start has "
                                         "no prev hash")
                    return result
                result["legacy"] += 1
            else:
                chained_started = True
                if prev != prev_hash:
                    result.update(ok=False, broken_line=number,
                                  reason="prev hash does not match "
                                         "previous line (edited or "
                                         "deleted entry?)")
                    return result
                result["chained"] += 1
            prev_hash = _sha(line.encode("utf-8"))
        return result

    def _require_intact_chain(self, action: str) -> None:
        """Refuse a mutating action on a detectably tampered journal.

        Undo acts on the paths a record names, and prune re-chains
        whatever survives: on a broken chain, undo would restore or
        delete files a forged record points at, and prune would
        launder the edit into a chain that verifies. Detection only
        protects the user if the destructive paths check it, so both
        refuse (``--force`` overrides conflicts, never this) until
        the journal is inspected and repaired by hand. Recording is
        exempt: hooks never block the agent, and appending cannot
        hide an earlier break.
        """
        chain = self.verify_chain()
        if not chain["ok"]:
            raise ValueError(
                f"journal hash chain broken at line "
                f"{chain['broken_line']}: {chain['reason']}; "
                f"{action} refused (run `txguard doctor`, inspect "
                f"the journal, and repair it by hand first)")

    def prune(self, older_than_days: float,
              dry_run: bool = False) -> dict:
        # The rewrite replaces journal.jsonl wholesale; hold the same
        # lock as _append so a hook appending mid-prune is not lost.
        with self._locked():
            return self._prune_locked(older_than_days, dry_run=dry_run)

    def _prune_locked(self, older_than_days: float,
                      dry_run: bool = False) -> dict:
        """Drop old entries and blobs no surviving record references.

        Pending snapshots are never pruned and their blobs are kept.
        Surviving records are re-chained from genesis, so the chain
        still verifies after a prune; that is a user-invoked rewrite,
        stated in docs/TRUST.md.
        """
        self._require_intact_chain("prune")
        if not math.isfinite(older_than_days) or older_than_days < 0:
            # A negative or NaN age puts the cutoff in the future
            # (or nowhere), which would drop every entry including
            # fresh ones. Refuse instead of pruning the journal.
            raise ValueError(
                "older_than_days must be a finite number >= 0")
        cutoff = time.time() - older_than_days * 86400
        records = self.records()
        kept = [r for r in records
                if not isinstance(r.get("ts"), (int, float))
                or r["ts"] >= cutoff]
        referenced = set()
        for record in kept:
            for change in record.get("changes") or []:
                if change.get("before_blob"):
                    referenced.add(change["before_blob"])
        pending = 0
        if self.pending_dir.exists():
            for path in self.pending_dir.glob("*.json"):
                if path.is_symlink():
                    continue
                pending += 1
                try:
                    rec = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                for snap in (rec.get("before") or {}).values():
                    if isinstance(snap, dict) and snap.get("blob"):
                        referenced.add(snap["blob"])
        blob_files = ([p for p in self.blobs.iterdir()
                       if p.is_file() and not p.is_symlink()]
                      if self.blobs.exists() else [])
        dead_blobs = [p for p in blob_files if p.name not in referenced]
        report = {"entries_dropped": len(records) - len(kept),
                  "entries_kept": len(kept),
                  "blobs_dropped": len(dead_blobs),
                  "blob_bytes_dropped": sum(p.stat().st_size
                                            for p in dead_blobs),
                  "pending_kept": pending, "dry_run": dry_run}
        if dry_run:
            return report
        self._ensure()
        tmp = self.root / f".journal.{uuid.uuid4().hex[:8]}.tmp"
        prev_hash = GENESIS
        with tmp.open("w", encoding="utf-8") as fh:
            for record in kept:
                record = dict(record)
                record["prev"] = prev_hash
                line = json.dumps(record, sort_keys=True)
                fh.write(line + "\n")
                prev_hash = _sha(line.encode("utf-8"))
        self._chmod(tmp, 0o600)
        tmp.replace(self.log_path)
        for path in dead_blobs:
            try:
                path.unlink()
            except OSError:
                pass
        return report

    # -- snapshots ---------------------------------------------------
    def _snapshot_file(self, path: Path,
                       store_blob: bool = True) -> dict:
        """Before-state of one path: hash + blob, or absent/oversize.

        A symlink is state of its own: the link target is recorded,
        plus a hash of the target bytes when the target is a regular
        file within the size cap, so planting, retargeting, or
        writing through a link all register as changes. Target bytes
        are never stored as a blob: the target may live outside the
        workspace and carry secrets the journal must not copy.

        A directory is state of its own too (existence + POSIX mode):
        creating, removing, or chmod-ing an empty directory, and
        swapping a file for a directory or back, all register.
        Directory contents are their own manifest entries.

        A special file (FIFO, socket, device) is state too (kind +
        mode), and is never read: opening a FIFO blocks. A hardlink
        carries its link count and an opaque inode identity. Bytes
        of a multiply-linked file are not stored as a blob by
        default: another link may live outside the workspace, and
        copying its bytes into the journal is exactly the secret
        leak the symlink rule exists to prevent. Manifest mode
        stores the blob only when every link is inside the
        workspace (see _manifest).
        """
        # mtime and recorded xattrs are state too: a touch-only edit
        # (mtime reset to hide a change, build-cache poisoning) or
        # a stripped xattr (quarantine tag, build metadata) with no
        # byte/mode change must register. Directory mtime is the
        # exception: contents churn it on every create/delete
        # inside, so directories journal xattrs only. atime/ctime
        # are never journaled (reads update atime; ctime cannot be
        # set). See xattr_state for namespace/platform limits.
        # The resolved parent is state too: undo acts on the path
        # as it resolves when undo runs, so a parent directory
        # swapped for a symlink after recording would aim the
        # restore (or delete) at whatever the link points at,
        # outside the workspace. Recording where the parent
        # resolved before the tool ran lets undo refuse that swap
        # while still undoing edits made through a parent symlink
        # that was already there.
        try:
            parent_resolved = str(path.parent.resolve())
        except (OSError, RuntimeError):
            parent_resolved = None
        base = {"path": str(path), "hash": None, "blob": None,
                "mode": None, "symlink": None, "dir": False,
                "special": None, "nlink": None, "link_id": None,
                "mtime_ns": None, "xattrs": None, "owner": None,
                "flags": None,
                "xattrs_digest": None, "xattrs_oversize": False,
                "target_mtime_ns": None,
                "parent_resolved": parent_resolved,
                "absent": False}
        try:
            if path.is_symlink():
                snap = dict(base, symlink=os.readlink(path),
                            owner=owner_state(path),
                            mtime_ns=link_mtime_ns(path))
                if path.is_file():
                    snap["target_mtime_ns"] = path.stat().st_mtime_ns
                    if path.stat().st_size <= MAX_FILE_BYTES:
                        data = read_capped(path, MAX_FILE_BYTES)
                        if data is not None:
                            snap["hash"] = _sha(data)
                return snap
            if path.is_dir():
                stored, digest, oversize = xattr_state(path)
                return dict(base, dir=True, xattrs=stored,
                            owner=owner_state(path),
                            flags=flags_state(path),
                            xattrs_digest=digest,
                            xattrs_oversize=oversize, mode=(
                                stat.S_IMODE(path.stat().st_mode)
                                if os.name == "posix" else None))
            special = special_type(path)
            if special is not None:
                stored, digest, oversize = xattr_state(path)
                return dict(base, special=special,
                            owner=owner_state(path),
                            mtime_ns=path.lstat().st_mtime_ns,
                            xattrs=stored, xattrs_digest=digest,
                            xattrs_oversize=oversize, mode=(
                                stat.S_IMODE(path.lstat().st_mode)
                                if os.name == "posix" else None))
            if not path.is_file():
                return dict(base, absent=not path.exists())
            st = path.stat()
            mode = (stat.S_IMODE(st.st_mode)
                    if os.name == "posix" else None)
            digest_hash, _size, data = scan_file(path, MAX_FILE_BYTES)
        except OSError:
            return dict(base, unreadable=True)
        stored, digest, oversize = xattr_state(path)
        snap = dict(base, mode=mode, owner=(st.st_uid, st.st_gid),
                    flags=flags_state(path),
                    nlink=st.st_nlink,
                    link_id=link_id(st), hash=digest_hash,
                    mtime_ns=st.st_mtime_ns, xattrs=stored,
                    xattrs_digest=digest, xattrs_oversize=oversize)
        if data is None:
            snap["oversize"] = True
            return snap
        if store_blob and st.st_nlink <= 1:
            snap["blob"] = self._store_blob(data)
        return snap

    @staticmethod
    def _git_control_paths(gitdir: Path) -> list[Path]:
        """The executable/config surface of a .git directory.

        The manifest never descends into .git (objects and refs
        churn on every ordinary git command), but config and hooks
        are where persistence lives: a planted hooks/pre-commit or
        a core.hooksPath / credential-helper / fsmonitor line in
        config runs later under the user's own git. Those paths
        (plus info/attributes, which names filter drivers config
        defines; info/exclude, which can hide a planted file from
        git status; info/sparse-checkout, which decides what the
        working tree shows; objects/info/alternates and
        http-alternates, which redirect object lookup to another
        store; and the history-rewriting files: loose
        refs/replace/*, which substitute one object for another
        everywhere git looks, shallow, which truncates history at
        a planted boundary, and info/grafts, its legacy form; and
        rr-cache, whose recorded postimages git replays into a
        future merge of the same conflict, silently choosing the
        planted resolution when rerere is enabled; and the
        in-progress operation state: rebase-merge/, whose
        git-rebase-todo exec lines git runs through the shell on
        rebase --continue, rebase-apply/, whose planted patches
        am/rebase --continue applies, and sequencer/, whose todo
        decides what cherry-pick/revert --continue picks; and the
        operation pseudo-refs at the gitdir root: a planted
        MERGE_HEAD turns the user's next innocent commit into a
        merge commit with the planted parent, CHERRY_PICK_HEAD /
        REVERT_HEAD / REBASE_HEAD name what --continue concludes,
        MERGE_MODE / MERGE_RR steer that merge, FETCH_HEAD and
        ORIG_HEAD are what `git merge FETCH_HEAD` and
        `git reset --hard ORIG_HEAD` resolve to, and BISECT_START
        / BISECT_LOG decide where `git bisect reset` lands; and
        the same surface of submodule gitdirs under modules/) are
        journaled like any workspace file. HEAD and ordinary refs
        stay out: they churn on every checkout, commit, and fetch,
        and a replace ref packed into packed-refs churns with
        them. The *_MSG files stay out too: message text only,
        churned by every commit. A symlinked
        hooks/info/objects/refs/rr-cache/rebase-merge/
        rebase-apply/sequencer/modules directory is recorded as a
        link only: following it would journal bytes outside the
        workspace.
        """
        paths: list[Path] = []

        def add(path: Path) -> None:
            if path not in paths:
                paths.append(path)

        def control(root: Path) -> None:
            add(root)
            add(root / "config")
            add(root / "config.worktree")
            add(root / "shallow")
            for pseudo_ref in ("MERGE_HEAD", "MERGE_MODE",
                               "MERGE_RR", "CHERRY_PICK_HEAD",
                               "REVERT_HEAD", "REBASE_HEAD",
                               "FETCH_HEAD", "ORIG_HEAD",
                               "BISECT_START", "BISECT_LOG"):
                add(root / pseudo_ref)
            hooks = root / "hooks"
            add(hooks)
            if hooks.is_dir() and not hooks.is_symlink():
                try:
                    entries = sorted(os.scandir(hooks),
                                       key=lambda e: e.name)
                except OSError:
                    entries = []
                for entry in entries:
                    add(Path(entry.path))
            info = root / "info"
            add(info)
            if not info.is_symlink():
                add(info / "attributes")
                add(info / "exclude")
                add(info / "sparse-checkout")
                add(info / "grafts")
            objects = root / "objects"
            add(objects)
            if not objects.is_symlink():
                objects_info = objects / "info"
                add(objects_info)
                if not objects_info.is_symlink():
                    add(objects_info / "alternates")
                    add(objects_info / "http-alternates")
            refs = root / "refs"
            add(refs)
            if not refs.is_symlink():
                replace = refs / "replace"
                add(replace)
                if replace.is_dir() and not replace.is_symlink():
                    try:
                        entries = sorted(os.scandir(replace),
                                           key=lambda e: e.name)
                    except OSError:
                        entries = []
                    for entry in entries:
                        add(Path(entry.path))
            rr_cache = root / "rr-cache"
            add(rr_cache)
            if rr_cache.is_dir() and not rr_cache.is_symlink():
                try:
                    entries = sorted(os.scandir(rr_cache),
                                       key=lambda e: e.name)
                except OSError:
                    entries = []
                for entry in entries:
                    add(Path(entry.path))
                    entry_path = Path(entry.path)
                    if entry_path.is_dir() \
                            and not entry_path.is_symlink():
                        try:
                            inner = sorted(os.scandir(entry_path),
                                           key=lambda e: e.name)
                        except OSError:
                            inner = []
                        for child in inner:
                            add(Path(child.path))
            for state_dir in ("rebase-merge", "rebase-apply",
                              "sequencer"):
                state_path = root / state_dir
                add(state_path)
                if state_path.is_dir() \
                        and not state_path.is_symlink():
                    try:
                        entries = sorted(os.scandir(state_path),
                                         key=lambda e: e.name)
                    except OSError:
                        entries = []
                    for entry in entries:
                        add(Path(entry.path))

        control(gitdir)
        modules = gitdir / "modules"
        if modules.is_dir() and not modules.is_symlink():
            for dirpath, dirnames, filenames in os.walk(modules):
                # A submodule gitdir is a directory holding config
                # or hooks; path segments above it hold neither.
                # Checking both keeps a config-only deletion from
                # making the surviving hooks look deleted too.
                if "config" in filenames or "hooks" in dirnames:
                    control(Path(dirpath))
                dirnames[:] = [
                    d for d in dirnames
                    if d not in {"objects", "refs", "logs", "hooks",
                                 "info", "branches", "rr-cache",
                                 "rebase-merge", "rebase-apply",
                                 "sequencer"}
                    and not (Path(dirpath) / d).is_symlink()]
        return paths

    def _manifest(self, workspace: Path,
                  store_blobs: bool = True) -> tuple[dict[str, dict], bool]:
        """Bounded before-state of a whole workspace (shell tools)."""
        state: dict[str, dict] = {}
        total = 0
        truncated = False
        # The workspace root itself is an entry, first so a
        # truncated manifest still covers it: chmod 777 . (or an
        # xattr, owner, or flag change on the root) hands every
        # file inside to whoever the new mode admits, and a
        # root-blind manifest recorded zero changes for it. Root
        # mtime stays out, like any directory's.
        if not self._is_own_state(workspace):
            state[str(workspace)] = self._snapshot_file(
                workspace, store_blob=False)
        for dirpath, dirnames, filenames in os.walk(workspace):
            # Git control surface first, so a truncated manifest
            # still covers the persistence paths of the root repo.
            git_paths: list[Path] = []
            if ".git" in dirnames:
                gitdir = Path(dirpath) / ".git"
                if gitdir.is_symlink():
                    git_paths = [gitdir]
                elif gitdir.is_dir():
                    git_paths = self._git_control_paths(gitdir)
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            # Symlinked dirs are recorded as links, never descended.
            linked_dirs = [d for d in dirnames
                           if (Path(dirpath) / d).is_symlink()]
            dirnames[:] = [d for d in dirnames if d not in linked_dirs]
            # Real subdirectories are entries too, so an empty-dir
            # create/remove/chmod is not invisible.
            candidates = git_paths + [
                Path(dirpath) / name
                for name in sorted(filenames + linked_dirs + dirnames)]
            for path in candidates:
                if str(path) in state:
                    continue
                if len(state) >= MAX_MANIFEST_FILES or total > MAX_MANIFEST_BYTES:
                    truncated = True
                    if store_blobs:
                        self._store_manifest_blobs(state)
                    return state, truncated
                snap = self._snapshot_file(path, store_blob=False)
                if snap["hash"] is not None and not path.is_symlink():
                    total += min(path.stat().st_size, MAX_FILE_BYTES) \
                        if path.exists() else 0
                state[str(path)] = snap
        if store_blobs:
            self._store_manifest_blobs(state)
        return state, truncated

    def _store_manifest_blobs(self, state: dict[str, dict]) -> None:
        # Store before-image blobs only now that link groups are
        # known: a multiply-linked file whose links are not all in
        # this manifest may be a hardlink to a file outside the
        # workspace, and its bytes must not be copied into the
        # journal. Fully-internal groups and single-link files are
        # ordinary workspace bytes.
        groups: dict[str, int] = {}
        for snap in state.values():
            if snap.get("link_id"):
                groups[snap["link_id"]] = groups.get(snap["link_id"], 0) + 1
        for path_str, snap in state.items():
            if snap["hash"] is None or snap.get("oversize") \
                    or snap.get("symlink") is not None:
                continue
            if snap.get("link_id") and \
                    groups[snap["link_id"]] < (snap.get("nlink") or 0):
                continue
            try:
                data = read_capped(Path(path_str), MAX_FILE_BYTES)
            except OSError:
                continue
            if data is not None and _sha(data) == snap["hash"]:
                snap["blob"] = self._store_blob(data)

    @staticmethod
    def _targets(payload: dict, workspace: Path) -> list[Path]:
        tool_input = payload.get("tool_input") or {}
        if not isinstance(tool_input, dict):
            return []
        out = []
        for key in TARGET_KEYS:
            value = tool_input.get(key)
            if isinstance(value, str) and value:
                p = Path(value).expanduser()
                out.append(p if p.is_absolute() else workspace / p)
        edits = tool_input.get("edits")
        if isinstance(edits, list):
            for edit in edits:
                if isinstance(edit, dict):
                    for key in TARGET_KEYS:
                        value = edit.get(key)
                        if isinstance(value, str) and value:
                            p = Path(value).expanduser()
                            out.append(p if p.is_absolute() else workspace / p)
        seen, uniq = set(), []
        for p in out:
            if str(p) not in seen:
                seen.add(str(p))
                uniq.append(p)
        return uniq

    # -- hook entry points -------------------------------------------
    def record_pre(self, payload: dict) -> str:
        workspace = Path(payload.get("cwd") or os.getcwd()).expanduser()
        self._check_outside(workspace)
        self._ensure()
        targets = self._targets(payload, workspace)
        # Own state is never journaled (see _is_own_state). A call
        # touching only the journal records an empty targets entry,
        # not a full workspace manifest.
        journaled = [p for p in targets if not self._is_own_state(p)]
        if targets:
            targets = journaled
            # Journal in-workspace ancestor directories too: a Write
            # to a/b/c.txt creates a/ and a/b/ implicitly, and undo
            # that deletes only the file leaves directories the
            # agent created (and blocks an earlier entry's rmdir).
            expanded = list(targets)
            for target in targets:
                parent = target.parent
                while parent != workspace and workspace in parent.parents:
                    if parent not in expanded:
                        expanded.append(parent)
                    parent = parent.parent
            # The workspace root is journaled too, like in manifest
            # mode: a call that chmods or tags the root itself must
            # not record zero changes just because it named a file.
            if workspace not in expanded \
                    and not self._is_own_state(workspace):
                expanded.append(workspace)
            before = {str(p): self._snapshot_file(p) for p in expanded}
            mode, truncated = "targets", False
        else:
            before, truncated = self._manifest(workspace)
            mode = "manifest"
        pending_id = uuid.uuid4().hex[:12]
        record = {
            "id": pending_id,
            "ts": time.time(),
            "session": str(payload.get("session_id") or ""),
            "tool": str(payload.get("tool_name") or "unknown"),
            "tool_use_id": str(payload.get("tool_use_id") or ""),
            "cwd": str(workspace),
            "mode": mode,
            "truncated": truncated,
            "before": before,
        }
        pending_path = self.pending_dir / f"{pending_id}.json"
        pending_path.write_text(json.dumps(record), encoding="utf-8")
        self._chmod(pending_path, 0o600)
        return pending_id

    def _find_pending(self, payload: dict,
                      workspace: Path) -> Optional[dict]:
        if not self.pending_dir.exists():
            return None
        session = str(payload.get("session_id") or "")
        tool = str(payload.get("tool_name") or "")
        tool_use_id = str(payload.get("tool_use_id") or "")
        candidates = []
        for path in self.pending_dir.glob("*.json"):
            if path.is_symlink():
                continue  # planted pending snapshot; never read it
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            rec["_file"] = str(path)
            candidates.append(rec)
        candidates.sort(key=lambda r: r.get("ts", 0))
        if tool_use_id:
            for rec in candidates:
                if rec.get("tool_use_id") == tool_use_id:
                    return rec
            # A post hook naming its call must never consume another
            # call's snapshot: only a pre hook that sent no id is a
            # legitimate fallback.
            candidates = [r for r in candidates
                          if not r.get("tool_use_id")]
        matches = [r for r in candidates
                   if r.get("session") == session and r.get("tool") == tool]
        if not matches:
            return None
        targets = {str(p) for p in self._targets(payload, workspace)
                   if not self._is_own_state(p)}
        if targets:
            # Parallel calls of one tool finish in any order, and
            # session+tool alone cannot tell them apart: taking the
            # newest pending let one call's post hook consume the
            # other's snapshot, so the second call's edit was never
            # recorded at all (reproduced with two parallel Writes).
            # The post payload names its targets; match on those,
            # and refuse to steal a snapshot that names other paths.
            exact = [r for r in matches
                     if targets <= set(r.get("before") or {})]
            if exact:
                return exact[0]
            overlap = [r for r in matches
                       if targets & set(r.get("before") or {})]
            if overlap:
                return max(overlap, key=lambda r: len(
                    targets & set(r.get("before") or {})))
            return None
        return matches[-1]

    def record_post(self, payload: dict) -> Optional[dict]:
        workspace = Path(payload.get("cwd") or os.getcwd()).expanduser()
        self._check_outside(workspace)
        # Claim the pending snapshot under the journal lock: two
        # post hooks racing for one call (a duplicate delivery, a
        # retried hook) would otherwise both find it and append
        # duplicate entries for one tool call.
        with self._locked():
            pending = self._find_pending(payload, workspace)
            if pending is not None:
                try:
                    Path(pending["_file"]).unlink()
                except OSError:
                    pass
        if pending is None:
            entry = {
                "type": "entry", "id": uuid.uuid4().hex[:12],
                "ts": time.time(),
                "session": str(payload.get("session_id") or ""),
                "tool": str(payload.get("tool_name") or "unknown"),
                "cwd": str(workspace), "changes": [],
                "note": "post hook with no matching pre hook; not undoable",
            }
            self._append(entry)
            return entry
        before: dict[str, dict] = pending.get("before") or {}
        # Pending snapshots written before own-state filtering (or
        # by hand) must not turn recorder files into changes.
        before = {p: snap for p, snap in before.items()
                  if not self._is_own_state(Path(p))}
        if pending.get("mode") == "manifest":
            after, _ = self._manifest(workspace, store_blobs=False)
            paths = sorted(set(before) | set(after))
        else:
            after = {p: self._snapshot_file(Path(p), store_blob=False)
                     for p in before}
            paths = sorted(before)
        changes = []
        for path in paths:
            b = before.get(path) or {"hash": None, "blob": None, "absent": True}
            a = after.get(path) or {"hash": None, "blob": None, "absent": True}
            if b.get("hash") == a.get("hash") and \
                    bool(b.get("absent")) == bool(a.get("absent")) and \
                    b.get("mode") == a.get("mode") and \
                    b.get("symlink") == a.get("symlink") and \
                    bool(b.get("dir")) == bool(a.get("dir")) and \
                    b.get("special") == a.get("special") and \
                    b.get("nlink") == a.get("nlink") and \
                    b.get("link_id") == a.get("link_id") and \
                    b.get("mtime_ns") == a.get("mtime_ns") and \
                    b.get("xattrs_digest") == a.get("xattrs_digest") and \
                    b.get("target_mtime_ns") == a.get("target_mtime_ns") and \
                    owner_tuple(b.get("owner")) == owner_tuple(a.get("owner")) and \
                    b.get("flags") == a.get("flags"):
                continue
            changes.append({
                "path": path,
                "before_hash": b.get("hash"),
                "before_blob": b.get("blob"),
                "before_absent": bool(b.get("absent")),
                "before_oversize": bool(b.get("oversize")),
                "before_mode": b.get("mode"),
                "before_symlink": b.get("symlink"),
                "before_dir": bool(b.get("dir")),
                "before_special": b.get("special"),
                "before_nlink": b.get("nlink"),
                "before_link_id": b.get("link_id"),
                "before_mtime_ns": b.get("mtime_ns"),
                "before_xattrs": b.get("xattrs"),
                "before_xattrs_digest": b.get("xattrs_digest"),
                "before_xattrs_oversize": bool(b.get("xattrs_oversize")),
                "before_target_mtime_ns": b.get("target_mtime_ns"),
                "before_owner": (list(owner_tuple(b.get("owner")))
                                 if b.get("owner") else None),
                "before_flags": b.get("flags"),
                "before_parent_resolved": (
                    b.get("parent_resolved")
                    or a.get("parent_resolved")),
                "after_hash": a.get("hash"),
                "after_absent": bool(a.get("absent")),
                "after_mode": a.get("mode"),
                "after_symlink": a.get("symlink"),
                "after_dir": bool(a.get("dir")),
                "after_special": a.get("special"),
                "after_nlink": a.get("nlink"),
                "after_link_id": a.get("link_id"),
                "after_mtime_ns": a.get("mtime_ns"),
                "after_xattrs_digest": a.get("xattrs_digest"),
                "after_target_mtime_ns": a.get("target_mtime_ns"),
                "after_owner": (list(owner_tuple(a.get("owner")))
                                if a.get("owner") else None),
                "after_flags": a.get("flags"),
            })
        entry = {
            "type": "entry", "id": pending["id"], "ts": time.time(),
            "session": pending.get("session", ""),
            "tool": pending.get("tool", "unknown"),
            "cwd": pending.get("cwd", str(workspace)),
            "mode": pending.get("mode", "targets"),
            "truncated": bool(pending.get("truncated")),
            "changes": changes,
        }
        self._append(entry)
        try:
            Path(pending["_file"]).unlink()
        except OSError:
            pass
        return entry

    # -- log / undo ----------------------------------------------------
    def entries(self, session: str = "") -> list[dict]:
        undone = {r.get("entry") for r in self.records()
                   if r.get("type") == "undo"}
        out = []
        for rec in self.records():
            if rec.get("type") != "entry":
                continue
            if session and rec.get("session") != session:
                continue
            rec = dict(rec)
            rec["undone"] = rec.get("id") in undone
            out.append(rec)
        return out

    def _resolve_entry(self, ref: str) -> dict:
        entries = self.entries()
        if not entries:
            raise LookupError("journal is empty")
        if ref in ("last", ""):
            for entry in reversed(entries):
                if entry.get("changes") and not entry.get("undone"):
                    return entry
            raise LookupError("no undoable entry in journal")
        exact = [e for e in entries if e.get("id") == ref]
        if exact:
            return exact[-1]
        prefix = [e for e in entries if str(e.get("id", "")).startswith(ref)]
        if len(prefix) == 1:
            return prefix[0]
        raise LookupError(f"no journal entry matches {ref!r}")

    @staticmethod
    def _clear_path(path: Path) -> None:
        """Remove a file, link, special file, or empty directory.

        A non-empty directory raises OSError: undo never recursively
        deletes contents it did not journal (a human may have added
        files inside a directory the agent created)."""
        if path.is_symlink() or path.is_file() \
                or special_type(path) is not None:
            path.unlink()
        elif path.is_dir():
            path.rmdir()

    def _hardlink_sibling(self, change: dict,
                          changes: list[dict]) -> Optional[Path]:
        """A surviving in-entry link to the same inode, if any."""
        link = change.get("before_link_id")
        if not link:
            return None
        for other in changes:
            if other is change or other.get("before_link_id") != link:
                continue
            sibling = Path(other["path"])
            if sibling.is_file() and not sibling.is_symlink():
                snap = self._snapshot_file(sibling, store_blob=False)
                if snap.get("hash") == change.get("before_hash"):
                    return sibling
        return None

    @staticmethod
    def _nlink_only(change: dict) -> bool:
        return (change.get("before_nlink") != change.get("after_nlink")
                and change.get("before_hash") == change.get("after_hash")
                and bool(change.get("before_absent"))
                == bool(change.get("after_absent"))
                and change.get("before_mode") == change.get("after_mode")
                and change.get("before_symlink")
                == change.get("after_symlink")
                and bool(change.get("before_dir"))
                == bool(change.get("after_dir"))
                and change.get("before_special")
                == change.get("after_special")
                and change.get("before_mtime_ns")
                == change.get("after_mtime_ns")
                and change.get("before_xattrs_digest")
                == change.get("after_xattrs_digest")
                and change.get("before_target_mtime_ns")
                == change.get("after_target_mtime_ns")
                and owner_tuple(change.get("before_owner"))
                == owner_tuple(change.get("after_owner"))
                and change.get("before_flags")
                == change.get("after_flags"))

    @staticmethod
    def _parent_swapped(change: dict, entry: dict,
                        path: Path) -> Optional[str]:
        """Why undoing this change would act through a swapped
        parent directory, or None.

        The conflict checks snapshot the path as it resolves now,
        so a parent directory replaced by a symlink to elsewhere
        (with a planted file matching the after-state) passes them
        and the restore or delete lands outside the workspace.
        Entries that recorded where the parent resolved before the
        tool ran are judged against that: a parent symlink that
        was already there resolves the same and undoes normally,
        a swapped one does not. Legacy entries without the field
        fall back to refusing a symlinked ancestor below the
        recorded workspace. ``--force`` overrides conflicts, never
        this, same as the broken-chain and own-state refusals.
        """
        recorded = change.get("before_parent_resolved")
        if recorded:
            try:
                current = str(path.parent.resolve())
            except (OSError, RuntimeError):
                current = None
            if current != recorded:
                return (f"{path} (parent directory now resolves to "
                        f"{current}, not {recorded} as recorded; "
                        f"undo would act through a swapped parent, "
                        f"not undoable)")
            return None
        cwd = entry.get("cwd")
        if not cwd:
            return None
        try:
            rel = Path(os.path.abspath(path)).relative_to(
                Path(os.path.abspath(cwd)))
        except ValueError:
            return None
        ancestor = Path(os.path.abspath(cwd))
        for part in rel.parts[:-1]:
            ancestor = ancestor / part
            if ancestor.is_symlink():
                return (f"{path} (parent directory {ancestor} is "
                        f"a symlink; undo would act through it, "
                        f"not undoable)")
        return None

    def undo(self, ref: str = "last", force: bool = False) -> UndoReport:
        self._require_intact_chain("undo")
        entry = self._resolve_entry(ref)
        report = UndoReport(entry_id=entry["id"],
                            already_undone=bool(entry.get("undone")))
        if report.already_undone and not force:
            return report
        changes = entry.get("changes") or []
        # Link-count-only changes judge last: deleting a planted
        # hardlink (or relinking a deleted one) is what restores
        # the sibling's count, whichever path sorts first.
        ordered = ([c for c in reversed(changes)
                    if not self._nlink_only(c)]
                   + [c for c in reversed(changes)
                      if self._nlink_only(c)])
        for change in ordered:
            path = Path(change["path"])
            if self._is_own_state(path):
                # Legacy entries recorded before own-state
                # filtering: undo must never rewrite the journal
                # it is reading from.
                report.conflicts.append(
                    f"{path} (inside the journal root; recorder "
                    f"state is not undoable)")
                continue
            swapped = self._parent_swapped(change, entry, path)
            if swapped is not None:
                report.conflicts.append(swapped)
                continue
            current = self._snapshot_file(path, store_blob=False)
            cur_hash = current.get("hash")
            cur_absent = bool(current.get("absent"))
            # Legacy entries carry no after_mode/after_symlink; only
            # judge those when the entry recorded them, so old
            # journals still undo.
            mode_diverged = ("after_mode" in change
                             and current.get("mode") != change.get("after_mode"))
            link_diverged = ("after_symlink" in change
                             and current.get("symlink")
                             != change.get("after_symlink"))
            dir_diverged = ("after_dir" in change
                            and bool(current.get("dir"))
                            != bool(change.get("after_dir")))
            special_diverged = ("after_special" in change
                                and current.get("special")
                                != change.get("after_special"))
            inode_diverged = (
                "after_link_id" in change
                and not self._nlink_only(change)
                and change.get("after_link_id") is not None
                and current.get("link_id") != change.get("after_link_id"))
            # A later human touch / xattr edit is a conflict, same
            # rule as a later human chmod: the after-image was
            # captured after the tool ran, so divergence is not the
            # agent's state. Legacy entries without the fields are
            # not judged on them.
            owner_diverged = (
                "after_owner" in change
                and owner_tuple(current.get("owner"))
                != owner_tuple(change.get("after_owner")))
            meta_diverged = (
                ("after_mtime_ns" in change
                 and change.get("after_mtime_ns") is not None
                 and current.get("mtime_ns")
                 != change.get("after_mtime_ns"))
                or ("after_xattrs_digest" in change
                    and change.get("after_xattrs_digest") is not None
                    and current.get("xattrs_digest")
                    != change.get("after_xattrs_digest"))
                or ("after_target_mtime_ns" in change
                    and change.get("after_target_mtime_ns") is not None
                    and current.get("target_mtime_ns")
                    != change.get("after_target_mtime_ns"))
                or ("after_flags" in change
                    and change.get("after_flags") is not None
                    and current.get("flags")
                    != change.get("after_flags")))
            meta_at_before = (
                (change.get("before_mtime_ns") is None
                 or current.get("mtime_ns")
                 == change.get("before_mtime_ns"))
                and (change.get("before_xattrs_digest") is None
                     or current.get("xattrs_digest")
                     == change.get("before_xattrs_digest"))
                and (change.get("before_target_mtime_ns") is None
                     or current.get("target_mtime_ns")
                     == change.get("before_target_mtime_ns"))
                and ("before_flags" not in change
                     or change.get("before_flags") is None
                     or current.get("flags")
                     == change.get("before_flags")))
            if not self._nlink_only(change) and \
                    cur_hash == change.get("before_hash") and \
                    cur_absent == bool(change.get("before_absent")) and \
                    current.get("mode") == change.get("before_mode") and \
                    current.get("symlink") == change.get("before_symlink") and \
                    bool(current.get("dir")) == bool(change.get("before_dir")) and \
                    current.get("special") == change.get("before_special") and \
                    meta_at_before and \
                    ("before_owner" not in change
                     or owner_tuple(current.get("owner"))
                     == owner_tuple(change.get("before_owner"))) and \
                    (not change.get("before_link_id")
                     or current.get("link_id")
                     == change.get("before_link_id")):
                # Already at before-state: a sibling entry for the
                # same hardlinked inode restored it, or a partial
                # undo is being retried.
                report.restored.append(str(path))
                continue
            if not force and (cur_hash != change.get("after_hash")
                              or cur_absent != bool(change.get("after_absent"))
                              or mode_diverged or link_diverged
                              or dir_diverged or special_diverged
                              or inode_diverged or meta_diverged
                              or owner_diverged):
                report.conflicts.append(str(path))
                continue
            if self._nlink_only(change):
                if current.get("nlink") == change.get("before_nlink"):
                    report.restored.append(str(path))
                elif (change.get("after_nlink") or 0) > \
                        (change.get("before_nlink") or 0):
                    report.conflicts.append(
                        f"{path} (hardlink added outside the journal; "
                        f"link count {current.get('nlink')} != "
                        f"{change.get('before_nlink')}, not undoable)")
                else:
                    report.conflicts.append(
                        f"{path} (hardlink removed outside the journal; "
                        f"link count {current.get('nlink')} != "
                        f"{change.get('before_nlink')}, not undoable)")
                continue
            # Immutable/append bits the before-state does not carry
            # block every restore step below (writes, chmod, unlink
            # itself); clear them first, or name the conflict and
            # leave the file untouched when this process cannot.
            # A created path (absent/symlink/special before) carries
            # no recorded flags, so any blocking bit now is the
            # agent's and clears the same way. Legacy entries
            # without the field are never judged or stripped.
            if "before_flags" in change:
                wanted_flags = change.get("before_flags")
                if change.get("before_absent") \
                        or change.get("before_symlink") is not None \
                        or change.get("before_special"):
                    wanted_flags = 0
                try:
                    clear_blocking_flags(path, wanted_flags)
                except OSError:
                    report.conflicts.append(
                        f"{path} (inode flags "
                        f"{current.get('flags'):#x} cannot be cleared "
                        f"by this process, not undoable)"
                        if isinstance(current.get("flags"), int)
                        else str(path))
                    continue
            before_link = change.get("before_symlink")
            if before_link is not None:
                if before_link == change.get("after_symlink") and \
                        (change.get("before_hash")
                         != change.get("after_hash")
                         or change.get("before_target_mtime_ns")
                         != change.get("after_target_mtime_ns")):
                    # Same link, different target bytes or target
                    # mtime: a write/touch through the link. Target
                    # bytes are never stored, so this is recorded,
                    # not undoable.
                    report.conflicts.append(
                        f"{path} (write through symlink to "
                        f"{before_link}; target before-image not "
                        f"stored, not undoable)")
                    continue
                try:
                    if current.get("symlink") != before_link:
                        self._clear_path(path)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.symlink_to(before_link)
                    restore_owner(path, change.get("before_owner"))
                    restore_meta(path, change.get("before_mtime_ns"),
                                 None, follow_symlinks=False)
                    report.restored.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            if change.get("before_special"):
                kind = change["before_special"]
                if kind != "fifo":
                    # A socket or device node cannot be recreated
                    # by undo; say so instead of claiming success.
                    report.conflicts.append(
                        f"{path} (was a {kind}; special files other "
                        f"than FIFOs cannot be recreated, not undoable)")
                    continue
                try:
                    if current.get("special") != "fifo":
                        self._clear_path(path)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        os.mkfifo(path)
                    restore_owner(path, change.get("before_owner"))
                    before_mode = change.get("before_mode")
                    if before_mode is not None and os.name == "posix":
                        path.chmod(before_mode)
                    if change.get("before_xattrs_oversize"):
                        raise OSError("xattrs oversize")
                    restore_meta(path, change.get("before_mtime_ns"),
                                 change.get("before_xattrs"))
                    report.restored.append(str(path))
                except (OSError, AttributeError):
                    report.conflicts.append(str(path))
                continue
            if change.get("before_dir"):
                try:
                    if path.is_dir() and not path.is_symlink():
                        pass  # mode-only change; chmod below
                    else:
                        self._clear_path(path)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.mkdir()
                    restore_owner(path, change.get("before_owner"))
                    before_mode = change.get("before_mode")
                    if before_mode is not None and os.name == "posix":
                        path.chmod(before_mode)
                    if change.get("before_xattrs_oversize"):
                        raise OSError("xattrs oversize")
                    restore_meta(path, None,
                                 change.get("before_xattrs"))
                    restore_flags(path, change.get("before_flags"))
                    report.restored.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            if change.get("before_absent"):
                try:
                    self._clear_path(path)
                    if os.path.lexists(path):
                        report.conflicts.append(str(path))
                    else:
                        report.deleted.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            before_mode = change.get("before_mode")
            blob = change.get("before_blob")
            sibling = self._hardlink_sibling(change, changes)
            if sibling is not None and \
                    current.get("link_id") != change.get("before_link_id"):
                # Deleted or replaced hardlink with a surviving
                # sibling: relink the same inode instead of writing
                # a copy that silently breaks the link.
                try:
                    self._clear_path(path)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    os.link(sibling, path)
                    restore_flags(path, change.get("before_flags"))
                    report.restored.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            if cur_hash == change.get("before_hash") \
                    and path.is_file() and not path.is_symlink() \
                    and (not change.get("before_link_id")
                         or current.get("link_id")
                         == change.get("before_link_id")):
                # Bytes already the before bytes: mode/mtime/xattrs
                # are the whole undo (touch-only, chmod-only, or an
                # edit the agent reverted). Restore metadata in
                # place, preserving the inode, no blob needed, so
                # oversize and hardlinked files undo here too.
                if change.get("before_xattrs_oversize") and \
                        current.get("xattrs_digest") != \
                        change.get("before_xattrs_digest"):
                    report.conflicts.append(
                        f"{path} (xattrs over "
                        f"{MAX_XATTR_BYTES} bytes; values not stored, "
                        f"not undoable)")
                    continue
                try:
                    restore_owner(path, change.get("before_owner"))
                    if before_mode is not None and os.name == "posix":
                        path.chmod(before_mode)
                    restore_meta(path, change.get("before_mtime_ns"),
                                 change.get("before_xattrs"))
                    restore_flags(path, change.get("before_flags"))
                    report.restored.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            if not blob or change.get("before_oversize"):
                if change.get("before_link_id"):
                    report.conflicts.append(
                        f"{path} (hardlinked file; before-image not "
                        f"stored because another link may live "
                        f"outside the workspace, not undoable)")
                else:
                    report.conflicts.append(
                        f"{path} (before-image not stored: oversize)")
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", str(blob)) or \
                    (self.blobs / blob).is_symlink():
                # Blob names are content hashes txguard minted; a
                # path-shaped or symlinked reference would copy
                # bytes from outside the journal into the workspace.
                report.conflicts.append(
                    f"{path} (invalid blob reference; not undoable)")
                continue
            data = read_capped(self.blobs / blob, MAX_FILE_BYTES)
            if data is None or _sha(data) != change.get("before_hash"):
                report.conflicts.append(f"{path} (blob hash mismatch)")
                continue
            if change.get("before_link_id") and not force and \
                    current.get("link_id") != change.get("before_link_id"):
                report.conflicts.append(
                    f"{path} (hardlink identity changed; restoring "
                    f"bytes would break the link, not undoable)")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_file() and not path.is_symlink() and (
                    (change.get("before_link_id") and
                     current.get("link_id")
                     == change.get("before_link_id"))
                    or change.get("before_xattrs_oversize")):
                # Same inode: write in place so every link sees the
                # restored bytes, instead of replacing the path and
                # leaving the other links modified. Oversize-xattr
                # files also write in place: replacing the inode
                # would destroy xattrs whose prior values were not
                # stored (named as a conflict below).
                with path.open("r+b") as fh:
                    fh.seek(0)
                    fh.truncate()
                    fh.write(data)
            else:
                if path.is_dir() and not path.is_symlink():
                    try:
                        path.rmdir()  # file swapped for an empty dir
                    except OSError:
                        report.conflicts.append(str(path))
                        continue
                elif special_type(path) is not None:
                    self._clear_path(path)  # file swapped for a FIFO
                tmp = path.with_name(
                    f".{path.name}.txguard-{uuid.uuid4().hex[:8]}")
                tmp.write_bytes(data)
                tmp.replace(path)
            try:
                restore_owner(path, change.get("before_owner"))
            except OSError:
                report.conflicts.append(
                    f"{path} (bytes restored; ownership "
                    f"{change.get('before_owner')} cannot be handed "
                    f"back by this process, not undoable)")
                continue
            if before_mode is not None and os.name == "posix":
                path.chmod(before_mode)
            try:
                restore_meta(path, change.get("before_mtime_ns"),
                             change.get("before_xattrs"))
                restore_flags(path, change.get("before_flags"))
            except OSError:
                report.conflicts.append(str(path))
                continue
            if change.get("before_xattrs_oversize") and \
                    change.get("before_xattrs_digest") != \
                    change.get("after_xattrs_digest"):
                report.conflicts.append(
                    f"{path} (bytes restored; xattrs over "
                    f"{MAX_XATTR_BYTES} bytes were not stored, "
                    f"not undoable)")
                continue
            report.restored.append(str(path))
        if report.clean:
            self._append({"type": "undo", "entry": entry["id"],
                          "ts": time.time(), "force": force})
        return report


    def stats(self) -> dict:
        """Read-only journal summary for `txguard doctor`."""
        blobs = ([p for p in self.blobs.iterdir()
                  if p.is_file() and not p.is_symlink()]
                 if self.blobs.exists() and not self.blobs.is_symlink()
                 else [])
        pending = ([p for p in self.pending_dir.glob("*.json")
                    if not p.is_symlink()]
                   if self.pending_dir.exists()
                   and not self.pending_dir.is_symlink() else [])
        oldest = None
        for path in pending:
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
                ts = rec.get("ts")
            except (OSError, json.JSONDecodeError):
                ts = None
            if isinstance(ts, (int, float)):
                age = time.time() - ts
                oldest = age if oldest is None else max(oldest, age)
        def mode(path: Path) -> Optional[int]:
            if path.is_symlink():
                return None
            try:
                return stat.S_IMODE(path.stat().st_mode)
            except OSError:
                return None
        links = self.tree_links()
        if links:
            chain = {"ok": False, "lines": 0, "chained": 0,
                     "legacy": 0, "broken_line": None,
                     "reason": "journal tree entry is a symlink: "
                               + ", ".join(links)}
            entry_count = 0
        else:
            chain = self.verify_chain()
            entry_count = len(self.entries())
        return {
            "root": str(self.root),
            "root_exists": self.root.exists(),
            "root_mode": mode(self.root),
            "log_mode": mode(self.log_path),
            "tree_links": links,
            "entries": entry_count,
            "blob_count": len(blobs),
            "blob_bytes": sum(p.stat().st_size for p in blobs),
            "pending_count": len(pending),
            "oldest_pending_age_s": oldest,
            "chain": chain,
        }


def hooks_config(command: str = "txguard") -> dict:
    """Claude Code settings fragment wiring the recorder hooks."""
    matcher = "Write|Edit|MultiEdit|NotebookEdit|Bash"
    def hook(phase: str) -> list[dict]:
        return [{"matcher": matcher,
                 "hooks": [{"type": "command",
                            "command": f"{command} hook {phase}"}]}]
    return {"hooks": {"PreToolUse": hook("pre"), "PostToolUse": hook("post")}}


def git_control_paths(gitdir: Path) -> list[Path]:
    """Executable/config surface of a .git directory (see Journal)."""
    return Journal._git_control_paths(gitdir)
