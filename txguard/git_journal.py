"""Git-backed file journal for large workspaces (issue #3).

The in-memory journal keeps prior and after bytes for every touched
file. That is exact but wasteful when an agent edits large files:
the same bytes may already live in the repository's object store.

This backend stores snapshots as git blob objects instead:

- ``snapshot(path)`` runs ``git hash-object -w --no-filters`` on the
  file. ``--no-filters`` is load-bearing: without it, hash-object
  applies the repo's clean filter, so under ``core.autocrlf=true``
  (the Windows Git default) a CRLF file would snapshot as its LF
  normalization and rollback would restore different bytes than the
  agent started from. Git deduplicates by content, so snapshotting
  a 50 MB file whose exact bytes are already committed costs one
  hash, not 50 MB of RAM; in an autocrlf repo the committed LF blob
  and the CRLF working-tree bytes are different blobs, so that
  dedupe does not apply there. Untracked files work the same way;
  a missing file snapshots as ``None``.
- Nothing user-visible moves. No stash entry, no index write, no
  HEAD or reflog change: blob objects are unreachable until rollback
  reads them back with ``git cat-file``. History is never rewritten
  and files outside the transaction are never touched.
- The full POSIX permission mode is recorded alongside the blob id
  (git itself only tracks the executable bit, so the mode lives in
  the snapshot, not the object store) and restored on rollback. A
  mode-only change (``chmod`` with no byte change) therefore counts
  as a change, and a concurrent human ``chmod`` after the agent's
  edit is a conflict, not something rollback silently overwrites.
  On non-POSIX platforms the mode is not recorded.
- ``diff(rel, prior, current)`` renders a real unified diff between
  the snapshot blob and current bytes via ``git diff --no-index``
  semantics implemented with difflib, so binary content is reported
  as binary instead of dumped.

A symlink snapshots as its target text, never followed, and
restores as a link; a write through a link journals the in-workspace
target as its own file (see core Guard).

Honest limits: snapshot blobs stay in ``.git/objects`` as unreachable
objects until ``git gc`` prunes them; a file that is not inside a
git work tree cannot use this backend.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .journal import (clear_blocking_flags, flags_state, link_id,
                      link_mtime_ns, owner_state, read_capped,
                      restore_flags, restore_meta, restore_owner,
                      special_type, xattr_state)

# Diffs load both sides; past this, report difference without
# loading (restore/snapshot/matches stream at any size).
DIFF_MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class GitSnapshot:
    """One file's prior (or after) state as a git blob reference."""

    oid: Optional[str]  # None means absent, unless symlink/dir is set
    executable: bool = False
    mode: Optional[int] = None  # POSIX permission bits, if recorded
    symlink: Optional[str] = None  # link target text; oid stays None
    directory: bool = False  # a directory (existence + mode); oid None
    special: Optional[str] = None  # fifo/socket/device kind; oid None
    nlink: Optional[int] = None  # hardlink count of a regular file
    link_id: Optional[str] = None  # opaque inode identity if nlink > 1
    mtime_ns: Optional[int] = None  # file/link/special mtime (not dir)
    xattrs: Optional[tuple] = None  # stored user.* (name, b64) pairs
    xattrs_digest: Optional[str] = None  # detects oversize changes
    xattrs_oversize: bool = False  # values over cap: detected only
    owner: Optional[tuple] = None  # (uid, gid); chown is state too
    flags: Optional[int] = None  # journaled inode flags (chattr)


class GitJournal:
    """Blob-object snapshot store rooted in an existing git work tree."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        top = self._git("rev-parse", "--show-toplevel", check=False)
        if top.returncode != 0:
            raise ValueError(
                f"{self.root} is not inside a git work tree; "
                "the git journal backend needs one"
            )
        self.toplevel = Path(top.stdout.decode().strip()).resolve()
        if self.root != self.toplevel and self.toplevel not in self.root.parents:
            raise ValueError(f"{self.root} is outside git work tree {self.toplevel}")
        # Recorded so callers can prove the backend never moved HEAD.
        # None on an unborn branch (fresh repo, no commits yet).
        head = self._git("rev-parse", "--verify", "-q", "HEAD", check=False)
        self.head_at_open: Optional[str] = (
            head.stdout.decode().strip() if head.returncode == 0 else None
        )

    # ------------------------------------------------ git plumbing

    def _git(self, *args: str, input_bytes: bytes | None = None,
             check: bool = True) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        # Never let a caller's GIT_INDEX_FILE / GIT_DIR redirect our
        # plumbing into someone else's index or repository.
        for var in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE"):
            env.pop(var, None)
        result = subprocess.run(
            ["git", "-C", str(self.root), *args],
            input=input_bytes,
            capture_output=True,
            env=env,
        )
        if check and result.returncode != 0:
            raise RuntimeError(
                f"git {' '.join(args)} failed: "
                f"{result.stderr.decode(errors='replace').strip()}"
            )
        return result

    def head(self) -> Optional[str]:
        result = self._git("rev-parse", "--verify", "-q", "HEAD", check=False)
        return result.stdout.decode().strip() if result.returncode == 0 else None

    # ------------------------------------------------ snapshots

    def snapshot(self, path: Path) -> GitSnapshot:
        """Store the file's current bytes as a blob; None if absent.
        A symlink records its target text instead, never followed:
        the target's bytes are not copied into the object store."""
        if path.is_symlink():
            return GitSnapshot(oid=None, symlink=os.readlink(path),
                               owner=owner_state(path),
                               mtime_ns=link_mtime_ns(path))
        if path.is_dir():
            stored, digest, oversize = xattr_state(path)
            return GitSnapshot(
                oid=None, directory=True, xattrs=stored,
                owner=owner_state(path), flags=flags_state(path),
                xattrs_digest=digest, xattrs_oversize=oversize,
                mode=(stat.S_IMODE(path.stat().st_mode)
                      if os.name == "posix" else None))
        special = special_type(path)
        if special is not None:
            # Never hash-object a FIFO: reading it blocks.
            stored, digest, oversize = xattr_state(path)
            return GitSnapshot(
                oid=None, special=special, owner=owner_state(path),
                mtime_ns=path.lstat().st_mtime_ns, xattrs=stored,
                xattrs_digest=digest, xattrs_oversize=oversize,
                mode=(stat.S_IMODE(path.lstat().st_mode)
                      if os.name == "posix" else None))
        if not path.is_file():
            return GitSnapshot(oid=None)
        oid = self._git("hash-object", "-w", "--no-filters", "--", str(path)).stdout.decode().strip()
        st = path.stat()
        executable = bool(st.st_mode & stat.S_IXUSR)
        mode = stat.S_IMODE(st.st_mode) if os.name == "posix" else None
        stored, digest, oversize = xattr_state(path)
        return GitSnapshot(oid=oid, executable=executable, mode=mode,
                           owner=(st.st_uid, st.st_gid)
                           if os.name == "posix" else None,
                           flags=flags_state(path),
                           nlink=st.st_nlink, link_id=link_id(st),
                           mtime_ns=st.st_mtime_ns, xattrs=stored,
                           xattrs_digest=digest,
                           xattrs_oversize=oversize)

    def oid_of(self, path: Path) -> Optional[str]:
        """Blob id the file's current bytes would have, writing nothing."""
        if not path.is_file():
            return None
        return self._git("hash-object", "--no-filters", "--", str(path)).stdout.decode().strip()

    def read(self, snapshot: GitSnapshot) -> Optional[bytes]:
        if snapshot.oid is None:
            return None
        return self._git("cat-file", "blob", snapshot.oid).stdout

    def _cat_file(self, oid: str) -> subprocess.Popen:
        env = dict(os.environ)
        for var in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE"):
            env.pop(var, None)
        return subprocess.Popen(
            ["git", "-C", str(self.root), "cat-file", "blob", oid],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)

    def size_of(self, snapshot: GitSnapshot) -> Optional[int]:
        if snapshot.oid is None:
            return None
        out = self._git("cat-file", "-s", snapshot.oid).stdout
        return int(out.decode().strip())

    def sha256_of(self, snapshot: GitSnapshot) -> Optional[str]:
        """SHA-256 of the blob, streamed (hardlink sibling check
        without loading a large prior file into memory)."""
        if snapshot.oid is None:
            return None
        h = hashlib.sha256()
        proc = self._cat_file(snapshot.oid)
        assert proc.stdout is not None
        with proc.stdout:
            while chunk := proc.stdout.read(1_048_576):
                h.update(chunk)
        proc.stderr.close() if proc.stderr else None
        if proc.wait() != 0:
            raise RuntimeError("git cat-file failed")
        return h.hexdigest()

    def write_to(self, snapshot: GitSnapshot, path: Path) -> None:
        """Stream the blob to ``path``; never loads it whole."""
        assert snapshot.oid is not None
        proc = self._cat_file(snapshot.oid)
        assert proc.stdout is not None
        with proc.stdout, path.open("wb") as fh:
            while chunk := proc.stdout.read(1_048_576):
                fh.write(chunk)
        proc.stderr.close() if proc.stderr else None
        if proc.wait() != 0:
            raise RuntimeError("git cat-file failed")

    def matches(self, path: Path, snapshot: GitSnapshot,
                include_mode: bool = True) -> bool:
        """Exact state check without loading either side into memory
        beyond git's own hashing. ``include_mode=False`` compares
        bytes only: core rollback uses that for the after-image, so
        an agent chmod after its last write is undone rather than
        misread as a concurrent human edit (bytes still conflict)."""
        # include_mode=False is bytes-only: mode/mtime/xattr-only
        # divergence never conflicts in a Guard transaction (an
        # agent touch after its last write is undone, same rule
        # as chmod); exact matches judge all recorded meta.
        if snapshot.symlink is not None:
            if not path.is_symlink() \
                    or os.readlink(path) != snapshot.symlink:
                return False
            if include_mode and snapshot.owner is not None \
                    and owner_state(path) != snapshot.owner:
                return False
            return not include_mode or snapshot.mtime_ns is None \
                or path.lstat().st_mtime_ns == snapshot.mtime_ns
        if snapshot.directory:
            if path.is_symlink() or not path.is_dir():
                return False
            if include_mode and snapshot.mode is not None \
                    and os.name == "posix" \
                    and stat.S_IMODE(path.stat().st_mode) != snapshot.mode:
                return False
            if include_mode and snapshot.owner is not None \
                    and owner_state(path) != snapshot.owner:
                return False
            if include_mode and snapshot.flags is not None \
                    and flags_state(path) != snapshot.flags:
                return False
            return not include_mode \
                or snapshot.xattrs_digest is None \
                or xattr_state(path)[1] == snapshot.xattrs_digest
        if snapshot.special is not None:
            if special_type(path) != snapshot.special:
                return False
            if include_mode and snapshot.mode is not None \
                    and os.name == "posix" \
                    and stat.S_IMODE(path.lstat().st_mode) != snapshot.mode:
                return False
            if include_mode and snapshot.owner is not None \
                    and owner_state(path) != snapshot.owner:
                return False
            return not include_mode or (
                (snapshot.mtime_ns is None
                 or path.lstat().st_mtime_ns == snapshot.mtime_ns)
                and (snapshot.xattrs_digest is None
                     or xattr_state(path)[1] == snapshot.xattrs_digest))
        if snapshot.oid is None:
            return not os.path.lexists(path)
        if path.is_symlink() or not path.is_file() \
                or self.oid_of(path) != snapshot.oid:
            return False
        if snapshot.link_id is not None and \
                link_id(path.stat()) != snapshot.link_id:
            # Same bytes, different inode: the hardlink identity
            # the snapshot recorded is gone.
            return False
        if include_mode and snapshot.mode is not None \
                and os.name == "posix" \
                and stat.S_IMODE(path.stat().st_mode) != snapshot.mode:
            return False
        if include_mode and snapshot.owner is not None \
                and owner_state(path) != snapshot.owner:
            return False
        if include_mode and snapshot.flags is not None \
                and flags_state(path) != snapshot.flags:
            return False
        return not include_mode or (
            (snapshot.mtime_ns is None
             or path.stat().st_mtime_ns == snapshot.mtime_ns)
            and (snapshot.xattrs_digest is None
                 or xattr_state(path)[1] == snapshot.xattrs_digest))

    @staticmethod
    def _clear(path: Path) -> None:
        """Remove a file, link, or empty directory. A non-empty
        directory raises OSError: contents are never recursively
        deleted by a restore."""
        if path.is_symlink() or path.is_file() \
                or special_type(path) is not None:
            path.unlink()
        elif path.is_dir():
            path.rmdir()

    def restore(self, path: Path, snapshot: GitSnapshot) -> None:
        # Blocking flags first: immutable/append the snapshot does
        # not carry would stop the clear/write/chmod below. An
        # absent/symlink/special snapshot records no flags, so any
        # blocking bit on the current file is the agent's.
        clear_blocking_flags(
            path,
            snapshot.flags if snapshot.directory
            or snapshot.oid is not None else 0)
        if snapshot.directory:
            if not path.is_dir() or path.is_symlink():
                self._clear(path)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.mkdir()
            restore_owner(path, snapshot.owner)
            if snapshot.mode is not None and os.name == "posix":
                path.chmod(snapshot.mode)
            restore_meta(path, None, snapshot.xattrs)
            restore_flags(path, snapshot.flags)
            return
        if snapshot.symlink is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._clear(path)
            path.symlink_to(snapshot.symlink)
            restore_owner(path, snapshot.owner)
            restore_meta(path, snapshot.mtime_ns, None,
                         follow_symlinks=False)
            return
        if snapshot.special is not None:
            if snapshot.special != "fifo":
                raise OSError(
                    f"cannot recreate a {snapshot.special}; "
                    "only FIFOs are restorable")
            if special_type(path) != "fifo":
                self._clear(path)
                path.parent.mkdir(parents=True, exist_ok=True)
                os.mkfifo(path)
            restore_owner(path, snapshot.owner)
            if snapshot.mode is not None and os.name == "posix":
                path.chmod(snapshot.mode)
            restore_meta(path, snapshot.mtime_ns, snapshot.xattrs)
            return
        if snapshot.oid is None:
            self._clear(path)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink() or path.is_dir() \
                or special_type(path) is not None:
            # Never write prior bytes through a planted link, and a
            # file swapped for a directory restores over the empty
            # directory only.
            self._clear(path)
        self.write_to(snapshot, path)
        restore_owner(path, snapshot.owner)
        if os.name == "posix":
            if snapshot.mode is not None:
                path.chmod(snapshot.mode)
            else:  # legacy snapshot: executable bit only
                mode = path.stat().st_mode
                if snapshot.executable:
                    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                else:
                    path.chmod(mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        restore_meta(path, snapshot.mtime_ns, snapshot.xattrs)
        restore_flags(path, snapshot.flags)

    def diff(self, rel: str, prior: GitSnapshot, current: Path) -> str:
        """Unified diff from the snapshot to the file's current state."""
        if prior.symlink is not None or current.is_symlink():
            before_link = prior.symlink
            after_link = os.readlink(current) if current.is_symlink() else None
            if before_link == after_link:
                return ""
            return (f"symlink {rel}: {before_link!r} -> {after_link!r}\n")
        before_size = self.size_of(prior)
        after_size = (current.stat().st_size
                      if current.is_file()
                      and not current.is_symlink() else None)
        if (before_size or 0) > DIFF_MAX_BYTES or \
                (after_size or 0) > DIFF_MAX_BYTES:
            if prior.oid is not None and current.is_file() \
                    and not current.is_symlink() \
                    and self.oid_of(current) == prior.oid:
                return ""
            return (f"Files a/{rel} and b/{rel} differ "
                    "(large file, diff omitted)\n")
        before = self.read(prior)
        after = (read_capped(current, DIFF_MAX_BYTES)
                 if current.is_file() else None)
        if before == after:
            return ""
        if (before and b"\x00" in before) or (after and b"\x00" in after):
            return f"Binary files a/{rel} and b/{rel} differ\n"
        lines = difflib.unified_diff(
            (before or b"").decode(errors="replace").splitlines(keepends=True),
            (after or b"").decode(errors="replace").splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
        return "".join(lines)
