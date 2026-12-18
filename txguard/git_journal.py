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
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .journal import link_id, special_type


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
            return GitSnapshot(oid=None, symlink=os.readlink(path))
        if path.is_dir():
            return GitSnapshot(
                oid=None, directory=True,
                mode=(stat.S_IMODE(path.stat().st_mode)
                      if os.name == "posix" else None))
        special = special_type(path)
        if special is not None:
            # Never hash-object a FIFO: reading it blocks.
            return GitSnapshot(
                oid=None, special=special,
                mode=(stat.S_IMODE(path.lstat().st_mode)
                      if os.name == "posix" else None))
        if not path.is_file():
            return GitSnapshot(oid=None)
        oid = self._git("hash-object", "-w", "--no-filters", "--", str(path)).stdout.decode().strip()
        st = path.stat()
        executable = bool(st.st_mode & stat.S_IXUSR)
        mode = stat.S_IMODE(st.st_mode) if os.name == "posix" else None
        return GitSnapshot(oid=oid, executable=executable, mode=mode,
                           nlink=st.st_nlink, link_id=link_id(st))

    def oid_of(self, path: Path) -> Optional[str]:
        """Blob id the file's current bytes would have, writing nothing."""
        if not path.is_file():
            return None
        return self._git("hash-object", "--no-filters", "--", str(path)).stdout.decode().strip()

    def read(self, snapshot: GitSnapshot) -> Optional[bytes]:
        if snapshot.oid is None:
            return None
        return self._git("cat-file", "blob", snapshot.oid).stdout

    def matches(self, path: Path, snapshot: GitSnapshot,
                include_mode: bool = True) -> bool:
        """Exact state check without loading either side into memory
        beyond git's own hashing. ``include_mode=False`` compares
        bytes only: core rollback uses that for the after-image, so
        an agent chmod after its last write is undone rather than
        misread as a concurrent human edit (bytes still conflict)."""
        if snapshot.symlink is not None:
            return path.is_symlink() and os.readlink(path) == snapshot.symlink
        if snapshot.directory:
            if path.is_symlink() or not path.is_dir():
                return False
            if include_mode and snapshot.mode is not None \
                    and os.name == "posix":
                return stat.S_IMODE(path.stat().st_mode) == snapshot.mode
            return True
        if snapshot.special is not None:
            if special_type(path) != snapshot.special:
                return False
            if include_mode and snapshot.mode is not None \
                    and os.name == "posix":
                return stat.S_IMODE(path.lstat().st_mode) == snapshot.mode
            return True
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
        if include_mode and snapshot.mode is not None and os.name == "posix":
            return stat.S_IMODE(path.stat().st_mode) == snapshot.mode
        return True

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
        if snapshot.directory:
            if not path.is_dir() or path.is_symlink():
                self._clear(path)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.mkdir()
            if snapshot.mode is not None and os.name == "posix":
                path.chmod(snapshot.mode)
            return
        if snapshot.symlink is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._clear(path)
            path.symlink_to(snapshot.symlink)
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
            if snapshot.mode is not None and os.name == "posix":
                path.chmod(snapshot.mode)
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
        path.write_bytes(self.read(snapshot) or b"")
        if os.name == "posix":
            if snapshot.mode is not None:
                path.chmod(snapshot.mode)
            else:  # legacy snapshot: executable bit only
                mode = path.stat().st_mode
                if snapshot.executable:
                    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                else:
                    path.chmod(mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

    def diff(self, rel: str, prior: GitSnapshot, current: Path) -> str:
        """Unified diff from the snapshot to the file's current state."""
        if prior.symlink is not None or current.is_symlink():
            before_link = prior.symlink
            after_link = os.readlink(current) if current.is_symlink() else None
            if before_link == after_link:
                return ""
            return (f"symlink {rel}: {before_link!r} -> {after_link!r}\n")
        before = self.read(prior)
        after = current.read_bytes() if current.is_file() else None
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
