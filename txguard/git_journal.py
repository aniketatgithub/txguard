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
- The executable bit is recorded alongside the blob id and restored
  on rollback; other permission bits are not journaled (git itself
  only tracks the executable bit).
- ``diff(rel, prior, current)`` renders a real unified diff between
  the snapshot blob and current bytes via ``git diff --no-index``
  semantics implemented with difflib, so binary content is reported
  as binary instead of dumped.

Honest limits: snapshot blobs stay in ``.git/objects`` as unreachable
objects until ``git gc`` prunes them; symlinks snapshot as their
target's bytes (the link itself is not journaled); a file that is
not inside a git work tree cannot use this backend.
"""

from __future__ import annotations

import difflib
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class GitSnapshot:
    """One file's prior (or after) state as a git blob reference."""

    oid: Optional[str]  # None means the file did not exist
    executable: bool = False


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
        """Store the file's current bytes as a blob; None if absent."""
        if not path.is_file():
            return GitSnapshot(oid=None)
        oid = self._git("hash-object", "-w", "--no-filters", "--", str(path)).stdout.decode().strip()
        executable = bool(path.stat().st_mode & stat.S_IXUSR)
        return GitSnapshot(oid=oid, executable=executable)

    def oid_of(self, path: Path) -> Optional[str]:
        """Blob id the file's current bytes would have, writing nothing."""
        if not path.is_file():
            return None
        return self._git("hash-object", "--no-filters", "--", str(path)).stdout.decode().strip()

    def read(self, snapshot: GitSnapshot) -> Optional[bytes]:
        if snapshot.oid is None:
            return None
        return self._git("cat-file", "blob", snapshot.oid).stdout

    def matches(self, path: Path, snapshot: GitSnapshot) -> bool:
        """Exact state check without loading either side into memory
        beyond git's own hashing."""
        if snapshot.oid is None:
            return not path.exists()
        return path.is_file() and self.oid_of(path) == snapshot.oid

    def restore(self, path: Path, snapshot: GitSnapshot) -> None:
        if snapshot.oid is None:
            if path.is_file():
                path.unlink()
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.read(snapshot) or b"")
        if os.name == "posix":
            mode = path.stat().st_mode
            if snapshot.executable:
                path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            else:
                path.chmod(mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

    def diff(self, rel: str, prior: GitSnapshot, current: Path) -> str:
        """Unified diff from the snapshot to the file's current state."""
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
