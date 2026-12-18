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

import hashlib
import json
import os
import stat
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

MAX_FILE_BYTES = 2_000_000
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
        self._repaired = False

    # -- storage -----------------------------------------------------
    @staticmethod
    def _chmod(path: Path, mode: int) -> None:
        if os.name != "posix":
            return
        try:
            if stat.S_IMODE(path.stat().st_mode) != mode:
                path.chmod(mode)
        except OSError:
            pass

    def _ensure(self) -> None:
        # Before-image blobs are plaintext file bytes (an edited .env
        # included), so the tree is owner-only on POSIX: dirs 0700,
        # files 0600. Existing trees are repaired best-effort on open.
        for directory in (self.root, self.blobs, self.pending_dir):
            directory.mkdir(parents=True, exist_ok=True)
            self._chmod(directory, 0o700)
        if self.log_path.exists():
            self._chmod(self.log_path, 0o600)
        if not self._repaired:  # full child repair once per process
            self._repaired = True
            for directory in (self.blobs, self.pending_dir):
                for child in directory.iterdir():
                    if child.is_file():
                        self._chmod(child, 0o600)

    def _check_outside(self, workspace: Path) -> None:
        root = self.root.resolve()
        ws = workspace.resolve()
        if root == ws or ws in root.parents:
            raise ValueError(
                f"journal root {root} is inside workspace {ws}; "
                "the recorder must live outside the workspace "
                "(set TXGUARD_HOME elsewhere)"
            )

    def _store_blob(self, data: bytes) -> str:
        digest = _sha(data)
        path = self.blobs / digest
        if not path.exists():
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
        self._ensure()
        # Hash chain: prev is the SHA-256 of the previous raw line, so
        # editing or deleting a past entry breaks verification at the
        # next line. Detectable, not impossible (see docs/TRUST.md).
        record = dict(record)
        record["prev"] = self._last_line_hash()
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        self._chmod(self.log_path, 0o600)

    def _raw_lines(self) -> list[str]:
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

    def prune(self, older_than_days: float,
              dry_run: bool = False) -> dict:
        """Drop old entries and blobs no surviving record references.

        Pending snapshots are never pruned and their blobs are kept.
        Surviving records are re-chained from genesis, so the chain
        still verifies after a prune; that is a user-invoked rewrite,
        stated in docs/TRUST.md.
        """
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
                pending += 1
                try:
                    rec = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                for snap in (rec.get("before") or {}).values():
                    if isinstance(snap, dict) and snap.get("blob"):
                        referenced.add(snap["blob"])
        blob_files = ([p for p in self.blobs.iterdir() if p.is_file()]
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
    def _snapshot_file(self, path: Path) -> dict:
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
        """
        try:
            if path.is_symlink():
                snap = {"path": str(path), "hash": None, "blob": None,
                        "mode": None, "absent": False, "dir": False,
                        "symlink": os.readlink(path)}
                if path.is_file() and \
                        path.stat().st_size <= MAX_FILE_BYTES:
                    snap["hash"] = _sha(path.read_bytes())
                return snap
            if path.is_dir():
                return {"path": str(path), "hash": None, "blob": None,
                        "mode": (stat.S_IMODE(path.stat().st_mode)
                                 if os.name == "posix" else None),
                        "symlink": None, "absent": False, "dir": True}
            if not path.is_file():
                return {"path": str(path), "hash": None, "blob": None,
                        "mode": None, "symlink": None, "dir": False,
                        "absent": not path.exists()}
            mode = (stat.S_IMODE(path.stat().st_mode)
                    if os.name == "posix" else None)
            data = path.read_bytes()
        except OSError:
            return {"path": str(path), "hash": None, "blob": None,
                    "mode": None, "symlink": None, "dir": False,
                    "absent": False, "unreadable": True}
        if len(data) > MAX_FILE_BYTES:
            return {"path": str(path), "hash": _sha(data), "blob": None,
                    "mode": mode, "symlink": None, "dir": False,
                    "absent": False, "oversize": True}
        return {"path": str(path), "hash": _sha(data),
                "blob": self._store_blob(data), "mode": mode,
                "symlink": None, "absent": False, "dir": False}

    def _manifest(self, workspace: Path) -> tuple[dict[str, dict], bool]:
        """Bounded before-state of a whole workspace (shell tools)."""
        state: dict[str, dict] = {}
        total = 0
        truncated = False
        for dirpath, dirnames, filenames in os.walk(workspace):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            # Symlinked dirs are recorded as links, never descended.
            linked_dirs = [d for d in dirnames
                           if (Path(dirpath) / d).is_symlink()]
            dirnames[:] = [d for d in dirnames if d not in linked_dirs]
            # Real subdirectories are entries too, so an empty-dir
            # create/remove/chmod is not invisible. The workspace
            # root itself is not an entry.
            for name in sorted(filenames + linked_dirs + dirnames):
                if len(state) >= MAX_MANIFEST_FILES or total > MAX_MANIFEST_BYTES:
                    truncated = True
                    return state, truncated
                path = Path(dirpath) / name
                snap = self._snapshot_file(path)
                if snap["hash"] is not None and not path.is_symlink():
                    total += min(path.stat().st_size, MAX_FILE_BYTES) \
                        if path.exists() else 0
                state[str(path)] = snap
        return state, truncated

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
        if targets:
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

    def _find_pending(self, payload: dict) -> Optional[dict]:
        if not self.pending_dir.exists():
            return None
        session = str(payload.get("session_id") or "")
        tool = str(payload.get("tool_name") or "")
        tool_use_id = str(payload.get("tool_use_id") or "")
        candidates = []
        for path in self.pending_dir.glob("*.json"):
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
        matches = [r for r in candidates
                   if r.get("session") == session and r.get("tool") == tool]
        return matches[-1] if matches else None

    def record_post(self, payload: dict) -> Optional[dict]:
        workspace = Path(payload.get("cwd") or os.getcwd()).expanduser()
        self._check_outside(workspace)
        pending = self._find_pending(payload)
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
        if pending.get("mode") == "manifest":
            after, _ = self._manifest(workspace)
            paths = sorted(set(before) | set(after))
        else:
            after = {p: self._snapshot_file(Path(p)) for p in before}
            paths = sorted(before)
        changes = []
        for path in paths:
            b = before.get(path) or {"hash": None, "blob": None, "absent": True}
            a = after.get(path) or {"hash": None, "blob": None, "absent": True}
            if b.get("hash") == a.get("hash") and \
                    bool(b.get("absent")) == bool(a.get("absent")) and \
                    b.get("mode") == a.get("mode") and \
                    b.get("symlink") == a.get("symlink") and \
                    bool(b.get("dir")) == bool(a.get("dir")):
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
                "after_hash": a.get("hash"),
                "after_absent": bool(a.get("absent")),
                "after_mode": a.get("mode"),
                "after_symlink": a.get("symlink"),
                "after_dir": bool(a.get("dir")),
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
        """Remove a file, link, or empty directory at path.

        A non-empty directory raises OSError: undo never recursively
        deletes contents it did not journal (a human may have added
        files inside a directory the agent created)."""
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            path.rmdir()

    def undo(self, ref: str = "last", force: bool = False) -> UndoReport:
        entry = self._resolve_entry(ref)
        report = UndoReport(entry_id=entry["id"],
                            already_undone=bool(entry.get("undone")))
        if report.already_undone and not force:
            return report
        for change in reversed(entry.get("changes") or []):
            path = Path(change["path"])
            current = self._snapshot_file(path)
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
            if not force and (cur_hash != change.get("after_hash")
                              or cur_absent != bool(change.get("after_absent"))
                              or mode_diverged or link_diverged
                              or dir_diverged):
                report.conflicts.append(str(path))
                continue
            before_link = change.get("before_symlink")
            if before_link is not None:
                if before_link == change.get("after_symlink") and \
                        change.get("before_hash") != change.get("after_hash"):
                    # Same link, different target bytes: a write
                    # through the link. Target bytes are never
                    # stored, so this is recorded, not undoable.
                    report.conflicts.append(
                        f"{path} (write through symlink to "
                        f"{before_link}; target before-image not "
                        f"stored, not undoable)")
                    continue
                try:
                    self._clear_path(path)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.symlink_to(before_link)
                    report.restored.append(str(path))
                except OSError:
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
                    before_mode = change.get("before_mode")
                    if before_mode is not None and os.name == "posix":
                        path.chmod(before_mode)
                    report.restored.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            if change.get("before_absent"):
                try:
                    self._clear_path(path)
                    report.deleted.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            before_mode = change.get("before_mode")
            blob = change.get("before_blob")
            if not blob or change.get("before_oversize"):
                # A mode-only change needs no before-image bytes: if
                # the bytes are already the before bytes, restoring
                # the mode is the whole undo, oversize or not.
                if (before_mode is not None and os.name == "posix"
                        and cur_hash == change.get("before_hash")
                        and path.is_file() and not path.is_symlink()):
                    path.chmod(before_mode)
                    report.restored.append(str(path))
                else:
                    report.conflicts.append(
                        f"{path} (before-image not stored: oversize)")
                continue
            data = (self.blobs / blob).read_bytes()
            if _sha(data) != change.get("before_hash"):
                report.conflicts.append(f"{path} (blob hash mismatch)")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_dir() and not path.is_symlink():
                try:
                    path.rmdir()  # file swapped for an empty dir
                except OSError:
                    report.conflicts.append(str(path))
                    continue
            tmp = path.with_name(f".{path.name}.txguard-{uuid.uuid4().hex[:8]}")
            tmp.write_bytes(data)
            tmp.replace(path)
            if before_mode is not None and os.name == "posix":
                path.chmod(before_mode)
            report.restored.append(str(path))
        if report.clean:
            self._append({"type": "undo", "entry": entry["id"],
                          "ts": time.time(), "force": force})
        return report


    def stats(self) -> dict:
        """Read-only journal summary for `txguard doctor`."""
        blobs = ([p for p in self.blobs.iterdir() if p.is_file()]
                 if self.blobs.exists() else [])
        pending = ([p for p in self.pending_dir.glob("*.json")]
                   if self.pending_dir.exists() else [])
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
            try:
                return stat.S_IMODE(path.stat().st_mode)
            except OSError:
                return None
        return {
            "root": str(self.root),
            "root_exists": self.root.exists(),
            "root_mode": mode(self.root),
            "log_mode": mode(self.log_path),
            "entries": len(self.entries()),
            "blob_count": len(blobs),
            "blob_bytes": sum(p.stat().st_size for p in blobs),
            "pending_count": len(pending),
            "oldest_pending_age_s": oldest,
            "chain": self.verify_chain(),
        }


def hooks_config(command: str = "txguard") -> dict:
    """Claude Code settings fragment wiring the recorder hooks."""
    matcher = "Write|Edit|MultiEdit|NotebookEdit|Bash"
    def hook(phase: str) -> list[dict]:
        return [{"matcher": matcher,
                 "hooks": [{"type": "command",
                            "command": f"{command} hook {phase}"}]}]
    return {"hooks": {"PreToolUse": hook("pre"), "PostToolUse": hook("post")}}
