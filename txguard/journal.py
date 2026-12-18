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

    # -- storage -----------------------------------------------------
    def _ensure(self) -> None:
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.pending_dir.mkdir(parents=True, exist_ok=True)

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
            tmp.replace(path)
        return digest

    def _append(self, record: dict) -> None:
        self._ensure()
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def records(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        out = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    # -- snapshots ---------------------------------------------------
    def _snapshot_file(self, path: Path) -> dict:
        """Before-state of one path: hash + blob, or absent/oversize."""
        try:
            if path.is_symlink() or not path.is_file():
                return {"path": str(path), "hash": None, "blob": None,
                        "absent": not path.exists() and not path.is_symlink()}
            data = path.read_bytes()
        except OSError:
            return {"path": str(path), "hash": None, "blob": None,
                    "absent": False, "unreadable": True}
        if len(data) > MAX_FILE_BYTES:
            return {"path": str(path), "hash": _sha(data), "blob": None,
                    "absent": False, "oversize": True}
        return {"path": str(path), "hash": _sha(data),
                "blob": self._store_blob(data), "absent": False}

    def _manifest(self, workspace: Path) -> tuple[dict[str, dict], bool]:
        """Bounded before-state of a whole workspace (shell tools)."""
        state: dict[str, dict] = {}
        total = 0
        truncated = False
        for dirpath, dirnames, filenames in os.walk(workspace):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in sorted(filenames):
                if len(state) >= MAX_MANIFEST_FILES or total > MAX_MANIFEST_BYTES:
                    truncated = True
                    return state, truncated
                path = Path(dirpath) / name
                if path.is_symlink():
                    continue
                snap = self._snapshot_file(path)
                if snap["hash"] is not None:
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
            before = {str(p): self._snapshot_file(p) for p in targets}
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
        (self.pending_dir / f"{pending_id}.json").write_text(
            json.dumps(record), encoding="utf-8")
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
                    bool(b.get("absent")) == bool(a.get("absent")):
                continue
            changes.append({
                "path": path,
                "before_hash": b.get("hash"),
                "before_blob": b.get("blob"),
                "before_absent": bool(b.get("absent")),
                "before_oversize": bool(b.get("oversize")),
                "after_hash": a.get("hash"),
                "after_absent": bool(a.get("absent")),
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
            if not force and (cur_hash != change.get("after_hash")
                              or cur_absent != bool(change.get("after_absent"))):
                report.conflicts.append(str(path))
                continue
            if change.get("before_absent"):
                try:
                    if path.exists() or path.is_symlink():
                        path.unlink()
                    report.deleted.append(str(path))
                except OSError:
                    report.conflicts.append(str(path))
                continue
            blob = change.get("before_blob")
            if not blob or change.get("before_oversize"):
                report.conflicts.append(
                    f"{path} (before-image not stored: oversize)")
                continue
            data = (self.blobs / blob).read_bytes()
            if _sha(data) != change.get("before_hash"):
                report.conflicts.append(f"{path} (blob hash mismatch)")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.txguard-{uuid.uuid4().hex[:8]}")
            tmp.write_bytes(data)
            tmp.replace(path)
            report.restored.append(str(path))
        if report.clean:
            self._append({"type": "undo", "entry": entry["id"],
                          "ts": time.time(), "force": force})
        return report


def hooks_config(command: str = "txguard") -> dict:
    """Claude Code settings fragment wiring the recorder hooks."""
    matcher = "Write|Edit|MultiEdit|NotebookEdit|Bash"
    def hook(phase: str) -> list[dict]:
        return [{"matcher": matcher,
                 "hooks": [{"type": "command",
                            "command": f"{command} hook {phase}"}]}]
    return {"hooks": {"PreToolUse": hook("pre"), "PostToolUse": hook("post")}}
