"""txguard command line: demo/bench plus the flight recorder.

  txguard [demo|bench]      simulated-agent replay and bench (default)
  txguard hook pre|post     recorder hook; hook JSON payload on stdin
  txguard log [--session S] [--limit N]
  txguard undo [ID|last] [--force]
  txguard hooks-config      Claude Code settings fragment (JSON)
  txguard mcp-proxy [opts] -- <server command...>
                            MCP stdio proxy: pin tool descriptions,
                            enforce firewall per tools/call

Hooks never block the agent: any recorder failure goes to stderr and
the hook still exits 0. Undo is the opposite: conflicts exit 2 and
nothing conflicting is touched unless --force is explicit.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Optional

from . import demo
from .journal import Journal, hooks_config
from .mcp_proxy import main as mcp_proxy_main

USAGE = __doc__.strip()


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _cmd_hook(phase: str, journal: Journal) -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        if not isinstance(payload, dict):
            payload = {}
        if phase == "pre":
            journal.record_pre(payload)
        else:
            journal.record_post(payload)
    except Exception as exc:  # recorder must never block the agent
        print(f"txguard hook {phase}: {exc}", file=sys.stderr)
    print("{}")
    return 0


def _cmd_log(args: list[str], journal: Journal) -> int:
    session, limit = "", 20
    it = iter(args)
    for arg in it:
        if arg == "--session":
            session = next(it, "")
        elif arg == "--limit":
            limit = int(next(it, "20"))
        else:
            print(f"unknown log argument: {arg}", file=sys.stderr)
            return 2
    entries = journal.entries(session=session)[-limit:]
    if not entries:
        print("journal is empty")
        return 0
    for entry in entries:
        changes = entry.get("changes") or []
        mark = " (undone)" if entry.get("undone") else ""
        note = f" [{entry['note']}]" if entry.get("note") else ""
        print(f"{entry['id']}  {_fmt_ts(entry.get('ts', 0))}  "
              f"{entry.get('tool', '?')}  {len(changes)} file(s){mark}{note}")
        cwd = entry.get("cwd", "")
        for change in changes:
            path = change["path"]
            try:
                path = str(Path(path).relative_to(cwd))
            except (ValueError, TypeError):
                pass
            if change.get("before_absent"):
                kind = "created"
            elif change.get("after_absent"):
                kind = "deleted"
            else:
                kind = "modified"
            print(f"    {kind:8} {path}")
    return 0


def _cmd_undo(args: list[str], journal: Journal) -> int:
    force = "--force" in args
    refs = [a for a in args if a != "--force"]
    ref = refs[0] if refs else "last"
    try:
        report = journal.undo(ref, force=force)
    except LookupError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if report.already_undone and not force:
        print(f"{report.entry_id} already undone (use --force to redo)")
        return 0
    for path in report.restored:
        print(f"restored {path}")
    for path in report.deleted:
        print(f"deleted  {path}")
    for path in report.conflicts:
        print(f"conflict {path} (changed after the agent; left untouched, "
              "rerun with --force to override)", file=sys.stderr)
    if report.conflicts:
        return 2
    print(f"undid {report.entry_id}: {len(report.restored)} restored, "
          f"{len(report.deleted)} deleted")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("demo", "bench"):
        return demo.main(argv)
    cmd, rest = argv[0], argv[1:]
    if cmd in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if cmd == "hooks-config":
        print(json.dumps(hooks_config(rest[0] if rest else "txguard"),
                         indent=2))
        return 0
    if cmd == "mcp-proxy":
        return mcp_proxy_main(rest)
    journal = Journal()
    if cmd == "hook" and rest and rest[0] in ("pre", "post"):
        return _cmd_hook(rest[0], journal)
    if cmd == "log":
        return _cmd_log(rest, journal)
    if cmd == "undo":
        return _cmd_undo(rest, journal)
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
