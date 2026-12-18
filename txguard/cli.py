"""txguard command line: demo/bench plus the flight recorder.

  txguard [demo|bench]      simulated-agent replay and bench (default)
  txguard hook pre|post     recorder hook; hook JSON payload on stdin
  txguard log [--session S] [--limit N] [--json]
                            --json emits one JSON array of entries
                            (id, session, ts, tool, mode, undone,
                            changes with path/kind/hashes/modes);
                            an empty journal is []
  txguard undo [ID|last] [--force]
  txguard doctor [--settings PATH] [--json]
                            read-only health check: journal perms,
                            hash chain, blobs, pending, hook wiring.
                            Exit 0 when healthy, 2 on any finding
                            (or a bad argument); --json emits one
                            object with per-check pass/fail/skip and
                            the first broken hash-chain line
  txguard prune [--older-than-days N] [--dry-run]
                            drop old entries + unreferenced blobs
  txguard uninstall [--settings PATH] [--purge-journal]
                            remove hook entries; journal kept unless
                            --purge-journal is explicit
  txguard audit PATH [--json]
                            summarize a JSONL audit export: counts by
                            verdict and rule (corrupt lines counted)
  txguard hooks-config      Claude Code settings fragment (JSON)
  txguard mcp-proxy [opts] -- <server command...>
                            MCP stdio proxy: pin tool descriptions,
                            enforce firewall per tools/call
  txguard --help | --version
                            this text, or the version; every
                            subcommand also accepts -h/--help
                            (for mcp-proxy, before the --) and
                            prints help instead of acting

Hooks never block the agent: any recorder failure goes to stderr and
the hook still exits 0. Undo is the opposite: conflicts exit 2 and
nothing conflicting is touched unless --force is explicit.
"""

from __future__ import annotations

import json
import math
import os
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Optional

from . import __version__, demo
from .audit import summarize_audit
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


def _log_entry_json(entry: dict) -> dict:
    """Curated view of a journal entry for scripts.

    Allowlist, not the raw record: blob ids are internal storage
    references and before_xattrs can carry arbitrary values, so
    neither leaves through log output. Raw tool inputs are never
    in the journal to begin with.
    """
    changes = []
    for change in entry.get("changes") or []:
        if change.get("before_absent"):
            kind = "created"
        elif change.get("after_absent"):
            kind = "deleted"
        else:
            kind = "modified"
        changes.append({
            "path": change.get("path"),
            "kind": kind,
            "before_hash": change.get("before_hash"),
            "after_hash": change.get("after_hash"),
            "before_mode": change.get("before_mode"),
            "after_mode": change.get("after_mode"),
            "before_absent": bool(change.get("before_absent")),
            "after_absent": bool(change.get("after_absent")),
        })
    out = {
        "id": entry.get("id"),
        "session": entry.get("session", ""),
        "ts": entry.get("ts"),
        "tool": entry.get("tool", "?"),
        "cwd": entry.get("cwd", ""),
        "mode": entry.get("mode"),
        "truncated": bool(entry.get("truncated")),
        "undone": bool(entry.get("undone")),
        "changes": changes,
    }
    if entry.get("note"):
        out["note"] = entry["note"]
    return out


def _cmd_log(args: list[str], journal: Journal) -> int:
    session, limit, as_json = "", 20, False
    it = iter(args)
    for arg in it:
        if arg == "--session":
            session = next(it, None)
            if session is None:
                print("--session needs a session id",
                      file=sys.stderr)
                return 2
        elif arg == "--limit":
            try:
                limit = int(next(it, ""))
            except ValueError:
                print("--limit needs a positive integer",
                      file=sys.stderr)
                return 2
            if limit < 1:
                print("--limit needs a positive integer",
                      file=sys.stderr)
                return 2
        elif arg == "--json":
            as_json = True
        else:
            print(f"unknown log argument: {arg}", file=sys.stderr)
            return 2
    entries = journal.entries(session=session)[-limit:]
    if as_json:
        print(json.dumps([_log_entry_json(e) for e in entries],
                         indent=2))
        return 0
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
    unknown = [a for a in refs if a.startswith("-")]
    if unknown or len(refs) > 1:
        bad = unknown[0] if unknown else refs[1]
        print(f"unknown undo argument: {bad}", file=sys.stderr)
        return 2
    ref = refs[0] if refs else "last"
    try:
        report = journal.undo(ref, force=force)
    except (LookupError, ValueError) as exc:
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


def _settings_hooks(path: Path) -> Optional[dict]:
    """Which txguard hook phases a settings file wires, or None."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    found = {"pre": False, "post": False}
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return found
    for event, phase in (("PreToolUse", "pre"), ("PostToolUse", "post")):
        for group in hooks.get(event) or []:
            for hook in (group.get("hooks") or []) \
                    if isinstance(group, dict) else []:
                command = str(hook.get("command", "")) \
                    if isinstance(hook, dict) else ""
                if "txguard" in command and f"hook {phase}" in command:
                    found[phase] = True
    return found


def _cmd_doctor(args: list[str], journal: Journal) -> int:
    """Read-only health check.

    Exit-code contract (CI/cron may rely on it): 0 when every check
    passes or is skipped, 2 on any finding or a bad argument. With
    --json the report is one JSON object on stdout: per-check
    pass/fail/skip with details, the findings list, and, when the
    hash chain is broken, the first broken line and its reason.
    A bad argument still exits 2 with the message on stderr and no
    JSON, so a parser never mistakes usage errors for a report.
    """
    settings = None
    as_json = False
    it = iter(args)
    for arg in it:
        if arg == "--settings":
            settings = next(it, None)
            if settings is None:
                print("--settings needs a path", file=sys.stderr)
                return 2
        elif arg == "--json":
            as_json = True
        else:
            print(f"unknown doctor argument: {arg}", file=sys.stderr)
            return 2
    checks = []

    def check(name: str, status: str, detail: str, **extra) -> None:
        entry = {"name": name, "status": status, "detail": detail}
        entry.update(extra)
        checks.append(entry)

    stats = journal.stats()
    root = Path(stats["root"]).resolve()
    cwd = Path.cwd().resolve()
    if root == cwd or cwd in root.parents:
        check("journal_location", "fail",
              "journal root is inside the current workspace; "
              "set TXGUARD_HOME outside it")
    else:
        check("journal_location", "pass",
              "journal root is outside the current workspace")
    if not stats["root_exists"]:
        check("journal_exists", "pass",
              "journal not created yet (no hook has run)")
        for name in ("root_permissions", "log_permissions",
                     "pending_age", "hash_chain"):
            check(name, "skip", "no journal yet")
    else:
        check("journal_exists", "pass", "journal root exists")
        if os.name == "posix":
            if stats["root_mode"] in (None, 0o700):
                check("root_permissions", "pass",
                      "journal root mode is 700")
            else:
                check("root_permissions", "fail",
                      f"journal root mode is {stats['root_mode']:o}, "
                      "expected 700 (before-images are plaintext)")
            if stats["log_mode"] in (None, 0o600):
                check("log_permissions", "pass",
                      "journal.jsonl mode is 600")
            else:
                check("log_permissions", "fail",
                      f"journal.jsonl mode is {stats['log_mode']:o}, "
                      "expected 600")
        else:
            check("root_permissions", "skip",
                  "POSIX modes do not apply on this platform")
            check("log_permissions", "skip",
                  "POSIX modes do not apply on this platform")
        links = stats.get("tree_links") or []
        if links:
            check("journal_tree_links", "fail",
                  "journal tree entry is a symlink: "
                  + ", ".join(links)
                  + "; txguard will not follow it, remove the "
                  "link by hand")
        else:
            check("journal_tree_links", "pass",
                  "no symlinks in the journal tree")
        age = stats["oldest_pending_age_s"]
        if age is not None and age > 86400:
            check("pending_age", "fail",
                  f"oldest pending snapshot is {age / 86400:.1f} "
                  "days old (a post hook never ran?)",
                  pending_count=stats["pending_count"],
                  oldest_pending_age_s=age)
        else:
            check("pending_age", "pass",
                  f"{stats['pending_count']} pending snapshot(s), "
                  "none older than a day",
                  pending_count=stats["pending_count"],
                  oldest_pending_age_s=age)
        chain = stats["chain"]
        if chain["ok"]:
            check("hash_chain", "pass",
                  f"hash chain ok ({chain['chained']} chained, "
                  f"{chain['legacy']} legacy)",
                  chained=chain["chained"], legacy=chain["legacy"],
                  broken_line=None)
        else:
            check("hash_chain", "fail",
                  f"hash chain broken at line "
                  f"{chain['broken_line']}: {chain['reason']}",
                  chained=chain["chained"], legacy=chain["legacy"],
                  broken_line=chain["broken_line"],
                  reason=chain["reason"])
    if settings:
        found = _settings_hooks(Path(settings).expanduser())
        if found is None:
            check("hook_wiring", "fail",
                  f"settings file {settings} unreadable or not JSON")
        elif not all(found.values()):
            missing = [p for p, ok in found.items() if not ok]
            check("hook_wiring", "fail",
                  f"settings {settings} missing txguard hook(s): "
                  f"{', '.join(missing)} "
                  "(recorder is not attached)",
                  missing=missing)
        else:
            check("hook_wiring", "pass",
                  f"pre+post hooks wired in {settings}")
    else:
        check("hook_wiring", "skip",
              "not checked (pass --settings PATH; user-level "
              "~/.claude/settings.json is harder for an agent to "
              "unwire than a project file)")
    findings = [c["detail"] for c in checks if c["status"] == "fail"]
    healthy = not findings
    if as_json:
        report = {
            "version": __version__,
            "python": platform.python_version(),
            "platform": platform.system(),
            "journal_root": stats["root"],
            "healthy": healthy,
            "checks": checks,
            "findings": findings,
            "entries": stats["entries"],
            "blob_count": stats["blob_count"],
            "blob_bytes": stats["blob_bytes"],
            "pending_count": stats["pending_count"],
        }
        print(json.dumps(report, indent=2))
        return 0 if healthy else 2
    print(f"txguard {__version__} on Python {platform.python_version()} "
          f"({platform.system()})")
    print(f"journal root: {stats['root']}")
    if not stats["root_exists"]:
        print("journal: not created yet (no hook has run)")
    else:
        chain = stats["chain"]
        print(f"entries: {stats['entries']}, blobs: "
              f"{stats['blob_count']} ({stats['blob_bytes']} bytes), "
              f"pending: {stats['pending_count']}")
        if chain["ok"]:
            print(f"hash chain: ok ({chain['chained']} chained, "
                  f"{chain['legacy']} legacy)")
    hooks = next(c for c in checks if c["name"] == "hook_wiring")
    if hooks["status"] == "pass":
        print(f"hooks: pre+post wired in {settings}")
    elif hooks["status"] == "skip":
        print(f"hooks: {hooks['detail']}")
    for finding in findings:
        print(f"finding: {finding}", file=sys.stderr)
    if findings:
        return 2
    print("doctor: healthy")
    return 0


def _cmd_prune(args: list[str], journal: Journal) -> int:
    days, dry_run = 30.0, False
    it = iter(args)
    for arg in it:
        if arg == "--older-than-days":
            try:
                days = float(next(it, ""))
            except ValueError:
                days = math.nan
            if not math.isfinite(days) or days < 0:
                print("--older-than-days needs a finite number "
                      ">= 0 (a negative or NaN age would drop "
                      "every entry)", file=sys.stderr)
                return 2
        elif arg == "--dry-run":
            dry_run = True
        else:
            print(f"unknown prune argument: {arg}", file=sys.stderr)
            return 2
    try:
        report = journal.prune(days, dry_run=dry_run)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    verb = "would drop" if dry_run else "dropped"
    print(f"{verb} {report['entries_dropped']} entries and "
          f"{report['blobs_dropped']} blobs "
          f"({report['blob_bytes_dropped']} bytes); kept "
          f"{report['entries_kept']} entries and "
          f"{report['pending_kept']} pending snapshot(s)")
    return 0


def _purge_refusal(root: Path) -> Optional[str]:
    """Why --purge-journal must not rmtree this root, or None.

    TXGUARD_HOME is user-set, so a typo (or a stale export) can aim
    the purge at a directory that merely contains a journal.jsonl
    or a blobs/ folder. Existence of one journal-looking name is
    not proof the whole tree is txguard's: purge only a root whose
    every top-level entry is a known journal entry, with real
    journal structure, and refuse (naming the strangers) otherwise.
    Deleting a refused tree by hand stays the user's call.
    """
    home = Path.home().resolve()
    if root == Path(root.anchor) or root == home or \
            root in home.parents:
        return "not a txguard journal"
    if not root.is_dir():
        return "not a txguard journal"
    known = {"journal.jsonl", "blobs", "pending", ".journal.lock"}
    try:
        entries = list(root.iterdir())
    except OSError:
        return "not a txguard journal"
    unknown = sorted(
        p.name for p in entries
        if p.name not in known
        and not (p.name.startswith(".journal.")
                 and p.name.endswith(".tmp")))
    if unknown:
        shown = ", ".join(unknown[:3])
        if len(unknown) > 3:
            shown += f", and {len(unknown) - 3} more"
        return (f"contains entries txguard did not create ({shown}); "
                "delete it by hand if it really is a journal")
    for name in ("journal.jsonl", "blobs", "pending"):
        child = root / name
        if child.is_symlink():
            return f"{name} is a symlink; delete it by hand"
    has_log = (root / "journal.jsonl").is_file()
    has_tree = (root / "blobs").is_dir() and \
        (root / "pending").is_dir()
    if not (has_log or has_tree):
        return "not a txguard journal"
    return None


def _cmd_uninstall(args: list[str], journal: Journal) -> int:
    settings, purge = None, False
    it = iter(args)
    for arg in it:
        if arg == "--settings":
            settings = next(it, None)
            if settings is None:
                # Never fall through to --purge-journal with the
                # hooks still wired because the path was missing.
                print("--settings needs a path", file=sys.stderr)
                return 2
        elif arg == "--purge-journal":
            purge = True
        else:
            print(f"unknown uninstall argument: {arg}", file=sys.stderr)
            return 2
    if settings:
        path = Path(settings).expanduser()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read settings {path}: {exc}",
                  file=sys.stderr)
            return 2
        removed = 0
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if isinstance(hooks, dict):
            for event in list(hooks):
                groups = []
                for group in hooks[event] or []:
                    if not isinstance(group, dict):
                        groups.append(group)
                        continue
                    kept = []
                    for hook in group.get("hooks") or []:
                        command = str(hook.get("command", "")) \
                            if isinstance(hook, dict) else ""
                        if "txguard" in command and "hook " in command:
                            removed += 1
                        else:
                            kept.append(hook)
                    if kept:
                        group = dict(group)
                        group["hooks"] = kept
                        groups.append(group)
                if groups:
                    hooks[event] = groups
                else:
                    del hooks[event]
            if not hooks:
                del data["hooks"]
        backup = path.with_name(path.name + ".txguard-backup")
        shutil.copyfile(path, backup)
        path.write_text(json.dumps(data, indent=2) + "\n",
                        encoding="utf-8")
        print(f"removed {removed} txguard hook(s) from {path} "
              f"(backup: {backup})")
    else:
        print("remove the txguard PreToolUse/PostToolUse hook entries "
              "from your agent settings (pass --settings PATH to do "
              "it here, with a backup), then uninstall the package")
    if purge:
        root = journal.root.resolve()
        refusal = _purge_refusal(root)
        if refusal is not None:
            print(f"refusing to purge {root}: {refusal}",
                  file=sys.stderr)
            return 2
        shutil.rmtree(root)
        print(f"purged journal at {root}")
    else:
        print(f"journal kept at {journal.root} "
              "(--purge-journal deletes it)")
    return 0


def _cmd_audit(args: list[str]) -> int:
    as_json = "--json" in args
    refs = [a for a in args if a != "--json"]
    unknown = [a for a in refs if a.startswith("-")]
    if unknown:
        print(f"unknown audit argument: {unknown[0]}",
              file=sys.stderr)
        return 2
    if len(refs) != 1:
        print("usage: txguard audit PATH [--json]", file=sys.stderr)
        return 2
    try:
        summary = summarize_audit(refs[0])
    except FileNotFoundError:
        print(f"no audit export at {refs[0]}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    print(f"{summary['total']} entries"
          + (f", {summary['corrupt']} corrupt" if summary["corrupt"] else ""))
    if summary["first"]:
        print(f"range: {summary['first']} .. {summary['last']}")
    for verdict, count in summary["verdicts"].items():
        print(f"  {verdict}: {count}")
    if summary["rules"]:
        print("rules:")
        for rule, count in summary["rules"].items():
            print(f"  {rule}: {count}")
    return 0


_HELP_FLAGS = ("-h", "--help")
_SUBCOMMANDS = ("demo", "bench", "hook", "log", "undo", "doctor",
                "prune", "uninstall", "audit", "hooks-config",
                "mcp-proxy")


def _wants_help(cmd: str, rest: list[str]) -> bool:
    """-h/--help anywhere it is txguard's own argument.

    For mcp-proxy only the options before the -- separator are
    txguard's; a --help after it belongs to the server command.
    """
    own = rest
    if cmd == "mcp-proxy" and "--" in rest:
        own = rest[:rest.index("--")]
    return any(arg in _HELP_FLAGS for arg in own)


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-V", "--version"):
        if len(argv) > 1:
            print(f"unknown argument: {argv[1]}", file=sys.stderr)
            return 2
        print(f"txguard {__version__}")
        return 0
    if argv and argv[0] == "help":
        if len(argv) == 1:
            print(USAGE)
            return 0
        if argv[1] not in _SUBCOMMANDS:
            print(f"unknown command: {argv[1]}", file=sys.stderr)
            print(USAGE, file=sys.stderr)
            return 2
        if len(argv) > 2:
            print(f"unknown help argument: {argv[2]}",
                  file=sys.stderr)
            return 2
        print(USAGE)
        return 0
    if not argv:
        return demo.main(argv)
    cmd, rest = argv[0], argv[1:]
    if cmd in _HELP_FLAGS:
        if not rest or (len(rest) == 1 and rest[0] in _SUBCOMMANDS):
            print(USAGE)
            return 0
        print(f"unknown argument: {rest[0]}", file=sys.stderr)
        return 2
    # Help before anything acts: undo/prune/uninstall --help must
    # never reach the journal, and demo --help must not run it.
    if cmd in _SUBCOMMANDS and _wants_help(cmd, rest):
        print(USAGE)
        return 0
    if cmd in ("demo", "bench"):
        if rest:
            print(f"unknown {cmd} argument: {rest[0]}",
                  file=sys.stderr)
            return 2
        return demo.main(argv)
    if cmd == "hooks-config":
        if len(rest) > 1 or (rest and rest[0].startswith("-")):
            print("usage: txguard hooks-config [BINARY]",
                  file=sys.stderr)
            return 2
        print(json.dumps(hooks_config(rest[0] if rest else "txguard"),
                         indent=2))
        return 0
    if cmd == "audit":
        return _cmd_audit(rest)
    if cmd == "mcp-proxy":
        return mcp_proxy_main(rest)
    journal = Journal()
    if cmd == "hook" and rest and rest[0] in ("pre", "post"):
        # Extra args are tolerated here, unlike every other
        # surface: the recorder must never block the agent, and a
        # hook harness appending its own args must not turn into
        # a failing (tool-blocking) hook.
        return _cmd_hook(rest[0], journal)
    if cmd == "log":
        return _cmd_log(rest, journal)
    if cmd == "undo":
        return _cmd_undo(rest, journal)
    if cmd == "doctor":
        return _cmd_doctor(rest, journal)
    if cmd == "prune":
        return _cmd_prune(rest, journal)
    if cmd == "uninstall":
        return _cmd_uninstall(rest, journal)
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
