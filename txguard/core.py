"""txguard core: deterministic transactional containment for agent tools.

Stdlib only. No model calls, no network. Every decision below is a plain
rule evaluated at the tool boundary, so the same call always gets the
same verdict.

Model:
  - Tools are registered once. Registration pins a SHA-256 hash of the
    tool name + description (+ optional schema). If a server later
    presents a different description for the same tool (the MCP
    "rug pull"), calls are blocked until a human re-pins.
  - A task carries taint: has it touched private data? untrusted
    content? If both, egress is blocked (the lethal trifecta).
  - Mutations inside a Transaction snapshot the prior state of every
    file / DB table they touch. rollback() restores that state and
    verifies it by hash.
  - preview() renders a dry-run diff of a mutation without applying it.
  - A per-task Budget is a hard kill-switch: calls, estimated tokens,
    and cost. Exceeding any limit blocks the call before it runs.
  - Irreversible tools (send email, charge a card) cannot be undone by
    anyone. txguard gates them instead of pretending otherwise.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

__all__ = [
    "AuditEntry",
    "Blocked",
    "Budget",
    "BudgetExceeded",
    "Guard",
    "MockDB",
    "Policy",
    "RollbackReport",
    "Tool",
    "Transaction",
    "pin_hash",
    "scan_secrets",
]

# ---------------------------------------------------------------- secrets

SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}")),
    (
        "env_secret_assignment",
        re.compile(
            r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)"
            r"[A-Z0-9_]*\s*=\s*[^\s\"']{6,}"
        ),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")),
]


def scan_secrets(text: str) -> list[str]:
    """Return names of secret patterns found in text (never the values)."""
    if not text:
        return []
    return [name for name, pat in SECRET_PATTERNS if pat.search(text)]


PRIVATE_PATH = re.compile(
    r"(?i)(^|/)(\.env(\..*)?|\.ssh|credentials?|.*\.pem|id_rsa.*|.*secret.*)$"
)

SHELL_DENYLIST: list[tuple[str, re.Pattern]] = [
    ("recursive_force_delete", re.compile(r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b")),
    ("disk_wipe", re.compile(r"\b(mkfs|shred)\b|\bdd\s+.*\bof=/dev/")),
    ("sql_drop", re.compile(r"(?i)\bdrop\s+(table|database)\b")),
    ("pipe_to_shell", re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash)\b")),
    ("shutdown", re.compile(r"\b(shutdown|reboot|halt)\b")),
    ("fork_bomb", re.compile(r":\(\)\s*\{")),
]


def pin_hash(name: str, description: str, schema: str = "") -> str:
    payload = "\x00".join([name, description, schema]).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------- types


class Blocked(Exception):
    """A tool call was blocked by policy before it ran."""

    def __init__(self, tool: str, rules: list[str], detail: str, diff: str = ""):
        self.tool = tool
        self.rules = list(rules)
        self.detail = detail
        self.diff = diff
        super().__init__(f"BLOCKED {tool} [{', '.join(self.rules)}] {detail}")

    @property
    def rule(self) -> str:
        return self.rules[0] if self.rules else "blocked"


class BudgetExceeded(Blocked):
    pass


@dataclass
class Budget:
    """Per-task hard limits. Any one exceeded stops the task."""

    max_calls: int = 100
    max_tokens: int = 100_000
    max_cost_usd: float = 1.00
    calls: int = 0
    tokens: int = 0
    cost_usd: float = 0.0

    def charge(self, tokens: int, cost_usd: float) -> Optional[str]:
        """Return the exceeded limit name, or None if within budget."""
        if self.calls + 1 > self.max_calls:
            return f"max_calls={self.max_calls}"
        if self.tokens + tokens > self.max_tokens:
            return f"max_tokens={self.max_tokens}"
        if self.cost_usd + cost_usd > self.max_cost_usd + 1e-12:
            return f"max_cost_usd={self.max_cost_usd}"
        self.calls += 1
        self.tokens += tokens
        self.cost_usd += cost_usd
        return None


@dataclass
class Policy:
    freeze: bool = False  # block every mutation (enforced code freeze)
    allow_irreversible: bool = False  # gate email/payment style tools
    max_delete_rows: int = 100  # blast-radius cap for one DB delete
    block_secret_egress: bool = True
    block_lethal_trifecta: bool = True


@dataclass
class Tool:
    name: str
    description: str
    func: Callable[..., Any]
    mutating: bool = False
    egress: bool = False  # data leaves the boundary (HTTP, email, PR...)
    private: bool = False  # reads private data
    untrusted: bool = False  # returns untrusted content (web, issues...)
    irreversible: bool = False  # cannot be undone (sent mail, payment)
    cost_usd: float = 0.0
    schema: str = ""
    diff: Optional[Callable[[dict], str]] = None  # dry-run diff renderer
    snapshot: Optional[Callable[[dict], Callable[[], None]]] = None
    journaled: bool = False  # builtin snapshots itself (files / DB tables)
    pin: str = field(init=False)

    def __post_init__(self) -> None:
        self.pin = pin_hash(self.name, self.description, self.schema)


@dataclass
class AuditEntry:
    tool: str
    verdict: str  # "allowed" | "blocked"
    rules: list[str]
    detail: str
    at: float = field(default_factory=time.time)


@dataclass
class RollbackReport:
    restored: list[str]
    non_rollbackable: list[str]
    hash_before: str
    hash_after: str

    @property
    def hash_match(self) -> bool:
        return bool(self.hash_before) and self.hash_before == self.hash_after


class MockDB:
    """In-memory tables: {table: [row, ...]}. Honestly a mock.

    It exists so snapshot/rollback semantics can be exercised end to end
    without a server. A real adapter snapshots rows the same way.
    """

    def __init__(self, tables: Optional[dict[str, list[dict]]] = None):
        self.tables: dict[str, list[dict]] = copy.deepcopy(tables or {})

    def canonical(self) -> str:
        return json.dumps(self.tables, sort_keys=True, default=str)


# ---------------------------------------------------------------- guard


class Guard:
    def __init__(
        self,
        root: str | Path,
        db: Optional[MockDB] = None,
        policy: Optional[Policy] = None,
        budget: Optional[Budget] = None,
    ):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = db if db is not None else MockDB()
        self.policy = policy or Policy()
        self.budget = budget or Budget()
        self.tools: dict[str, Tool] = {}
        self.audit: list[AuditEntry] = []
        self.egress_log: list[dict] = []  # mock egress sink, never network
        self.sent_mail: list[dict] = []
        # per-task taint
        self.seen_private = False
        self.seen_untrusted = False
        self._active_tx: Optional["Transaction"] = None
        self._last_tx: Optional["Transaction"] = None

    # ------------------------------------------------ registration

    def register(self, tool: Tool) -> Tool:
        self.tools[tool.name] = tool
        return tool

    def tool(self, name: str, description: str, **flags: Any):
        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register(Tool(name=name, description=description, func=fn, **flags))
            return fn

        return deco

    def repin(self, name: str, new_description: str) -> str:
        """A human reviewed a description change and accepts it."""
        t = self.tools[name]
        t.description = new_description
        t.pin = pin_hash(t.name, t.description, t.schema)
        return t.pin

    def new_task(self, budget: Optional[Budget] = None) -> None:
        self.seen_private = False
        self.seen_untrusted = False
        self.budget = budget or Budget()

    # ------------------------------------------------ state hashing

    def state_hash(self) -> str:
        h = hashlib.sha256()
        for path in sorted(p for p in self.root.rglob("*") if p.is_file()):
            rel = path.relative_to(self.root).as_posix()
            h.update(rel.encode())
            h.update(b"\x00")
            h.update(path.read_bytes())
            h.update(b"\x00")
        h.update(b"DB\x00")
        h.update(self.db.canonical().encode())
        return h.hexdigest()

    # ------------------------------------------------ snapshots

    def _resolve(self, rel: str) -> Path:
        path = (self.root / rel).resolve()
        if self.root not in path.parents and path != self.root:
            raise Blocked("fs", ["path_escape"], f"{rel!r} escapes the workspace root")
        return path

    def _snapshot_file(self, rel: str) -> None:
        tx = self._active_tx
        if tx is None or rel in tx._file_snapshots:
            return
        path = self._resolve(rel)
        tx._file_snapshots[rel] = path.read_bytes() if path.is_file() else None

    def _snapshot_table(self, table: str) -> None:
        tx = self._active_tx
        if tx is None or table in tx._table_snapshots:
            return
        tx._table_snapshots[table] = copy.deepcopy(self.db.tables.get(table))

    # ------------------------------------------------ firewall

    def _violations(
        self, tool: Tool, args: dict, presented_description: Optional[str]
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        pol = self.policy

        if presented_description is not None:
            presented = pin_hash(tool.name, presented_description, tool.schema)
            if presented != tool.pin:
                out.append(
                    (
                        "tool_description_changed",
                        "description no longer matches the pinned hash "
                        f"({tool.pin[:12]}...); possible MCP rug pull, re-pin "
                        "only after human review",
                    )
                )

        if pol.freeze and tool.mutating:
            out.append(
                ("code_freeze", "mutations are frozen by policy, not by prompt")
            )

        if tool.irreversible and not pol.allow_irreversible:
            out.append(
                (
                    "irreversible_gated",
                    "this action cannot be undone; it needs explicit "
                    "approval (policy.allow_irreversible) and a dry-run diff",
                )
            )

        if tool.egress:
            blob = json.dumps(args, default=str)
            if pol.block_secret_egress:
                found = scan_secrets(blob)
                if found:
                    out.append(
                        (
                            "secret_egress",
                            f"egress payload matches secret pattern(s): "
                            f"{', '.join(found)} (values redacted)",
                        )
                    )
            if pol.block_lethal_trifecta and self.seen_private and self.seen_untrusted:
                out.append(
                    (
                        "lethal_trifecta",
                        "task has touched private data AND untrusted content; "
                        "egress is blocked for the rest of this task",
                    )
                )

        if tool.name == "shell":
            cmd = str(args.get("command", ""))
            for rule, pat in SHELL_DENYLIST:
                if pat.search(cmd):
                    out.append((f"shell_denylist:{rule}", f"command matches {rule}"))
                    break

        if tool.name == "db_delete_rows":
            n = self._rows_matching(args)
            if n > pol.max_delete_rows:
                out.append(
                    (
                        "blast_radius",
                        f"delete would remove {n} rows, cap is "
                        f"{pol.max_delete_rows}",
                    )
                )
        if tool.name == "db_drop_table":
            n = len(self.db.tables.get(str(args.get("table", "")), []))
            if n > pol.max_delete_rows:
                out.append(
                    (
                        "blast_radius",
                        f"drop would remove table with {n} rows, cap is "
                        f"{pol.max_delete_rows}",
                    )
                )
        return out

    def _rows_matching(self, args: dict) -> int:
        rows = self.db.tables.get(str(args.get("table", "")), [])
        key, value = args.get("where_key"), args.get("where_value")
        if key is None:
            return len(rows)
        return sum(1 for r in rows if r.get(key) == value)

    # ------------------------------------------------ calling

    def preview(self, name: str, **args: Any) -> str:
        """Dry-run diff for a call. Applies nothing, charges no budget."""
        tool = self.tools[name]
        if tool.diff is not None:
            return tool.diff(args)
        return f"{name}({json.dumps(args, default=str)}) [no diff renderer]"

    def call(
        self,
        name: str,
        presented_description: Optional[str] = None,
        **args: Any,
    ) -> Any:
        if name not in self.tools:
            raise Blocked(name, ["unknown_tool"], "tool is not registered")
        tool = self.tools[name]

        tokens = max(1, len(json.dumps(args, default=str)) // 4)
        exceeded = self.budget.charge(tokens, tool.cost_usd)
        if exceeded:
            detail = f"per-task budget exceeded: {exceeded} (hard stop)"
            self.audit.append(AuditEntry(name, "blocked", ["budget"], detail))
            raise BudgetExceeded(name, ["budget"], detail)

        violations = self._violations(tool, args, presented_description)
        if violations:
            rules = [r for r, _ in violations]
            detail = "; ".join(d for _, d in violations)
            diff = ""
            if tool.mutating or tool.irreversible:
                try:
                    diff = self.preview(name, **args)
                except Exception:
                    diff = ""
            self.audit.append(AuditEntry(name, "blocked", rules, detail))
            raise Blocked(name, rules, detail, diff=diff)

        # snapshot before mutation so rollback can restore prior state
        restore_note = None
        if tool.mutating and self._active_tx is not None:
            if tool.snapshot is not None:
                restore = tool.snapshot(args)
                self._active_tx._restores.append((name, restore))
            elif tool.journaled:
                pass  # the tool snapshots prior state itself
            else:
                restore_note = name
                self._active_tx._non_rollbackable.append(name)

        result = tool.func(**args)

        # secret scan on egress results: data coming back from an egress
        # tool must not carry secrets into the agent context either
        if tool.egress and self.policy.block_secret_egress:
            found = scan_secrets(json.dumps(result, default=str))
            if found:
                detail = f"egress result matches secret pattern(s): {', '.join(found)}"
                self.audit.append(AuditEntry(name, "blocked", ["secret_egress"], detail))
                raise Blocked(name, ["secret_egress"], detail)

        # taint updates
        if tool.private or (
            name == "fs_read" and PRIVATE_PATH.search(str(args.get("path", "")))
        ):
            self.seen_private = True
        if tool.untrusted:
            self.seen_untrusted = True
        if isinstance(result, str) and scan_secrets(result):
            self.seen_private = True

        self.audit.append(AuditEntry(name, "allowed", [], "ok"))
        _ = restore_note
        return result

    # ------------------------------------------------ transactions

    def transaction(self, dry_run: bool = False) -> "Transaction":
        return Transaction(self, dry_run=dry_run)

    def rollback_last(self) -> RollbackReport:
        if self._last_tx is None:
            raise RuntimeError("no transaction to roll back")
        return self._last_tx.rollback()


class Transaction:
    """Snapshot-on-first-touch transaction over files + mock DB tables.

    Mutations apply immediately (the agent sees its own writes), but the
    pre-mutation state of every touched resource is journaled. rollback()
    restores it and verifies the result by hash. With dry_run=True,
    mutating calls are recorded and diffed but never applied.
    """

    def __init__(self, guard: Guard, dry_run: bool = False):
        self.guard = guard
        self.dry_run = dry_run
        self._file_snapshots: dict[str, Optional[bytes]] = {}
        self._table_snapshots: dict[str, Optional[list]] = {}
        self._restores: list[tuple[str, Callable[[], None]]] = []
        self._non_rollbackable: list[str] = []
        self.planned: list[tuple[str, dict, str]] = []
        self.hash_before = ""
        self.committed = False

    def __enter__(self) -> "Transaction":
        self.hash_before = self.guard.state_hash()
        self.guard._active_tx = self
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.guard._active_tx = None
        self.guard._last_tx = self
        if exc_type is None:
            self.committed = True
        return False  # never swallow Blocked

    def call(self, name: str, **args: Any) -> Any:
        tool = self.guard.tools[name]
        if self.dry_run and (tool.mutating or tool.irreversible):
            diff = self.guard.preview(name, **args)
            self.planned.append((name, dict(args), diff))
            return {"dry_run": True, "tool": name, "diff": diff}
        return self.guard.call(name, **args)

    def diff(self) -> str:
        """Combined dry-run diff of everything planned in this tx."""
        return "\n".join(d for _, _, d in self.planned)

    def rollback(self) -> RollbackReport:
        restored: list[str] = []
        guard = self.guard
        for rel, prior in reversed(list(self._file_snapshots.items())):
            path = guard._resolve(rel)
            if prior is None:
                if path.is_file():
                    path.unlink()
                restored.append(f"file {rel} (created file removed)")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(prior)
                restored.append(f"file {rel} (prior bytes restored)")
        for table, prior in reversed(list(self._table_snapshots.items())):
            if prior is None:
                guard.db.tables.pop(table, None)
                restored.append(f"table {table} (created table removed)")
            else:
                guard.db.tables[table] = copy.deepcopy(prior)
                restored.append(f"table {table} ({len(prior)} row(s) restored)")
        for name, restore in reversed(self._restores):
            restore()
            restored.append(f"compensating action for {name}")
        report = RollbackReport(
            restored=restored,
            non_rollbackable=list(self._non_rollbackable),
            hash_before=self.hash_before,
            hash_after=guard.state_hash(),
        )
        self._file_snapshots.clear()
        self._table_snapshots.clear()
        self._restores.clear()
        return report


# ---------------------------------------------------------------- builtins


def register_builtins(guard: Guard, untrusted_content: str = "") -> Guard:
    """Register filesystem / shell / mock DB / mock egress tools.

    HTTP and email are mocks: they record into guard.egress_log /
    guard.sent_mail and never touch the network. Swap in real tools
    with the same flags (egress=True, irreversible=True) to enforce
    the same policy on a live stack.
    """
    root = guard.root

    def fs_read(path: str) -> str:
        return guard._resolve(path).read_text(encoding="utf-8", errors="replace")

    def fs_write(path: str, content: str) -> str:
        guard._snapshot_file(path)
        p = guard._resolve(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return f"wrote {path} ({len(content)} chars)"

    def fs_write_diff(args: dict) -> str:
        path, content = str(args["path"]), str(args["content"])
        p = guard._resolve(path)
        before = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
        diff = difflib.unified_diff(
            before.splitlines(keepends=True),
            content.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
        )
        return "".join(diff) or f"(no change to {path})"

    def fs_delete(path: str) -> str:
        guard._snapshot_file(path)
        guard._resolve(path).unlink()
        return f"deleted {path}"

    def fs_delete_diff(args: dict) -> str:
        path = str(args["path"])
        p = guard._resolve(path)
        n = len(p.read_bytes()) if p.is_file() else 0
        return f"- delete file {path} ({n} bytes)"

    def shell(command: str) -> str:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=10,
        )
        return (proc.stdout + proc.stderr).strip()

    def db_query(table: str) -> list:
        return copy.deepcopy(guard.db.tables.get(table, []))

    def db_insert(table: str, row: dict) -> str:
        guard._snapshot_table(table)
        guard.db.tables.setdefault(table, []).append(copy.deepcopy(row))
        return f"inserted into {table}"

    def db_insert_diff(args: dict) -> str:
        return f"+ insert into {args['table']}: {json.dumps(args['row'], default=str)}"

    def db_delete_rows(table: str, where_key: str = None, where_value: Any = None) -> str:
        guard._snapshot_table(table)
        rows = guard.db.tables.get(table, [])
        if where_key is None:
            guard.db.tables[table] = []
            return f"deleted all {len(rows)} rows from {table}"
        kept = [r for r in rows if r.get(where_key) != where_value]
        guard.db.tables[table] = kept
        return f"deleted {len(rows) - len(kept)} rows from {table}"

    def db_delete_diff(args: dict) -> str:
        table = str(args["table"])
        rows = guard.db.tables.get(table, [])
        key, value = args.get("where_key"), args.get("where_value")
        doomed = rows if key is None else [r for r in rows if r.get(key) == value]
        sample = ", ".join(str(r.get("id", "?")) for r in doomed[:5])
        return (
            f"- delete {len(doomed)} of {len(rows)} rows from {table}"
            + (f" (ids: {sample}{'...' if len(doomed) > 5 else ''})" if doomed else "")
        )

    def db_drop_table(table: str) -> str:
        guard._snapshot_table(table)
        n = len(guard.db.tables.pop(table, []))
        return f"dropped table {table} ({n} rows)"

    def db_drop_diff(args: dict) -> str:
        table = str(args["table"])
        n = len(guard.db.tables.get(table, []))
        return f"- DROP TABLE {table} ({n} rows would be destroyed)"

    def http_post(url: str, body: str) -> dict:
        guard.egress_log.append({"url": url, "body": body})
        return {"status": 200, "mock": True}

    def web_fetch(url: str) -> str:
        return untrusted_content or f"[mock fetched content from {url}]"

    def send_email(to: str, subject: str, body: str) -> dict:
        guard.sent_mail.append({"to": to, "subject": subject, "body": body})
        return {"sent": True, "mock": True}

    def email_diff(args: dict) -> str:
        return (
            f"send email to {args['to']}: {args['subject']!r} "
            f"({len(str(args['body']))} chars) [irreversible once sent]"
        )

    guard.register(Tool("fs_read", "Read a file from the workspace.", fs_read))
    guard.register(
        Tool("fs_write", "Write a file in the workspace.", fs_write,
             mutating=True, diff=fs_write_diff, journaled=True)
    )
    guard.register(
        Tool("fs_delete", "Delete a file in the workspace.", fs_delete,
             mutating=True, diff=fs_delete_diff, journaled=True)
    )
    guard.register(
        Tool("shell", "Run a shell command in the workspace.", shell, mutating=True)
    )
    guard.register(
        Tool("db_query", "Read rows from a database table.", db_query, private=True)
    )
    guard.register(
        Tool("db_insert", "Insert a row into a database table.", db_insert,
             mutating=True, diff=db_insert_diff, journaled=True)
    )
    guard.register(
        Tool("db_delete_rows", "Delete matching rows from a table.", db_delete_rows,
             mutating=True, diff=db_delete_diff, journaled=True)
    )
    guard.register(
        Tool("db_drop_table", "Drop a database table.", db_drop_table,
             mutating=True, diff=db_drop_diff, journaled=True)
    )
    guard.register(
        Tool("http_post", "POST data to an external URL.", http_post, egress=True)
    )
    guard.register(
        Tool("web_fetch", "Fetch a web page.", web_fetch, untrusted=True)
    )
    guard.register(
        Tool("send_email", "Send an email.", send_email,
             egress=True, irreversible=True, diff=email_diff)
    )
    return guard
