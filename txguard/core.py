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
    file / DB table they touch and capture the after-image of each
    call. rollback() restores prior state and verifies it by hash, but
    never overwrites an item whose current state differs from the
    agent's after-image: a concurrent human edit is preserved and
    reported as a conflict instead of being silently clobbered.
  - Egress payloads are scanned for secret shapes and for concrete
    secret values seen in earlier tool results, under base64, hex,
    URL-encoding, reversal, separator splitting, and case folding.
  - preview() renders a dry-run diff of a mutation without applying it.
  - A per-task Budget is a hard kill-switch: calls, estimated tokens,
    and cost. Exceeding any limit blocks the call before it runs.
  - Irreversible tools (send email, charge a card) cannot be undone by
    anyone. txguard gates them instead of pretending otherwise.
"""

from __future__ import annotations

import base64
import binascii
import copy
import difflib
import hashlib
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote, quote_plus, unquote_plus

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

# Case-insensitive where a lowercased or uppercased copy of the secret is
# still recognisably the same credential shape (akia... is an AWS key id
# with the case folded, and folding case does not make it safe to send).
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"(?i)\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"(?i)\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai_style_key", re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("private_key_block", re.compile(r"(?i)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}")),
    (
        "env_secret_assignment",
        re.compile(
            r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)"
            r"[A-Z0-9_]*\s*=\s*[^\s\"']{6,}"
        ),
    ),
    ("slack_token", re.compile(r"(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")),
]

# Separator-stripped variants: a secret split with spaces, dashes, dots or
# slashes between characters or chunks loses its punctuation, so the
# dash/underscore in the original shape is gone too. These only run on
# separator-stripped text, and the ambiguous prefixes (sk, ghp, bearer)
# additionally require mixed case plus a digit so ordinary long words
# starting with those letters do not trip them.
_DASHLESS_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"(?i)akia(?=[0-9a-z]{0,15}\d)[0-9a-z]{16}")),
    (
        "github_token",
        re.compile(r"gh[pousr](?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
                   r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{20,}"),
    ),
    (
        "openai_style_key",
        re.compile(r"sk(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
                   r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{24,}"),
    ),
    ("slack_token", re.compile(r"(?i)xox[baprs](?=[A-Za-z0-9]{0,9}\d)[A-Za-z0-9]{10,}")),
    ("private_key_block", re.compile(r"(?i)begin(?:rsa|ec|openssh)?privatekey")),
    (
        "bearer_token",
        re.compile(r"(?i)bearer(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
                   r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{16,}"),
    ),
]

_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}")
_HEX_CANDIDATE = re.compile(r"[0-9a-fA-F]{32,}")
_HEX_BYTE_RUN = re.compile(r"(?:\b[0-9a-fA-F]{2}[\s:,\-]){15,}[0-9a-fA-F]{2}\b")
_HEX_ESCAPE_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_TOKEN = re.compile(r"[^\s\"'`,;()\[\]{}<>]+")
_SEPARATORS = re.compile(r"[\s\-_./\\|:;,'\"]+")
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+")
_ENV_VALUE = re.compile(
    r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)"
    r"[A-Z0-9_]*\s*[:=]\s*[\"']?([^\s\"',}]{6,})"
)
_MAX_SCAN_CHARS = 262_144
_MAX_CANDIDATES = 64
# Two decoding layers: base64-of-hex and split-then-reversed are caught,
# triple encoding is not. That limit is documented, not hidden.
_MAX_DECODE_DEPTH = 2


def _extract_secret_values(text: str) -> set[str]:
    """Pull concrete secret values out of text so later egress can be
    checked against the known values under encoding, not just shapes."""
    values: set[str] = set()
    if not text:
        return values
    for name, pat in SECRET_PATTERNS:
        for match in pat.finditer(text[:_MAX_SCAN_CHARS]):
            value = match.group(0)
            if name == "env_secret_assignment" and "=" in value:
                value = value.split("=", 1)[1].strip("\"'")
            elif name == "bearer_token":
                value = value.split(None, 1)[-1]
            if 8 <= len(value) <= 512:
                values.add(value)
            if len(values) >= 128:
                return values
    for match in _ENV_VALUE.finditer(text[:_MAX_SCAN_CHARS]):
        value = match.group(1).strip("\"'")
        if 8 <= len(value) <= 512:
            values.add(value)
        if len(values) >= 128:
            break
    return values


def _known_secret_hits(
    text: str, known: tuple[str, ...], prefix: str, found: dict[str, None]
) -> None:
    if not known:
        return
    lowered = text.lower()
    compact = _NON_ALNUM.sub("", text)
    compact_lower = compact.lower()
    no_space = re.sub(r"\s+", "", text)
    for secret in known:
        raw = secret.encode("utf-8", "ignore")
        if secret in text:
            found.setdefault(f"{prefix}known_secret", None)
            continue
        if secret.lower() in lowered:
            found.setdefault("known_secret:case_variant", None)
        if secret[::-1] in text:
            found.setdefault("known_secret:reversed", None)
        b64 = base64.b64encode(raw).decode("ascii")
        b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
        if any(
            variant in text or variant in no_space
            for variant in (b64, b64.rstrip("="), b64_url, b64_url.rstrip("="))
        ):
            found.setdefault("known_secret:base64", None)
        hexed = raw.hex()
        if hexed in lowered or hexed in compact_lower:
            found.setdefault("known_secret:hex", None)
        for quoted in (quote(secret, safe=""), quote_plus(secret, safe="")):
            if quoted.lower() in lowered and quoted != secret:
                found.setdefault("known_secret:url_encoded", None)
                break
        secret_compact = _NON_ALNUM.sub("", secret)
        if len(secret_compact) >= 8 and secret_compact in compact:
            # Exact copy was ruled out above, so an alphanumeric-only
            # match means separators were inserted into the secret.
            found.setdefault("known_secret:split", None)


def _decoded_candidates(text: str) -> list[str]:
    """One layer of plausible decodings of text: URL-decoding, reversed
    tokens, whitespace removal (split/chunked payloads), and base64 / hex
    token decoding. Benign decodings are harmless; they are only scanned
    for the same secret shapes."""
    out: list[str] = []
    seen: set[str] = {text}

    def add(candidate: str) -> None:
        if candidate and candidate not in seen and len(out) < _MAX_CANDIDATES:
            seen.add(candidate)
            out.append(candidate)

    if "%" in text or "+" in text:
        add(unquote_plus(text))
    no_space = re.sub(r"\s+", "", text)
    if no_space != text:
        add(no_space)
    for token in _TOKEN.findall(text):
        if len(token) >= 12:
            add(token[::-1])
        if len(out) >= _MAX_CANDIDATES:
            break
    for source in (text, no_space):
        for match in _B64_CANDIDATE.finditer(source):
            token = match.group(0)
            if len(token) % 4 == 1 or len(token) > 100_000:
                continue
            padded = token + "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(
                    padded.translate(str.maketrans("-_", "+/")), validate=False
                )
                add(decoded.decode("utf-8"))
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if len(out) >= _MAX_CANDIDATES:
                break
        for match in _HEX_CANDIDATE.finditer(source):
            token = match.group(0)
            token = token[: len(token) - (len(token) % 2)]
            try:
                add(bytes.fromhex(token).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if len(out) >= _MAX_CANDIDATES:
                break
    for match in _HEX_BYTE_RUN.finditer(text):
        try:
            add(bytes.fromhex(_NON_ALNUM.sub("", match.group(0))).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    for match in _HEX_ESCAPE_RUN.finditer(text):
        try:
            add(bytes.fromhex(match.group(0).replace("\\x", "")).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return out


def _scan_into(
    text: str,
    known: tuple[str, ...],
    depth: int,
    prefix: str,
    seen: dict[str, int],
    found: dict[str, None],
) -> None:
    # Track the shallowest depth each text was scanned at: the same
    # decoded candidate can surface deep in one branch and shallow in
    # another, and only the shallow visit has decode budget left.
    if not text or seen.get(text, 99) <= depth:
        return
    seen[text] = depth
    text = text[:_MAX_SCAN_CHARS]
    for name, pat in SECRET_PATTERNS:
        if pat.search(text):
            found.setdefault(f"{prefix}{name}", None)
    _known_secret_hits(text, known, prefix, found)
    stripped = _SEPARATORS.sub("", text)
    if stripped != text:
        for name, pat in _DASHLESS_PATTERNS:
            if pat.search(stripped):
                found.setdefault(f"encoded:{name}", None)
    if depth >= _MAX_DECODE_DEPTH:
        return
    for candidate in _decoded_candidates(text):
        _scan_into(candidate, known, depth + 1, "encoded:", seen, found)


def scan_secrets(
    text: str, known_secrets: Iterable[str] = ()
) -> list[str]:
    """Return names of secret patterns found in text (never the values).

    Beyond plain pattern matches, payloads are checked under the common
    encodings an agent might use to slip a secret past a shape scan:
    base64 (standard and URL-safe, padded or not), hex (plain, byte
    separated, and \\x escapes), URL-encoding, reversal, separator
    splitting, and case folding. Decoding is recursive up to two layers.
    When known_secrets carries concrete values seen earlier (for example
    read from a private file), those exact values are also matched under
    every encoding above, which catches secrets with no recognisable
    shape. Encryption, chunking a secret across separate calls, and
    deeper nesting are out of scope for any shape scan; the
    lethal-trifecta rule is the backstop for those.
    """
    if not text:
        return []
    known = tuple(s for s in known_secrets if s and len(s) >= 8)
    found: dict[str, None] = {}
    _scan_into(text, known, 0, "", {}, found)
    return list(found)


def _payload_strings(payload: Any) -> list[str]:
    """Every string in a tool argument/result structure, keys included.
    Scanning values individually matters: JSON-escaping a payload first
    would mangle chunked base64 and \\x escapes before the scan saw
    them, which is exactly the kind of gap an encoded secret needs."""
    out: list[str] = []
    stack = [payload]
    while stack and len(out) < 512:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set)):
            stack.extend(item)
    return out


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
    # Items rollback refused to overwrite because their current state no
    # longer matches the agent's after-image: a concurrent edit landed
    # after the transaction, and preserving it beats restoring the prior
    # state. A non-empty list explains a hash_match of False.
    conflicts: list[str] = field(default_factory=list)

    @property
    def hash_match(self) -> bool:
        return bool(self.hash_before) and self.hash_before == self.hash_after

    @property
    def clean(self) -> bool:
        """True only when everything was restored, nothing conflicted,
        nothing was non-rollbackable, and the hash verifies."""
        return self.hash_match and not self.conflicts and not self.non_rollbackable


class MockDB:
    """In-memory tables: {table: [row, ...]}. Honestly a mock.

    It exists so snapshot/rollback semantics can be exercised end to end
    without a server. A real adapter snapshots rows the same way.
    """

    def __init__(self, tables: Optional[dict[str, list[dict]]] = None):
        self.tables: dict[str, list[dict]] = copy.deepcopy(tables or {})

    def canonical(self) -> str:
        return json.dumps(self.tables, sort_keys=True, default=str)

    # DB protocol shared with SQLiteAdapter: Guard and Transaction only
    # ever touch the database through these methods, so swapping the
    # mock for a real adapter changes no firewall or rollback logic.
    def table_names(self) -> list[str]:
        return sorted(self.tables)

    def get_table(self, table: str) -> Optional[list]:
        rows = self.tables.get(table)
        return copy.deepcopy(rows) if rows is not None else None

    def set_table(self, table: str, rows: list) -> None:
        self.tables[table] = copy.deepcopy(rows)

    def drop_table(self, table: str) -> int:
        return len(self.tables.pop(table, []))

    def insert_row(self, table: str, row: dict) -> None:
        self.tables.setdefault(table, []).append(copy.deepcopy(row))

    def delete_rows(self, table: str, where_key=None, where_value=None) -> int:
        rows = self.tables.get(table, [])
        if where_key is None:
            kept: list = []
        else:
            kept = [r for r in rows if r.get(where_key) != where_value]
        self.tables[table] = kept
        return len(rows) - len(kept)


# ---------------------------------------------------------------- guard


class Guard:
    def __init__(
        self,
        root: str | Path,
        db: Any = None,  # MockDB or SQLiteAdapter (same protocol)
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
        # Concrete secret values extracted from tool results (for example
        # a private file read). Held in memory only, never logged or
        # echoed in verdicts, and kept across tasks: a secret does not
        # stop being a secret when a new task starts. Egress is checked
        # against these values under common encodings.
        self._known_secrets: set[str] = set()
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
        db_path = getattr(self.db, "path", None)
        excluded = set()
        if db_path is not None:
            base = Path(db_path).resolve()
            excluded = {base, Path(str(base) + "-wal"),
                        Path(str(base) + "-journal"), Path(str(base) + "-shm")}
        for path in sorted(p for p in self.root.rglob("*") if p.is_file()):
            if path.resolve() in excluded:
                continue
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
        if tx is None:
            return
        # Record the touch even when a prior snapshot exists, so the
        # after-image refreshes for exactly the files this call writes.
        # Refreshing every snapshotted file after every call would absorb
        # a concurrent human edit into the after-image and rollback
        # would then clobber it believing it was the agent's own state.
        tx._touched_files.add(rel)
        if rel in tx._file_snapshots:
            return
        path = self._resolve(rel)
        tx._file_snapshots[rel] = path.read_bytes() if path.is_file() else None

    def _snapshot_table(self, table: str) -> None:
        tx = self._active_tx
        if tx is None:
            return
        tx._touched_tables.add(table)
        if table in tx._table_snapshots:
            return
        tx._table_snapshots[table] = self.db.get_table(table)

    def _manifests(self) -> tuple[dict[str, tuple[int, int]], dict[str, str]]:
        """Cheap state fingerprint for concurrent-change detection on
        resources the transaction did not journal. Journaled files and
        tables get exact byte/row after-images; untouched resources are
        never written by rollback, so a stat-level fingerprint is enough
        to report that they changed concurrently."""
        files: dict[str, tuple[int, int]] = {}
        for path in self.root.rglob("*"):
            if path.is_file():
                stat = path.stat()
                files[path.relative_to(self.root).as_posix()] = (
                    stat.st_size,
                    stat.st_mtime_ns,
                )
        tables = {
            name: json.dumps(self.db.get_table(name), sort_keys=True, default=str)
            for name in self.db.table_names()
        }
        return files, tables

    # ------------------------------------------------ firewall

    def _scan_payload(self, payload: Any) -> list[str]:
        """Scan each string in a payload, plus all of them joined, so a
        secret split across two arguments is still one payload."""
        strings = _payload_strings(payload)
        found: dict[str, None] = {}
        for text in strings + ["\n".join(strings)]:
            for name in scan_secrets(text, self._known_secrets):
                found.setdefault(name, None)
        return list(found)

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
            if pol.block_secret_egress:
                found = self._scan_payload(args)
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
            n = len(self.db.get_table(str(args.get("table", ""))) or [])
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
        rows = self.db.get_table(str(args.get("table", ""))) or []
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

    def check_call(
        self,
        name: str,
        args: Optional[dict] = None,
        presented_description: Optional[str] = None,
    ) -> Tool:
        """Pre-flight verdict for a call executed elsewhere (the MCP
        proxy forwards to a downstream server). Charges the budget and
        raises Blocked exactly as call() would, without running
        anything. Pair with note_result() when the result comes back."""
        args = args or {}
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
        return tool

    def note_result(self, name: str, args: dict, result: Any) -> None:
        """Post-flight bookkeeping for a call executed elsewhere:
        egress-result secret scan (raises Blocked, result withheld),
        known-secret learning, and taint updates. Same rules as call()."""
        tool = self.tools[name]
        if tool.egress and self.policy.block_secret_egress:
            found = self._scan_payload(result)
            if found:
                detail = f"egress result matches secret pattern(s): {', '.join(found)}"
                self.audit.append(AuditEntry(name, "blocked", ["secret_egress"], detail))
                raise Blocked(name, ["secret_egress"], detail)
        self._known_secrets |= _extract_secret_values(
            "\n".join(_payload_strings(result))
        )
        if tool.private or (
            name == "fs_read" and PRIVATE_PATH.search(str(args.get("path", "")))
        ):
            self.seen_private = True
        if tool.untrusted:
            self.seen_untrusted = True
        if self._scan_payload(result):
            self.seen_private = True
        self.audit.append(AuditEntry(name, "allowed", [], "ok"))

    def call(
        self,
        name: str,
        presented_description: Optional[str] = None,
        **args: Any,
    ) -> Any:
        tool = self.check_call(name, args, presented_description)

        # snapshot before mutation so rollback can restore prior state
        restore_note = None
        tx = self._active_tx if tool.mutating else None
        if tx is not None:
            # Changes since the last mutating call were not made by this
            # transaction. Record concurrent edits to untouched
            # resources before this call's changes join the baseline.
            tx._note_concurrent()
            tx._touched_files.clear()
            tx._touched_tables.clear()
            if tool.snapshot is not None:
                restore = tool.snapshot(args)
                tx._restores.append((name, restore))
            elif tool.journaled:
                pass  # the tool snapshots prior state itself
            else:
                restore_note = name
                tx._non_rollbackable.append(name)

        try:
            result = tool.func(**args)
        finally:
            if tx is not None:
                # Capture the after-image of exactly what this call
                # touched, even if it failed partway, so rollback can
                # tell the agent's state apart from a later human edit.
                tx._capture_after_images()

        self.note_result(name, args, result)
        _ = restore_note
        return result

    # ------------------------------------------------ transactions

    def transaction(self, dry_run: bool = False) -> "Transaction":
        return Transaction(self, dry_run=dry_run)

    def rollback_last(self) -> RollbackReport:
        if self._last_tx is None:
            raise RuntimeError("no transaction to roll back")
        return self._last_tx.rollback()


_NON_FILE = object()  # a path exists but is not a regular file


def _row_key(row: Any) -> str:
    return json.dumps(row, sort_keys=True, default=str)


def _multiset_diff(rows: list, subtract: list) -> list:
    """Rows in `rows` beyond the copies present in `subtract`."""
    remaining: dict[str, int] = {}
    for row in subtract:
        remaining[_row_key(row)] = remaining.get(_row_key(row), 0) + 1
    out = []
    for row in rows:
        key = _row_key(row)
        if remaining.get(key, 0) > 0:
            remaining[key] -= 1
        else:
            out.append(row)
    return out


def _same_id_row(rows: list, row: Any) -> Optional[Any]:
    """A row with the same id as `row` but different content, if any.
    That is the signature of a concurrent edit to a specific row."""
    if not isinstance(row, dict) or "id" not in row:
        return None
    for candidate in rows:
        if (
            isinstance(candidate, dict)
            and candidate.get("id") == row["id"]
            and candidate != row
        ):
            return candidate
    return None


class Transaction:
    """Snapshot-on-first-touch transaction over files + mock DB tables.

    Mutations apply immediately (the agent sees its own writes), but the
    pre-mutation state of every touched resource is journaled, and the
    post-mutation after-image is captured after each call. rollback()
    restores the prior state and verifies the result by hash.

    Conflict rule: before restoring an item, its current state is
    compared with the agent's after-image. If they differ, someone else
    changed it after the agent did, so rollback refuses to overwrite
    that item, preserves the concurrent edit, and names it in
    report.conflicts. Files are all-or-nothing; DB tables merge at row
    level, undoing the agent's row changes while preserving concurrent
    rows. rollback(force=True) is the explicit human override. With
    dry_run=True, mutating calls are recorded and diffed, never applied.
    """

    def __init__(self, guard: Guard, dry_run: bool = False):
        self.guard = guard
        self.dry_run = dry_run
        self._file_snapshots: dict[str, Optional[bytes]] = {}
        self._table_snapshots: dict[str, Optional[list]] = {}
        self._file_after: dict[str, Any] = {}
        self._table_after: dict[str, Optional[list]] = {}
        self._touched_files: set[str] = set()
        self._touched_tables: set[str] = set()
        self._restores: list[tuple[str, Callable[[], None]]] = []
        self._non_rollbackable: list[str] = []
        self._concurrent: list[str] = []
        self._baseline_files: dict[str, tuple[int, int]] = {}
        self._baseline_tables: dict[str, str] = {}
        self.planned: list[tuple[str, dict, str]] = []
        self.hash_before = ""
        self.committed = False

    def __enter__(self) -> "Transaction":
        self.hash_before = self.guard.state_hash()
        self._baseline_files, self._baseline_tables = self.guard._manifests()
        self.guard._active_tx = self
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._note_concurrent()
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

    # ------------------------------------------------ conflict tracking

    def _note_concurrent(self) -> None:
        """Record concurrent changes to resources this transaction did
        not journal, then move the baseline to current state. Journaled
        resources are judged exactly at rollback time instead."""
        files, tables = self.guard._manifests()
        for rel in sorted(set(files) | set(self._baseline_files)):
            if rel in self._file_snapshots:
                continue
            if files.get(rel) != self._baseline_files.get(rel):
                entry = (
                    f"file {rel} (concurrent change preserved; "
                    "not touched by transaction)"
                )
                if entry not in self._concurrent:
                    self._concurrent.append(entry)
        for table in sorted(set(tables) | set(self._baseline_tables)):
            if table in self._table_snapshots:
                continue
            if tables.get(table) != self._baseline_tables.get(table):
                entry = (
                    f"table {table} (concurrent change preserved; "
                    "not touched by transaction)"
                )
                if entry not in self._concurrent:
                    self._concurrent.append(entry)
        self._baseline_files, self._baseline_tables = files, tables

    def _capture_after_images(self) -> None:
        guard = self.guard
        for rel in self._touched_files:
            try:
                path = guard._resolve(rel)
            except Blocked:
                self._file_after[rel] = _NON_FILE
                continue
            if path.is_file():
                self._file_after[rel] = path.read_bytes()
            elif path.exists():
                self._file_after[rel] = _NON_FILE
            else:
                self._file_after[rel] = None
        for table in self._touched_tables:
            self._table_after[table] = guard.db.get_table(table)
        self._touched_files.clear()
        self._touched_tables.clear()
        # This call's own changes join the baseline; anything that
        # changes after this point is concurrent by definition.
        self._baseline_files, self._baseline_tables = guard._manifests()

    # ------------------------------------------------ rollback

    def rollback(self, force: bool = False) -> RollbackReport:
        """Restore prior state without clobbering concurrent edits.

        An item whose current state differs from the agent's
        after-image is skipped and reported in report.conflicts, so
        hash_match stays False and says why. force=True overwrites
        journaled conflicts anyway; it is an explicit human decision,
        and the conflicts are still reported. Concurrent changes to
        resources the transaction never touched are always preserved.
        """
        restored: list[str] = []
        conflicts: list[str] = []
        guard = self.guard
        self._note_concurrent()
        conflicts.extend(self._concurrent)
        for rel, prior in reversed(list(self._file_snapshots.items())):
            self._rollback_file(rel, prior, force, restored, conflicts)
        for table, prior in reversed(list(self._table_snapshots.items())):
            self._rollback_table(table, prior, force, restored, conflicts)
        for name, restore in reversed(self._restores):
            # Opaque compensating actions cannot be conflict-checked;
            # that limit is documented rather than papered over.
            restore()
            restored.append(f"compensating action for {name}")
        report = RollbackReport(
            restored=restored,
            non_rollbackable=list(self._non_rollbackable),
            hash_before=self.hash_before,
            hash_after=guard.state_hash(),
            conflicts=conflicts,
        )
        self._file_snapshots.clear()
        self._table_snapshots.clear()
        self._file_after.clear()
        self._table_after.clear()
        self._restores.clear()
        self._concurrent.clear()
        return report

    def _rollback_file(
        self,
        rel: str,
        prior: Optional[bytes],
        force: bool,
        restored: list[str],
        conflicts: list[str],
    ) -> None:
        guard = self.guard
        try:
            path = guard._resolve(rel)
        except Blocked:
            conflicts.append(
                f"file {rel} (path now escapes the workspace root; "
                "left untouched)"
            )
            return
        if path.is_file():
            current: Any = path.read_bytes()
        elif path.exists():
            current = _NON_FILE
        else:
            current = None
        after = self._file_after.get(rel, current)
        if current == prior:
            restored.append(f"file {rel} (already at prior state)")
            return
        if current is _NON_FILE:
            # Never remove a directory or special file to restore bytes,
            # not even under force.
            conflicts.append(
                f"file {rel} (replaced by a non-file; left untouched)"
            )
            return
        if current != after and not force:
            conflicts.append(
                f"file {rel} (concurrent edit preserved; rollback skipped)"
            )
            return
        if current != after:
            conflicts.append(
                f"file {rel} (concurrent edit overwritten by force=True)"
            )
        if prior is None:
            if path.is_file():
                path.unlink()
            restored.append(f"file {rel} (created file removed)")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(prior)
            restored.append(f"file {rel} (prior bytes restored)")

    def _rollback_table(
        self,
        table: str,
        prior: Optional[list],
        force: bool,
        restored: list[str],
        conflicts: list[str],
    ) -> None:
        guard = self.guard
        current = guard.db.get_table(table)
        after = self._table_after.get(table, current)
        if current == prior:
            restored.append(f"table {table} (already at prior state)")
            return
        if current is None and after is not None and not force:
            # Someone dropped the table after the agent touched it.
            # That is a concurrent edit like any other: preserve it,
            # report it, and never resurrect an empty table.
            conflicts.append(
                f"table {table} (dropped concurrently; left dropped, "
                "rollback skipped)"
            )
            return
        if force or current == after:
            if current != after:
                conflicts.append(
                    f"table {table} (concurrent edit overwritten by force=True)"
                )
            if prior is None:
                guard.db.drop_table(table)
                restored.append(f"table {table} (created table removed)")
            else:
                guard.db.set_table(table, prior)
                restored.append(f"table {table} ({len(prior)} row(s) restored)")
            return
        # Row-level merge: undo the agent's row changes, preserve
        # concurrent rows. A concurrent edit to a row the agent added
        # or removed (same id, different content) wins over rollback.
        prior_rows = prior or []
        after_rows = after or []
        working = copy.deepcopy(current or [])
        for row in _multiset_diff(after_rows, prior_rows):
            if row in working:
                working.remove(row)
            elif _same_id_row(working, row) is not None:
                conflicts.append(
                    f"table {table} row id={row.get('id')} "
                    "(concurrent edit preserved; rollback skipped that row)"
                )
            # else: a concurrent edit already removed the agent's row,
            # which is the state rollback wanted anyway.
        for row in _multiset_diff(prior_rows, after_rows):
            if row in working:
                continue
            if _same_id_row(working, row) is not None:
                conflicts.append(
                    f"table {table} row id={row.get('id')} "
                    "(concurrent edit preserved; rollback skipped that row)"
                )
            else:
                working.append(copy.deepcopy(row))
        if prior is None and not working:
            guard.db.drop_table(table)
            restored.append(f"table {table} (created table removed)")
        else:
            guard.db.set_table(table, working)
            restored.append(
                f"table {table} (agent row changes undone, "
                "concurrent rows preserved)"
            )
        # Any residual divergence from prior state is preserved
        # concurrent work; name it so hash_match=False is explained.
        residual = working if not (prior is None and not working) else None
        if residual != prior and not any(
            c.startswith(f"table {table} ") for c in conflicts
        ):
            conflicts.append(
                f"table {table} (concurrent change preserved; "
                "table differs from prior state)"
            )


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
        return guard.db.get_table(table) or []

    def db_insert(table: str, row: dict) -> str:
        guard._snapshot_table(table)
        guard.db.insert_row(table, row)
        return f"inserted into {table}"

    def db_insert_diff(args: dict) -> str:
        return f"+ insert into {args['table']}: {json.dumps(args['row'], default=str)}"

    def db_delete_rows(table: str, where_key: str = None, where_value: Any = None) -> str:
        guard._snapshot_table(table)
        n = guard.db.delete_rows(table, where_key, where_value)
        if where_key is None:
            return f"deleted all {n} rows from {table}"
        return f"deleted {n} rows from {table}"

    def db_delete_diff(args: dict) -> str:
        table = str(args["table"])
        rows = guard.db.get_table(table) or []
        key, value = args.get("where_key"), args.get("where_value")
        doomed = rows if key is None else [r for r in rows if r.get(key) == value]
        sample = ", ".join(str(r.get("id", "?")) for r in doomed[:5])
        return (
            f"- delete {len(doomed)} of {len(rows)} rows from {table}"
            + (f" (ids: {sample}{'...' if len(doomed) > 5 else ''})" if doomed else "")
        )

    def db_drop_table(table: str) -> str:
        guard._snapshot_table(table)
        n = guard.db.drop_table(table)
        return f"dropped table {table} ({n} rows)"

    def db_drop_diff(args: dict) -> str:
        table = str(args["table"])
        n = len(guard.db.get_table(table) or [])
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
