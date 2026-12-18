# txguard

**Agents can act. Every action can be undone.**

A flight recorder for AI agents, with verified undo: every mutating
tool call is journaled outside the workspace before it happens, so
`txguard log` shows what your agent did while you slept and
`txguard undo` restores the before-state, refusing to clobber a file
that changed again since. Around the recorder sit a deterministic
tool firewall, dry-run diffs, snapshot rollback verified by hash, and
a per-task budget kill-switch. Stdlib-only Python, no model calls in
the enforcement path, no telemetry, no paid APIs. What it does with
its position in your tool path, stated verifiably:
[docs/TRUST.md](docs/TRUST.md) · [docs/HOOKS.md](docs/HOOKS.md) ·
[docs/MCP-PROXY.md](docs/MCP-PROXY.md)

[![CI](https://github.com/aniketatgithub/txguard/actions/workflows/ci.yml/badge.svg)](https://github.com/aniketatgithub/txguard/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

![txguard demo](docs/demo.gif)

A code freeze written in a chat prompt is not a freeze. In July 2025 an
agent deleted a production database during an explicit code freeze,
because the freeze lived in the prompt and the credentials were real.
Approval prompts do not fix this: people approve almost all of them.
txguard moves the brake to the tool boundary, where rules are
deterministic and mutations are journaled before they happen.

## Measured, not claimed

Simulated agent, mock DB, mock egress (nothing touches the network).
The enforcement code path is the real one. Reproduce with
`python -m txguard demo`:

| Check | Result |
|---|---|
| Demo attacks blocked (freeze drop, secret exfiltration, MCP rug pull) | 3/3 |
| Bench attack scenarios blocked (6 encoded-secret egress, 8 shell spelling variants) | 24/24 |
| Shell denylist corpus (split/long flags, $IFS, quote splices, wrappers, variables, pipe-to-interpreter, find -delete, force push) | 55/55 attacks blocked, 0/37 benign controls blocked |
| Benign legit tool calls falsely blocked | 0/60 |
| Rollback restores hash-identical state | yes, verified by SHA-256 |
| Rollback with a concurrent human edit | human edit preserved, conflict reported, hash mismatch explained |
| Demo + bench runtime | under 0.1s |
| SQLite rollback (insert + delete + drop, real file) | hash-identical, exact schema restored |
| Postgres rollback (insert + delete + drop) | hash-identical in CI against a real postgres:16 service; drop-undo recreates columns/PK/defaults, not indexes/FKs/triggers |
| Flight-recorder undo (hook pre/post, modify + create + delete + shell manifest) | byte-identical restore, concurrent edit = conflict, never clobbered |
| MCP proxy (rug pull, new tool, encoded secret egress, trifecta, freeze) | blocked before forwarding, downstream never sees the call |
| Journal tamper evidence | hash-chained records, `txguard doctor` names the first broken line; journal tree 0700/0600 on POSIX |
| Audit export | JSONL (`export_audit` / `Guard(audit_path=...)`, outside workspace, 0600), planted-secret test greps raw + base64 + reversed forms out; `txguard audit PATH` counts verdicts/rules, corrupt lines counted |
| Git journal backend (edit + create + delete, tracked + untracked) | hash-identical rollback, HEAD and index untouched, committed blobs deduplicated |
| Unit tests | 143 (incl. seeded rollback property tests), CI on Python 3.10 to 3.13 (Linux full matrix; macOS/Windows 3.10 + 3.13), plus a postgres:16 service job for the live adapter tests |

## Install

```bash
pip install git+https://github.com/aniketatgithub/txguard
python -m txguard demo   # the replay above, plus the bench
```

As an agent skill (setup, log/undo workflow, freeze and MCP proxy
guidance for your coding agent):

```bash
npx skills add aniketatgithub/txguard
```

## Quickstart

```python
from txguard import Blocked, Budget, Guard, MockDB, Policy, register_builtins

guard = Guard(
    "./workspace",
    db=MockDB({"users": [{"id": 1, "name": "ada"}]}),
    policy=Policy(freeze=False, max_delete_rows=100),
    budget=Budget(max_calls=50, max_tokens=20_000, max_cost_usd=0.50),
)
register_builtins(guard)  # fs, shell, mock DB, mock HTTP/email tools

# Dry-run diff before anything changes
print(guard.preview("db_drop_table", table="users"))
# - DROP TABLE users (1 rows would be destroyed)

# Mutations inside a transaction are journaled and undoable
with guard.transaction() as tx:
    tx.call("fs_write", path="app.py", content="print('v2')\n")
    tx.call("db_insert", table="users", row={"id": 2, "name": "grace"})

report = tx.rollback()          # one command, whole transaction
assert report.hash_match        # state is hash-identical to before
# If someone edited a touched file after the agent did, rollback
# preserves their edit instead of clobbering it, names the item in
# report.conflicts, and hash_match stays False with the reason attached.
# tx.rollback(force=True) is the explicit human override.

# Firewall verdicts are exceptions with rules and a diff attached
guard.policy.freeze = True      # enforced freeze, not a prompt
try:
    guard.call("db_drop_table", table="users")
except Blocked as exc:
    print(exc.rules, exc.diff)  # ['code_freeze'] + the dry-run diff
```

For a real database, swap the mock for the SQLite or Postgres
adapter. The tool names, firewall rules, diffs, and rollback
semantics are identical; only the storage is real:

```python
from txguard import Guard, SQLiteAdapter, register_builtins

guard = Guard("./workspace", db=SQLiteAdapter("app.db"))
register_builtins(guard)
with guard.transaction() as tx:
    tx.call("db_insert", table="users", row={"id": 2, "name": "grace"})
    tx.call("db_drop_table", table="scratch")
report = tx.rollback()  # rows restored; a dropped table is recreated
                        # from its exact captured CREATE TABLE
```

Identifiers must match `[A-Za-z_][A-Za-z0-9_]*` and values are always
bound parameters, so neither can smuggle SQL. Restore is compensating
and row-level: only excess rows are deleted and only missing rows are
inserted, so concurrent human rows survive and untouched rows keep
their rowids. Inserting into a missing table creates it with inferred
columns; create your own schema for anything serious.

Postgres is the same shape, bring your own driver (txguard stays
stdlib-only; the adapter speaks DB-API 2.0):

```python
import psycopg
from txguard import Guard, PostgresAdapter, register_builtins

guard = Guard("./workspace", db=PostgresAdapter(psycopg.connect(dsn)))
# or PostgresAdapter(dsn) with psycopg/psycopg2 installed
register_builtins(guard)
```

One schema per adapter (`schema="public"` by default). The adapter
commits after every mutation so concurrent human writes are visible
at rollback time, and a failed statement rolls back instead of
poisoning the connection with an aborted transaction.

Wrap your own tools the same way. Flags carry the semantics:

```python
from txguard import Tool

guard.register(Tool(
    name="create_github_pr",
    description="Open a pull request.",
    func=open_pr,          # your real implementation
    egress=True,           # data leaves the boundary
    cost_usd=0.001,
))
```

## Flight recorder for your coding agent

The same journal, driven by your agent's own hooks instead of the
Python API. Merge `txguard hooks-config` into `.claude/settings.json`
(Claude Code PreToolUse/PostToolUse; any harness that runs a command
with a JSON payload on stdin works), then:

```bash
txguard log          # what the agent changed, entry by entry
txguard undo last    # restore the before-state of the newest entry
txguard doctor       # journal perms, hash chain, pending, hook wiring
txguard prune --older-than-days 30   # retention cap for entries + blobs
txguard uninstall --settings ~/.claude/settings.json  # unwire hooks
```

Before a Write/Edit/Bash tool runs, the pre hook snapshots the
before-state (the target file, or a bounded workspace manifest for
shell); after it runs, the post hook appends one entry to an
append-only journal outside the workspace
(`~/.local/share/txguard`, override with `TXGUARD_HOME`; a journal
inside the workspace is refused, so the agent cannot delete its own
recorder). Raw tool inputs are never stored, since commands and
contents can carry secrets: entries keep tool name, paths, hashes, and
the before-image blobs undo needs. Those blobs are plaintext, so on
POSIX the journal tree is owner-only (0700 directories, 0600 files,
repaired on open), and records are hash-chained so editing or
deleting a past entry is detectable with `txguard doctor`.
Hooks never block the agent; a recording failure goes to stderr and
the hook exits 0. Undo refuses to clobber a file that changed again
after the agent touched it, names the conflict, and exits 2;
`--force` is the explicit override. Prefer user-level hook settings
(`~/.claude/settings.json`) over project-level so a workspace rewrite
cannot quietly unwire the recorder. Details and honest limits:
[docs/HOOKS.md](docs/HOOKS.md) and [docs/TRUST.md](docs/TRUST.md).


## MCP stdio proxy

Wrap any MCP server and the same firewall runs at its tool boundary:

```bash
txguard mcp-proxy -- npx -y some-mcp-server
```

The first `tools/list` pins a SHA-256 of each tool's name,
description, and input schema outside the workspace. A later
description change (the MCP rug pull) or a newly appearing tool
blocks calls to it until a human reviews and re-pins. Every
`tools/call` is checked before forwarding: freeze, irreversible
gating, secret-egress scan including encoded forms of secrets seen
in earlier results, lethal-trifecta taint, and a session budget.
Blocked calls never reach the server; the client gets a JSON-RPC
error naming the rules. Tool flags come from MCP annotations
(`readOnlyHint`, `openWorldHint`) with per-tool overrides in a JSON
config. The proxy cannot undo a downstream effect, and says so:
mutating calls are gated, irreversible ones need explicit approval.
Details and honest limits: [docs/MCP-PROXY.md](docs/MCP-PROXY.md).


## What it enforces

1. **Deterministic firewall.** Same call, same verdict, every time.
   - *Lethal trifecta:* once a task has touched private data and
     untrusted content, egress is blocked for the rest of the task,
     whatever the payload looks like.
   - *Tool-description pinning:* registration pins a SHA-256 hash of the
     tool name, description, and schema. A server that later presents a
     changed description (the MCP rug pull) is blocked until a human
     reviews and re-pins.
   - *Secret-egress scan:* egress arguments and egress results are
     scanned for secret patterns (cloud keys, tokens, private key
     blocks, env-style assignments) and for concrete secret values seen
     in earlier tool results, such as a private file read. Both are
     checked under base64, hex, URL-encoding, reversal, separator
     splitting, and case folding, with up to two decoding layers.
     Values are never echoed in verdicts.
   - *Enforced freeze, blast-radius caps, shell denylist, workspace
     path confinement.*
2. **Dry-run diff preview.** File writes render a unified diff; DB
   deletes and drops render row counts; email renders recipient and
   subject. Blocked verdicts carry the diff, so a human sees exactly
   what was stopped.
   Irreversible tools can be judged per call instead of by a blanket
   boolean: `Policy(approval_callback=...)` receives the tool, a copy
   of the arguments, and that diff, and returns yes or no for that one
   call (`console_approval()` prints the diff and reads a yes/no for
   local agents). The audit log records who approved and the SHA-256
   of the exact diff shown, never the diff itself. Deny, an exception,
   or EOF at the prompt all fail closed, and the callback is never
   asked when another rule already blocked the call: nobody gets
   offered the chance to approve a secret leak.
3. **Snapshot + compensating rollback.** Inside a transaction, the
   prior state of every touched file and DB table is journaled on first
   touch, and the after-image of each call is captured. `rollback()`
   restores prior state and verifies it by hash, but before restoring
   an item it checks the current state against the agent's after-image.
   If they differ, a concurrent edit landed in between: that item is
   skipped, the human edit is preserved, and the conflict is named in
   `report.conflicts` instead of the edit being silently clobbered
   under a `hash_match=True`. Files are all-or-nothing; DB tables merge
   at row level, undoing the agent's row changes while preserving
   concurrent rows. Custom tools register a compensating action; tools
   without one are reported as non-rollbackable, never silently skipped.
   For large workspaces, `Guard(root, file_journal="git")` stores file
   snapshots as git blob objects instead of in-memory bytes: committed
   content deduplicates to zero extra storage, untracked files work the
   same, and HEAD, the index, and history are never touched (snapshot
   blobs stay unreachable until `git gc`). Conflict semantics and hash
   verification are identical, and the full POSIX permission mode is
   journaled alongside the blob id and restored with the bytes.
4. **Per-task budget kill-switch.** Tool calls, estimated tokens, and
   cost, each a hard stop checked before the call runs. Blocked
   attempts count against the budget, so a looping agent burns out
   instead of probing forever.

## Honest scope

- **Some actions cannot be undone by anyone.** A sent email, a charged
  card, a third-party API call with no compensating action. txguard
  gates those behind explicit policy approval and shows a dry-run diff.
  It does not pretend to roll them back.
- **The demo agent is simulated and the HTTP/email tools are mocks.**
  The MCP proxy is real: it wraps a live downstream server over stdio
  and enforces before forwarding, but it cannot undo that server's
  effects.
  They never touch the network. The DB tools run on a real SQLite file
  via `SQLiteAdapter`, a real Postgres via `PostgresAdapter` (your
  DB-API driver; tested in CI against postgres:16), or the in-memory
  `MockDB` for demos. Swap in
  real egress tools with the same flags (`egress=True`,
  `irreversible=True`, `private=True`, `untrusted=True`) to enforce the
  same policy on a live stack.
- **SQLite undo has edges.** An `AUTOINCREMENT` sequence is not rewound
  (restored rows are hash-identical; future ids may skip). Restore
  writes fire triggers and foreign-key actions on the rows they touch,
  like any write. A table dropped concurrently by a human after the
  agent touched it stays dropped and is reported as a conflict;
  `rollback(force=True)` is the explicit override.
- **Postgres drop-undo is row recovery, not schema recovery.** A
  dropped table is recreated from captured column name/type/length,
  NOT NULL, defaults, and primary key. Indexes, foreign keys, check
  constraints, triggers, row security, and grants are not restored,
  and a `nextval(...)` default whose sequence died with the table
  will fail to recreate. Sequences are not rewound, and re-inserting
  a deleted row with an explicit id does not advance its sequence.
- **Secret detection has hard limits.** Known encodings of known
  shapes and of secret values seen in tool results are blocked, but
  encryption, a secret chunked across separate calls, nesting deeper
  than two decoding layers, or a novel secret shape that was never
  read through a tool result can still pass. The lethal-trifecta rule
  is the backstop: after private data plus untrusted content, egress
  stops regardless of payload. Known secret values are held in memory
  only and never logged, but they do live in the Guard process.
- **Rollback conflict detection is exact for journaled files and DB
  rows, approximate elsewhere.** Concurrent changes to resources the
  transaction never touched are preserved and reported using a
  stat-level fingerprint, so a same-size edit inside one filesystem
  timestamp tick can go unreported (it is still never overwritten).
  Row identity for merge conflicts uses the `id` field when present.
  Opaque compensating actions registered by custom tools cannot be
  conflict-checked. File bytes and POSIX permission mode are
  restored (mode is part of the state hash, so a leftover agent
  `chmod` fails verification instead of passing silently);
  timestamps and extended attributes are not. One asymmetry: in a
  `Guard` transaction a mode-only divergence never counts as a
  conflict, because an agent `chmod` after its last write is not in
  the after-image and undoing it is the point, so a human chmod-only
  change in that same window is overwritten while human bytes are
  always preserved. The hook journal captures its after-image after
  the tool runs, so there a later human `chmod` is a conflict.
- **Shell is denylist-checked and marked non-rollbackable.** The
  denylist normalizes spelling variants ($IFS, quote/backslash
  splices, hex quoting, variable expansion) and matches on command
  position, so `echo 'rm -rf / is dangerous'` runs while
  `a=rm; $a -rf /` does not; the measured corpus is 55/55 attacks
  blocked, 0/37 benign controls. It is still a seatbelt, not
  containment: writing a script file and running it, an interpreter
  API the list does not name, or deeper encoding gets past any
  denylist. Recursive force delete is gated wherever it points,
  including a build directory; recursive delete without force is
  allowed inside the workspace and gated at system roots. A shell
  with real credentials is still a shell. Prefer narrow tools, or
  freeze.
- This is a spike: one enforcement core, built-in tools, tests, and a
  measured demo.

## Why not a sandbox, observability, or approval prompts?

Sandboxes isolate code execution; they do not undo a SaaS or database
effect made with a legitimate credential. Observability records the
damage after it happens. Approval prompts put a human in front of every
action, and humans rubber-stamp. txguard is the missing layer between
them: deterministic rules at the tool boundary, diffs a human can read
in seconds for the irreversible few, and undo for everything else.

## Roadmap

- Postgres adapter shipped in 0.11.0 (SQLite in 0.3.0); git-backed
  file journal in 0.10.0; approval callback in 0.9.0; audit log
  export in 0.8.0

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose the next
adapter; adapters land only when they can be tested end to end.

## Maintenance and support

This is a small, single-maintainer project with a deliberate ceiling:
one stdlib-only enforcement core, built-in tools, and adapters added
only when they can be tested end to end. There is no SLA. Issues and
pull requests are handled on a best-effort basis, response times are
not guaranteed, and security reports get priority without a promised
timeline. Pin a version, read the changelog before upgrading, and
fork if you need guarantees this project does not offer. The honest
scope section above is part of the contract: if a limit listed there
is a dealbreaker for your stack, do not deploy around it and hope.

## License

MIT. See [LICENSE](LICENSE).

<!-- mcp-name: io.github.aniketatgithub/txguard -->
