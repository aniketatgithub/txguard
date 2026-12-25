# txguard

**Agents can act. Every action can be undone.**

txguard is an AI agent safety tool: a flight recorder for coding
agents with verified undo and rollback. It records Claude Code hooks
and MCP tool calls in a hash-chained audit journal outside the
workspace, journaling each mutation before it happens, so
`txguard log` shows what your agent did while you slept and
`txguard undo` restores the before-state. Undo refuses to clobber a
file that changed again since the agent touched it. Around the
recorder sit a deterministic tool firewall, dry-run diffs, snapshot
rollback verified by SHA-256 hash, and a per-task budget
kill-switch. Stdlib-only Python, no model calls in the enforcement
path, no telemetry, no paid APIs. What it does with its position in
your tool path, stated verifiably:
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

## Install

```bash
pip install git+https://github.com/aniketatgithub/txguard
python -m txguard demo   # measured demo replay, plus the bench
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

Runnable version, no install needed from a clean clone:
[`examples/guard_quickstart.py`](examples/guard_quickstart.py)
(`python3 examples/guard_quickstart.py` writes inside a transaction,
rolls it back, and prints the before/after state hash match).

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

Identifiers for tables txguard creates must match
`[A-Za-z_][A-Za-z0-9_]*`; a table that already exists keeps whatever
name and column names your database has, matched against the schema
and quote-escaped. Values are always bound parameters, so neither
can smuggle SQL. Restore is compensating
and row-level: only excess rows are deleted and only missing rows are
inserted, so concurrent human rows survive, untouched rows keep
their rowids, and a restored row reclaims its original rowid
when it is still free. Inserting into a missing table creates
it with inferred columns; create your own schema for anything serious.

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

## Flight recorder for Claude Code hooks

The same journal, driven by your agent's own hooks instead of the
Python API. Merge `txguard hooks-config` into `.claude/settings.json`
(Claude Code PreToolUse/PostToolUse; any harness that runs a command
with a JSON payload on stdin works), then:

```bash
txguard log          # what the agent changed, entry by entry
txguard log --json   # same entries as one JSON array, for scripts
txguard undo last    # restore the before-state of the newest entry
txguard doctor       # journal perms, hash chain, pending, hook wiring
txguard doctor --json  # per-check pass/fail/skip for CI or cron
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
description, input schema, and annotations outside the workspace.
A later description or annotation change (the MCP rug pull,
including a quiet flip to `readOnlyHint`) or a newly appearing
tool blocks calls to it until a human reviews and re-pins. Every
`tools/call` is checked before forwarding: freeze, irreversible
gating, secret-egress scan including encoded forms of secrets seen
in earlier results and fragments of a known secret split across
calls, lethal-trifecta taint, and a session budget. Shapes that
would skip the check are refused instead: a call sent as a
notification is dropped, malformed params and reuse of a pending
request id get JSON-RPC errors, and error results are bookkept
like results, so a secret in an error message is learned and an
egress error carrying one is withheld.
Blocked calls never reach the server; the client gets a JSON-RPC
error naming the rules. Tool flags come from MCP annotations
(`readOnlyHint`, `openWorldHint`) with per-tool overrides in a JSON
config. The proxy cannot undo a downstream effect, and says so:
mutating calls are gated, irreversible ones need explicit approval.
Details and honest limits: [docs/MCP-PROXY.md](docs/MCP-PROXY.md).

## Measured, not claimed

Demo, bench, and rollback rows were measured on 2026-12-18 against
txguard 0.21.13. Method: simulated agent, mock DB, and mock egress,
so nothing touches the network; the enforcement code path is the
real one. The Postgres row comes from the CI job running against a
real postgres:16 service. The shell denylist corpus row is current
as of v0.21.301 (2026-12-24) and grows with each release; see
CHANGELOG.md for its history. Reproduce the demo rows with
`python -m txguard demo`:

| Check | Result |
|---|---|
| Demo attacks blocked (freeze drop, secret exfiltration, MCP rug pull) | 3/3 |
| Bench attack scenarios blocked (6 encoded-secret egress, 8 shell spelling variants) | 24/24 |
| Shell denylist corpus (split/long flags, $IFS, quote splices, wrappers, variables, pipe-to-interpreter, find -delete, force push, infra destroy) | 2664/2664 attacks blocked, 0/2669 benign controls blocked |
| Benign legit tool calls falsely blocked | 0/60 |
| Rollback restores hash-identical state | yes, verified by SHA-256 |
| Rollback with a concurrent human edit | human edit preserved, conflict reported, hash mismatch explained |
| Demo + bench runtime | under 0.1s |
| SQLite rollback (insert + delete + drop, real file) | hash-identical, exact schema restored including indexes and triggers (recreated after the rows, so triggers do not fire on the restore) |
| Postgres rollback (insert + delete + drop) | hash-identical in CI against a real postgres:16 service; foreign-key cascaded child rows restored with the parent; drop-undo recreates columns/PK/defaults plus indexes, FK/check/unique constraints, triggers, and table/column comments after the rows (triggers do not fire on the restore) |
| Flight-recorder undo (hook pre/post, modify + create + delete + shell manifest) | byte-identical restore, concurrent edit = conflict, never clobbered |
| Symlink journaling (plant, retarget, file/link swaps, write-through) | hook recorder: recorded with link target + target hash; undo restores the link or file; a write through a link is recorded and reported not undoable, target bytes never copied into the journal. Guard transactions (memory + git backends): the link itself is journaled state in `state_hash`, snapshots, and rollback; a write through a link journals the in-workspace target too, so rollback undoes it; `fs_delete` removes the link, not the target |
| Directory journaling (empty-dir create/remove/chmod, file/dir swaps, implicit parents) | hook recorder (manifest + target ancestors), Guard transactions, and git backend all journal existence + POSIX mode; undo removes only empty directories, so contents a human added inside are a conflict, never a recursive delete; directories are in `state_hash` and the concurrent-change manifest; the workspace root itself is a directory entry too, so `chmod 777 .` or an xattr on the root records and undoes instead of passing unseen |
| Large and sparse files (400 MB sparse snapshot, created sparse file, sparse concurrent edit) | every surface streams or caps its reads: the hook recorder hashes oversize files in chunks and stores no blob, `state_hash` streams, git-backend restore streams from the object store, and the Guard memory backend journals files over 16 MB as size + SHA-256, naming them not-undoable at rollback instead of loading them whole (the git backend has no cap) |
| Metadata journaling (touch-only edit, identical rewrite, xattr strip, mtime reset hiding an edit, chown, chattr) | mtime, `user.*` xattrs plus POSIX ACLs and file capabilities (`system.posix_acl_*`, `security.capability`), ownership (uid/gid), and user-settable inode flags (immutable, append, nodump, noatime, and peers) are journaled state on every surface (hook recorder, Guard memory + git backends, `state_hash`, concurrent manifest); undo restores them (ownership before mode, since chown clears setuid/setgid; blocking flags cleared first and reapplied last), metadata-only undo preserves the inode, oversize xattrs (over 64 KiB stored) are detected by digest and named not-undoable, and an ownership, capability, or immutable/append hand-back this process lacks privilege for is named a conflict, never a clean undo |
| MCP proxy (rug pull incl. annotation flip, new tool, encoded secret egress, trifecta, freeze, notification call, pending-id reuse, secret in error result) | blocked before forwarding, downstream never sees the call; egress error carrying a secret withheld |
| Journal tamper evidence | hash-chained records, `txguard doctor` names the first broken line, and `undo`/`prune` refuse to act on a broken chain (`--force` does not override), so a forged record cannot aim undo at unrelated files and prune cannot re-chain an edit into a verifying journal; journal tree 0700/0600 on POSIX; appends and prune rewrites hold a cross-process lock, so parallel hook processes cannot fork the chain or drop each other's entries (8 writers x 25 appends verified in tests); the recorder never journals its own state, so a tool call aimed at the journal root records no change and undo refuses legacy entries naming recorder files; each change records where its parent directory resolved, so a parent swapped for a symlink after recording cannot aim the restore or delete outside the workspace (`--force` does not override), while edits through a parent symlink that was already there still undo; a symlink planted inside the journal tree itself (`journal.jsonl`, `blobs/`, `pending/`, lock) is never followed, recording/undo/prune refuse naming it and `doctor` fails on it, and blob references are only the content hashes txguard minted; parallel calls of one tool match their pending snapshots by tool-use id or target paths, never by session and tool alone, so one call's post hook cannot consume another's snapshot and leave its edit unrecorded, and a duplicate post hook cannot double-record |
| Audit export | JSONL (`export_audit` / `Guard(audit_path=...)`, outside workspace, 0600), planted-secret test greps raw + base64 + reversed forms out; `txguard audit PATH` counts verdicts/rules, corrupt lines counted |
| Git journal backend (edit + create + delete, tracked + untracked) | hash-identical rollback, HEAD and index untouched, committed blobs deduplicated |
| Unit tests | 492 (incl. seeded rollback property tests), CI on Python 3.10 to 3.13 (Linux full matrix; macOS/Windows 3.10 + 3.13), plus a postgres:16 service job for the live adapter tests |

## Architecture

Three entry points share one enforcement core and one journal format.
Each entry point journals before-state outside the workspace before a
mutation runs, then records the after-state for conflict checks.

```text
Claude Code hooks ----> txguard hook pre/post --+
Python Guard API -----> Guard / transaction ----+--> audit journal
MCP client -----------> txguard mcp-proxy ------+    (outside workspace)
                              |                            |
                              v                            v
                       deterministic firewall        txguard log / undo
                       (freeze, pinning,             txguard doctor / audit
                        secret-egress, budget)
```

| Component | Role |
|---|---|
| `txguard/core.py` | `Guard`, `Policy`, `Budget`, tool registry, firewall verdicts, dry-run diffs, transaction rollback |
| `txguard/journal.py` | Hook journal: before-image blobs, hash-chained entries, `log`, `undo`, `doctor`, prune |
| `txguard/git_journal.py` | Optional git-blob file journal for large workspaces; HEAD and index stay untouched |
| `txguard/mcp_proxy.py` | MCP stdio proxy: tool-description pinning and per-call checks before forwarding |
| `txguard/audit.py` | JSONL audit export and `txguard audit` summary counts |
| `txguard/sqlite_adapter.py`, `txguard/postgres_adapter.py` | Real database rollback for SQLite files and Postgres via a DB-API 2.0 driver |
| `txguard/cli.py` | `txguard` command: demo, hooks-config, log, undo, doctor, audit, mcp-proxy |

The journal lives outside the workspace (`~/.local/share/txguard` by
default, override with `TXGUARD_HOME`) and a journal path inside the
workspace is refused, so an agent cannot delete its own recorder.
Raw tool inputs are never stored. Entries keep tool name, paths,
hashes, and the before-image blobs undo needs.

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
     checked under base64, base32, base58, base85/ascii85, hex,
     punctuation-chunked base64/base32 and separated hex pairs,
     URL-encoding, quoted-printable, byte-value lists
     (decimal/octal/binary/0x), CSS escapes, reversal, separator
     splitting, case folding, ROT13 and every other Caesar shift,
     Atbash, base45, uuencoding, HTML entities, \\u and octal
     escapes, Unicode lookalikes (fullwidth and
     Cyrillic/Greek homoglyph forms, zero-width and combining-mark
     insertions, invisible tag characters), UTF-16, and compression
     (gzip/zlib/deflate/bz2/lzma) under an encoding, with up to three
     decoding layers and capped decompression.
     Values are never echoed in verdicts. A network stage inside
     the shell tool (curl, gh api, dig, scp, a socket one-liner,
     /dev/tcp, package publish and deploy uploads like
     `npm publish`/`twine upload`/`kubectl cp`, a local file
     server) counts as egress and gets the same scan, split-secret
     coverage, and trifecta block; carrying a credential source
     without a literal secret (`curl -d @.env`, `curl -d @.npmrc`,
     an environment dump piped to nc, `$AWS_SECRET_ACCESS_KEY` in
     the payload) blocks too. Mentions (`grep curl docs/`), plain
     downloads, template fetches, and install/build subcommands of
     the same tools stay allowed.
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

## Honest limits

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
- **SQLite undo has edges.** An `AUTOINCREMENT` counter is hashed
  state and rollback rewinds ids the agent consumed, including
  after a drop destroys the counter row; a counter a human moved
  concurrently is preserved and named as a conflict, and counters
  in ATTACHed databases are hashed only. Restore
  writes fire triggers and foreign-key actions on the rows they touch,
  like any write. Drop-undo recreates the table's indexes and triggers
  after its rows; a dependent that cannot be recreated (concurrent
  rows now violate a unique index), or one a human dropped
  concurrently, is left absent and reported as a hash mismatch, never
  silently reversed. With `foreign_keys=ON`, child rows a cascade
  removed or rewrote (ON DELETE CASCADE / SET NULL / SET DEFAULT,
  transitively) are restored with the parent; a concurrent human edit
  to such a child row is preserved and reported as a hash mismatch.
  A table dropped concurrently by a human after the
  agent touched it stays dropped and is reported as a conflict;
  `rollback(force=True)` is the explicit override. Views and
  their INSTEAD OF triggers are part of the hashed state, so a
  view dropped or redefined outside the adapter reports a hash
  mismatch instead of passing silently. The application-owned
  header fields (`user_version`, where migration tools record
  the schema version, and `application_id`) are hashed too, so
  a concurrent migration bump reports a mismatch instead of
  passing as hash-identical, and so are the persistent
  storage settings (journal mode, page size, encoding,
  auto-vacuum mode), so an outside flip to WAL or a VACUUM
  that lands a new page size reports a mismatch instead of
  being absorbed silently; per-connection pragmas
  (synchronous, cache size, secure_delete) are session state
  and stay unhashed. Databases ATTACHed to a
  connection passed in are hashed too (schema, dependents,
  views, header fields, rows), so a change in an attached
  database, or attaching/detaching one mid-transaction, reports
  a mismatch instead of passing unseen; temp objects are
  connection-local scratch and stay unhashed. Hashed state is
  encoded type-faithfully, so a concurrent edit that only
  changes a value's type (a BLOB swapped for the TEXT that
  spells it) reports a mismatch instead of passing as
  hash-identical, and a column named like the adapter's
  internal rowid alias is hashed like any other. Virtual tables (FTS5,
  rtree) restore through their own rows; their shadow tables are
  excluded from enumeration and hashing, because an index rebuilt
  from the same rows is not byte-identical and must not
  false-alarm an exact undo. Restore deletes excess rows by
  rowid, never by value equality, so undoing an inserted
  collation variant ('abc' beside an original 'ABC' in a
  NOCASE column) or numeric-type variant (1.0 beside a stored
  1) removes the agent's row, not the original it compares
  equal to. Postgres restore is exact the same way: row
  matching is type-faithful and excess rows delete by
  tableoid + ctid, so undoing an inserted Decimal('1.0')
  beside an original Decimal('1.00'), or -0.0 beside 0.0,
  removes the agent's row, not the original it compares
  equal to.
- **Postgres drop-undo has edges.** A dropped table is recreated
  from captured column names, exact deparsed types (arrays,
  enums, domains, and precision, via pg_catalog format_type)
  and non-default collations, NOT NULL, defaults,
  generated-column expressions, and primary key under its
  captured name (a custom-named key, a renamed or pre-attach
  partition clone, and a clone suffixed past a local index
  occupying the auto-generated name all come back exact; a
  name a human took after the drop falls back to unnamed and
  reports a mismatch), and its indexes, foreign-key / check / unique /
  exclusion constraints (a partition clone validated on its
  partition alone under a NOT VALID parent constraint is
  revalidated, not re-added; a partition's own unlinked
  foreign key, local unique and exclusion constraints,
  custom-named unique and validated foreign-key clones, and
  a partition's plain indexes (a local index occupying the
  auto-generated clone name, a custom-named plain or unique
  clone) and a subpartitioned partition's partitioned
  indexes (a renamed clone, one that predated the attach, a
  clone suffixed past a local partitioned index occupying
  the auto-generated name) replay before the reattach, the
  partitioned ones with their leaf indexes attached first,
  so clone naming and merges come back exactly instead of
  colliding, renaming, or leaving the captured index
  invalid beside a fresh clone),
  triggers, replica identity (FULL /
  NOTHING / USING INDEX, replayed once its index exists again),
  and inheritance / partitioning (a dropped partition or
  inheritance child reattaches to its parent with its bound; a
  dropped partitioned table is recreated with its partition key
  and its partitions reattached before its rows route back),
  publication membership (a table explicitly added to a
  logical-replication publication is re-added with its row
  filter and column list; FOR ALL TABLES / FOR TABLES IN
  SCHEMA membership rejoins on its own and is hashed so a
  concurrent publication change reports a mismatch; a
  captured sequence's own membership is re-added when
  rollback recreates the sequence, FOR ALL SEQUENCES
  membership rejoins on its own (Postgres 19+, where sequences
  can join publications at all), and a surviving shared
  sequence keeps whatever a human did to its membership),
  row security (enabled / forced
  and every policy; the flags replay with ONLY so a partitioned
  parent enabled on the parent alone does not flip its partitions,
  whose own flags replay separately; the same ONLY spelling
  covers every other replayed setting that can recurse to
  descendant tables: unlogged, access method, storage
  parameters, replica identity, and column storage /
  compression / statistics, so a parent tuned on its own does
  not flip its partitions or inheritance children either), and
  table and column grants
  are recreated after its rows (so a trigger does not fire on the
  restore itself and a forced policy cannot filter it). A dependent that cannot
  be recreated (concurrent rows now violate a unique index, a
  referenced parent is still missing), or one a human dropped
  concurrently, is left absent and reported as a hash mismatch,
  never silently reversed; the grantor of a grant is not preserved.
  The table owner is captured and handed back after the dependents,
  so owner-implicit privileges follow the original owner; where the
  adapter cannot hand ownership over (no membership in that role),
  the table stays adapter-owned and the mismatch is reported.
  Sequences a column defaults from are captured: owned ones
  (serial / identity) are recreated with the table, identity
  generation and sequence options (start, increment, bounds,
  cache, cycle) included, a renamed identity sequence renamed
  back, and a shared sequence the column does not
  own is recreated only if it is gone by rollback time and never
  claimed as owned, so a later drop cannot destroy it for the
  other tables sharing it. A recreated sequence also gets its
  own grants, comment, and owner back (an owned sequence
  recreated plain would leave the app role that held USAGE
  unable to draw ids; only a shared sequence can carry an
  owner apart from the table owner, and a recreated one came
  back adapter-owned), and a human grant, revoke, comment
  edit, or owner change on a surviving sequence reports as a
  hash mismatch. Rollback
  advances a sequence past the
  largest restored value in its column so the next default insert
  cannot collide with a row restored under an explicit id;
  sequences are never rewound, so future ids may skip values the
  agent consumed.
  Child rows a foreign-key cascade removed or rewrote on delete
  (ON DELETE CASCADE / SET NULL / SET DEFAULT, transitively) are
  restored with the parent, same as SQLite; a concurrent human
  edit to such a child row is preserved and reported as a hash
  mismatch.
  Foreign tables are captured too (server, table options,
  and column options), so a drop-undo recreates the definition
  and the remote rows read back unchanged; rollback never
  writes foreign rows, so a row inserted or deleted through
  the wrapper, or a human option change, reports as a hash
  mismatch instead of being silently claimed or reversed.
  Table rules are captured too (pg_rewrite, the _RETURN view
  rule excluded) and replayed after the rows, so a DO INSTEAD
  rule that swallows or rewrites writes survives a drop-undo
  instead of silently changing what later writes do, and a
  human rule change reports as a hash mismatch. Extended
  statistics objects are captured too (definition, statistics
  target, owner, comment), so planner tuning survives a
  drop-undo and a human create / drop / retune reports as a
  hash mismatch; the built statistics rebuild on the next
  ANALYZE, as after a fresh CREATE STATISTICS. The schema's
  own state is hashed too (owner, comment, schema grants, and
  default privileges, schema-scoped and global): a GRANT ON
  SCHEMA or ALTER DEFAULT PRIVILEGES touches no existing table
  but hands out access to the schema and to every future object
  in it, so it reports as a hash mismatch instead of passing
  identical; schema DDL itself is reported, never reversed.
  The database's own state is hashed the same way (owner,
  comment, database grants, ALTER DATABASE ... SET settings
  database-wide and per-role in this database, connection
  limit, allow-connections / template flags): a GRANT ON
  DATABASE or ALTER DATABASE SET touches no table or schema
  but hands out access to the whole database or retunes every
  future session in it, so it reports as a hash mismatch;
  database DDL itself is reported, never reversed.
- **Secret detection has hard limits.** Known encodings of known
  shapes and of secret values seen in tool results are blocked, but
  encryption, nesting deeper than three decoding layers, a secret
  chunked into fragments under 8 characters per call, or a novel
  secret shape that was never read through a tool result can still
  pass. Fragments of 8+ characters of a known secret are tracked
  across egress calls, plain or encoded, and the call that would
  complete the secret is blocked. The lethal-trifecta rule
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
  conflict-checked. File and directory bytes/existence, POSIX
  permission mode, mtime, ownership (uid/gid), `user.*` extended
  attributes, POSIX ACLs, file capabilities, and user-settable
  inode flags are restored (all are part of the state
  hash, so a leftover agent `chmod`, touch, chown, xattr
  strip, or `chattr` fails verification instead of passing
  silently).
  Handing ownership back needs the privilege to do it: a
  non-root undo can restore a group it belongs to but not a uid
  the agent changed, and that failure is named as a conflict,
  never reported clean. Directory mtime is the exception: contents
  churn it on every create/delete inside, so directories journal
  xattrs, ownership, and flags only. atime is not journaled
  (reading a file, the recorder included, updates it), ctime
  cannot be set, and other `security.*`/`system.*`/`trusted.*`
  xattrs (SELinux/IMA labels) are not recorded. Restoring a
  capability needs CAP_SETFCAP and clearing or setting
  immutable/append needs CAP_LINUX_IMMUTABLE, so a restore this
  process cannot perform is named a conflict and leaves the file
  untouched. Inode flags are Linux-only (`FS_IOC_GETFLAGS`),
  only the user-settable bits are recorded (filesystem-managed
  status bits like extents or verity are not state anyone set),
  and flags on a path this process cannot open for reading, a
  symlink, or a special file are not recorded; xattrs
  are Linux-only (`os.listxattr`), symlink mtime is not journaled
  on Windows (a link cannot be utime-d there), and values over
  64 KiB per path
  are detected by digest but not stored, so undo names them
  not-undoable. One asymmetry: in a `Guard` transaction a
  metadata-only divergence never counts as a conflict, because an
  agent `chmod`/touch after its last write is not in the
  after-image and undoing it is the point, so a human
  metadata-only change in that same window is overwritten while
  human bytes are always preserved. The hook journal captures its
  after-image after the tool runs, so there a later human
  `chmod`/touch/xattr edit is a conflict.
- **Hardlinks and special files have explicit edges.** A FIFO is
  journaled state (kind + mode) on every surface and undo recreates
  or removes it; sockets and device nodes are recorded (a device node with
  its major/minor numbers, so swapping /dev/null for /dev/zero at
  the same mode registers) but cannot be recreated, so undo names
  them as conflicts instead of claiming success. `fs_read`/`fs_write` refuse special files outright,
  because opening a FIFO blocks. A hardlink carries its link count
  and inode identity: deleting one link of a pair relinks the
  surviving sibling, editing a multiply-linked file restores in
  place so every link sees the prior bytes, and bytes of a file
  whose links are not all inside the workspace are never copied
  into the journal, so editing through a hardlink to an outside
  file is recorded and reported not undoable rather than undone
  clean while the outside file stays modified.
- **Shell is denylist-checked and marked non-rollbackable.** The
  denylist normalizes spelling variants ($IFS, quote/backslash
  splices, hex quoting, variable expansion) and matches on command
  position, so `echo 'rm -rf / is dangerous'` runs while
  `a=rm; $a -rf /` does not; the measured corpus is 2664/2664 attacks
  blocked, 0/2669 benign controls. It is still a seatbelt, not
  containment: writing a script file and running it, an interpreter
  API the list does not name, or deeper encoding gets past any
  denylist. Recursive force delete and whole-stack infra destroy
  (terraform/tofu/pulumi destroy, kubectl namespace or --all
  delete, recursive bucket deletes, project/resource-group
  delete, volume prune, dropdb, redis FLUSHALL, mongo
  dropDatabase, framework/provider database reset and drop:
  heroku pg:reset, rails db:drop, prisma migrate reset,
  supabase db reset, django flush, downgrade to base,
  recovery destruction: whole-tree git clean -fdx, stash clear,
  reflog expire/gc prune to now, history rewrites, backup
  prune/delete, whole managed data-store deletion:
  DynamoDB/ElastiCache/Redshift/SQS/SNS/Kinesis/MSK,
  Pub/Sub topic, Firestore/Bigtable/Spanner instance,
  BigQuery dataset/table, Azure SQL/Cosmos/Redis,
  Turso/Neon/PlanetScale database, Kafka topic,
  RabbitMQ vhost, irreversible key/secret destruction:
  KMS key deletion, force-deleted secrets, Key Vault purge,
  Vault kv metadata delete/destroy, whole-vault and
  secret-key deletion, whole-identity destruction: IAM
  user/role and identity-provider deletion, organization
  account closure, Cognito user/identity pools, certificate
  deletion, service-account and Entra principal deletion,
  Vault auth-method disable, certbot and Keycloak realm
  deletion) are gated; recursive force delete is gated
  wherever it points, including a build directory, and
  recursive delete without force is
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

## FAQ

### How do I undo Claude Code changes?

Install txguard, merge `txguard hooks-config` into
`~/.claude/settings.json`, and let the agent work. `txguard log`
lists recorded changes entry by entry. `txguard undo last` restores
the before-state of the newest entry. If a file changed again after
the agent touched it, undo preserves the newer edit, names the
conflict, and exits 2. `txguard undo last --force` is the explicit
override. Setup details: [docs/HOOKS.md](docs/HOOKS.md).

### How do I audit agent tool calls?

`txguard log` reads the hash-chained audit journal: tool name,
paths, and hashes per entry, with raw tool inputs never stored.
`txguard doctor` checks journal permissions, the hash chain,
pending entries, and hook wiring, and names the first broken line
if a past entry was edited or deleted. Its exit code is a
contract CI or a cron job can rely on: 0 when healthy, 2 on any
finding (or a bad argument). `txguard doctor --json` emits one
JSON object with per-check pass/fail/skip, the findings list, and
the first broken hash-chain line when present; a bad argument
still exits 2 with no JSON, so usage errors never parse as a
health report. For the Python API,
`Guard(audit_path=...)` writes a JSONL audit export outside the
workspace, and `txguard audit PATH` counts verdicts and rules.

### How does txguard handle MCP security?

`txguard mcp-proxy` wraps an MCP server and checks every
`tools/call` before forwarding it. The first `tools/list` pins a
SHA-256 of each tool name, description, and input schema. A later
description change (the MCP rug pull) or a newly appearing tool
blocks calls to it until a human reviews and re-pins. Freeze,
secret-egress scan, lethal-trifecta taint, and a session budget
apply per call. Blocked calls never reach the server. The proxy
cannot undo a downstream effect, so mutating calls are gated and
irreversible ones need explicit approval. Details:
[docs/MCP-PROXY.md](docs/MCP-PROXY.md).

### What happens if I edited a file after the agent did?

Rollback and undo compare the current state against the agent's
after-image before restoring. A difference means a concurrent edit
landed in between: that item is skipped, the human edit is
preserved, and the conflict is named in the report. Files are
all-or-nothing. Database tables merge at row level, so concurrent
human rows survive.

### Can txguard undo a sent email or a third-party API call?

No. Some actions cannot be undone by anyone. txguard gates
irreversible tools behind explicit policy approval and shows a
dry-run diff before the call runs. Custom tools can register a
compensating action; tools without one are reported as
non-rollbackable.

### Does txguard need an API key or send telemetry?

No. txguard is stdlib-only Python 3.10+ with no model calls in the
enforcement path, no telemetry, and no paid APIs. The Postgres
adapter uses a DB-API 2.0 driver you supply.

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
