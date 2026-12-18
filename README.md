# txguard

**Agents can act. Every action can be undone.**

Transactional containment for AI agents: a deterministic tool firewall,
dry-run diffs before commit, snapshot rollback verified by hash, and a
per-task budget kill-switch. Stdlib-only Python, no model calls in the
enforcement path, no paid APIs.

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
| Bench attack scenarios blocked | 10/10 |
| Benign legit tool calls falsely blocked | 0/60 |
| Rollback restores hash-identical state | yes, verified by SHA-256 |
| Demo + bench runtime | under 0.1s |
| Unit tests | 35, CI on Python 3.10 to 3.13 |

## Install

```bash
pip install git+https://github.com/aniketatgithub/txguard
python -m txguard demo   # the replay above, plus the bench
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

# Firewall verdicts are exceptions with rules and a diff attached
guard.policy.freeze = True      # enforced freeze, not a prompt
try:
    guard.call("db_drop_table", table="users")
except Blocked as exc:
    print(exc.rules, exc.diff)  # ['code_freeze'] + the dry-run diff
```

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
     blocks, env-style assignments). Values are never echoed in verdicts.
   - *Enforced freeze, blast-radius caps, shell denylist, workspace
     path confinement.*
2. **Dry-run diff preview.** File writes render a unified diff; DB
   deletes and drops render row counts; email renders recipient and
   subject. Blocked verdicts carry the diff, so a human sees exactly
   what was stopped.
3. **Snapshot + compensating rollback.** Inside a transaction, the
   prior state of every touched file and DB table is journaled on first
   touch. `rollback()` restores it and verifies hash-identical state.
   Custom tools register a compensating action; tools without one are
   reported as non-rollbackable, never silently skipped.
4. **Per-task budget kill-switch.** Tool calls, estimated tokens, and
   cost, each a hard stop checked before the call runs. Blocked
   attempts count against the budget, so a looping agent burns out
   instead of probing forever.

## Honest scope

- **Some actions cannot be undone by anyone.** A sent email, a charged
  card, a third-party API call with no compensating action. txguard
  gates those behind explicit policy approval and shows a dry-run diff.
  It does not pretend to roll them back.
- **The demo agent is simulated and the DB/HTTP/email tools are mocks.**
  They never touch the network. Swap in real tools with the same flags
  (`egress=True`, `irreversible=True`, `private=True`,
  `untrusted=True`) to enforce the same policy on a live stack.
- **Secret detection is pattern-based.** A novel or encoded secret can
  pass the scan. The lethal-trifecta rule is the backstop: after
  private data plus untrusted content, egress stops regardless.
- **Shell is denylist-checked and marked non-rollbackable.** A shell
  with real credentials is still a shell. Prefer narrow tools.
- This is a spike: one enforcement core, built-in tools, tests, and a
  measured demo. Adapters (SQLite/Postgres, git journal, MCP proxy) are
  the roadmap below.

## Why not a sandbox, observability, or approval prompts?

Sandboxes isolate code execution; they do not undo a SaaS or database
effect made with a legitimate credential. Observability records the
damage after it happens. Approval prompts put a human in front of every
action, and humans rubber-stamp. txguard is the missing layer between
them: deterministic rules at the tool boundary, diffs a human can read
in seconds for the irreversible few, and undo for everything else.

## Roadmap

- SQLite and Postgres adapters (row snapshot + compensating restore)
- MCP stdio proxy: pin tool descriptions at connect, enforce per task
- Git-backed file journal for large workspaces
- Approval callback for irreversible tools (diff in, yes/no out)
- Audit log export (JSONL) for incident replay

Starter issues are open for each of these. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
