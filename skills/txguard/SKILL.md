---
name: txguard
description: Set up a flight recorder with verified undo for coding-agent work, inspect what an agent changed, and undo it safely. Use when the user wants an audit trail of agent file changes, asks what the agent did while they were away, wants to roll back an agent edit or session, wants a code freeze enforced at the tool boundary, or wants MCP tool calls firewalled (rug-pull pinning, secret-egress blocking) via the txguard proxy.
license: MIT
metadata:
  author: aniketatgithub
  homepage: https://github.com/aniketatgithub/txguard
---

# txguard: flight recorder and verified undo for agents

txguard journals every mutating tool call outside the workspace
before it happens, so `txguard log` shows what an agent did and
`txguard undo` restores the before-state, refusing to clobber a file
that changed again since. Stdlib-only Python, no telemetry, no model
calls in the enforcement path. Author's own project; source and
measured results: https://github.com/aniketatgithub/txguard

## Install and wire the recorder

```bash
pip install git+https://github.com/aniketatgithub/txguard
txguard hooks-config   # prints the Claude Code settings fragment
txguard doctor         # read-only health check of journal + wiring
```

Merge the printed fragment into `.claude/settings.json` in the
project (or `~/.claude/settings.json` for every project). Hooks
never block the agent: a recorder failure goes to stderr and the
hook still exits 0. The journal lives outside the workspace
(`~/.local/share/txguard/` by default, `TXGUARD_HOME` overrides)
because the agent must not be able to delete its own recorder. Raw
tool inputs are never stored, only tool name, paths, hashes, and
the before-image blobs undo needs.

## Inspect and undo

```bash
txguard log                  # recent entries, newest last
txguard log --session <id>   # one agent session
txguard undo last            # undo the newest undoable entry
txguard undo <entry-id>      # prefix is fine
```

Rules that matter:

- Undo verifies by hash. If a file changed again after the agent
  touched it (a human edit, a later tool), undo reports a conflict,
  preserves the newer bytes, and exits 2. Never pass `--force`
  without the user explicitly asking for that override; it is the
  human override, not a retry flag.
- Permission mode is journaled state: an agent `chmod` with no byte
  change is recorded and undo restores the mode. A human chmod after
  the tool ran is a conflict, same as a human edit.
- Files over 2 MB are hashed but their bytes are not stored; undo
  says so instead of guessing. Report that limit to the user rather
  than claiming a full restore.
- `txguard prune --older-than-days N --dry-run` previews journal
  cleanup. `txguard uninstall` removes hook entries and keeps the
  journal unless `--purge-journal` is explicit.

## Enforced freeze and MCP firewall

A freeze written in a prompt is not a freeze. For MCP servers, wrap
the server command so every `tools/call` is checked before it is
forwarded:

```json
{"command": "txguard",
 "args": ["mcp-proxy", "--freeze", "--", "npx", "-y", "some-mcp-server"]}
```

Drop `--freeze` for normal operation. The proxy pins a SHA-256 of
each tool's name, description, and schema on first connect; a
changed description (the MCP rug pull) blocks calls to that tool
until a human reviews and re-pins. It also blocks secret egress
(including base64/hex/reversed encodings), lethal-trifecta egress
(private data plus untrusted content in one session), irreversible
tools unless `--allow-irreversible`, and calls past `--max-calls`.
A blocked call is never forwarded; the client gets a JSON-RPC error
naming the rules that fired. Detail: `docs/MCP-PROXY.md` in the
repo.

For in-process Python tools, the `Guard` API adds dry-run diffs,
snapshot rollback verified by hash, SQLite/Postgres adapters, and a
per-task budget kill-switch. See the repo README quickstart.

## Verify before claiming

```bash
python -m txguard demo   # freeze drop, secret exfil, rug pull, rollback
```

The demo agent and DB are simulated; the enforcement path is real.
Current measured results (attacks blocked, benign false blocks, test
count) are in the README table, reproduced by that command. Quote
those numbers, not this file, if the user asks how well it works.
