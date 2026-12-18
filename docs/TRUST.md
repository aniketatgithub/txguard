# Trust model

txguard runs as you, on your machine, in the path of your agent's tool
calls. That is a big ask from a small project, so here is exactly what
it does with that position, stated so you can verify each line.

## What txguard never does

- No telemetry. No analytics, no crash reporting, no update checks.
- No network calls in the enforcement or recording path. The package
  is stdlib-only with zero dependencies; audit the import list
  yourself (`grep -R "^import\|^from" txguard/`). The only subprocess
  it starts is the downstream MCP server you tell `mcp-proxy` to wrap.
- No model calls. Every verdict is deterministic code.
- Raw tool inputs are never journaled. Commands and file contents can
  carry secrets, so journal entries keep tool name, paths, and hashes.

## What the journal holds, and its limits

Undo needs before-images, so the journal stores the prior bytes of
files the agent touched, content-addressed by SHA-256, outside the
workspace (`~/.local/share/txguard`, override `TXGUARD_HOME`; a root
inside the workspace is refused). Those blobs are plaintext: if the
agent edits your `.env`, the old `.env` is in the journal. On POSIX
the journal root and its subdirectories are created mode 0700 and
files 0600, and an existing tree is repaired to those modes when the
journal opens; on other platforms the modes are whatever the OS gives
a new directory in your home. Treat the journal like a backup of your
workspace, because that is what it is. Prune it with
`txguard prune --older-than-days 30` (add `--dry-run` to preview).
Encryption at rest is not implemented; if that is a dealbreaker, do
not install yet.

Journal records are hash-chained: each record carries the SHA-256 of
the previous line, so editing or deleting a past entry is detectable
with `txguard doctor`, which names the first broken line. Records
written before 0.7.0 have no chain hash and verify as a legacy
prefix; the chain starts at the first new record. Pruning rewrites
the journal and re-chains the surviving records, which is a
user-invoked rewrite by design. Detectable is not impossible: an
agent with shell access as you can delete the journal or remove the
hooks from settings. txguard is a flight recorder, not a vault.
Prefer user-level hook settings (`~/.claude/settings.json`) over
project-level so a workspace rewrite cannot quietly unwire it, and run
`txguard doctor --settings ~/.claude/settings.json` when you want
proof the recorder is still attached.

## Failure posture

Recorder hooks never block your agent: a journaling failure goes to
stderr and the hook exits 0. Undo is the opposite: if a file changed
again after the agent touched it, undo refuses, names the conflict,
and exits 2; `--force` is your explicit override. Firewall blocks
name the rules that fired and never echo secret values.

## Leaving

`txguard uninstall --settings PATH` removes the txguard hook entries
from that settings file, leaving a `.txguard-backup` copy beside it.
The journal is kept unless you pass `--purge-journal`, which deletes
it after checking the root really looks like a txguard journal.

## Support ceiling

Single maintainer, no SLA (see README). Security reports get priority
without a promised timeline (see SECURITY.md). Pin a version.
