# Trust model

txguard runs as you, on your machine, in the path of your agent's tool
calls. That is a big ask from a small project, so here is exactly what
it does with that position, stated so you can verify each line.

## What txguard never does

- No telemetry. No analytics, no crash reporting, no update checks.
- No telemetry, and no network code of its own: the package imports
  no socket or HTTP client library, and the built-in `http_post`,
  `web_fetch`, and `send_email` tools are mocks that record instead
  of sending. The package is stdlib-only with zero dependencies;
  audit the import list yourself
  (`grep -R "^import\|^from" txguard/`). Three things you configure
  can still reach the network, and none of them is txguard phoning
  home: a shell command your agent runs through the built-in shell
  tool, the downstream MCP server you tell `mcp-proxy` to wrap, and
  the Postgres connection if you hand the adapter a remote DSN (the
  driver is the one dynamic import in the package,
  `postgres_adapter.py`, and it is yours to install). The SQLite
  adapter is a local file.
- No model calls. Every verdict is deterministic code.

## Every subprocess it starts

There are exactly three call sites, and a test
(`TestTrustInventory`) fails if a fourth appears without this list
growing:

| Site | What runs | Environment |
|---|---|---|
| `core.py` | The built-in `shell` tool: the command your agent asked for, via your shell, in the workspace, 10 second timeout. This is tool execution, not enforcement; the firewall verdict happens before it. | Inherits yours, like any shell your agent runs. |
| `git_journal.py` | `git` plumbing (argv list, no shell) for the optional git journal backend, including streamed `cat-file` reads. HEAD and index stay untouched. | Inherits yours minus `GIT_INDEX_FILE`, `GIT_DIR`, and `GIT_WORK_TREE`, so a caller's variables cannot redirect the plumbing into another repository. |
| `mcp_proxy.py` | The downstream MCP server command you pass to `mcp-proxy`, over stdio pipes. | Inherits yours, so the server sees the credentials you configured for it. |

The only environment variable txguard itself reads is
`TXGUARD_HOME` (journal location override).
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
with `txguard doctor`, which names the first broken line. Detection
gates the destructive paths: `undo` and `prune` verify the chain
first and refuse on a break (`--force` overrides conflicts, never
this), because undo acts on the paths a record names and prune
re-chains what survives. Recording is exempt, since hooks never
block the agent and appending cannot hide an earlier break. The
recorder also never journals its own state: a tool call aimed
at the journal root (journal.jsonl, a blob, a pending snapshot)
records no change, so undo can never restore an old journal
over newer entries and erase history into a verifying prefix;
undo refuses legacy entries that name recorder files. Each change
also records where its parent directory resolved before the tool
ran, and undo refuses when the parent resolves somewhere else now:
a directory swapped for a symlink after recording (with a planted
file matching the after-state) would otherwise aim the restore or
delete at the link target, outside the workspace, and `--force`
does not override that refusal. A parent symlink that was already
there at record time resolves the same and undoes normally.
The shell manifest skips `.git` objects and refs but journals
the git control surface (`.git/config`, `hooks/`,
`info/attributes`, `info/exclude`, `info/sparse-checkout`,
`objects/info/alternates`, loose `refs/replace/*`, `shallow`,
`info/grafts`, `rr-cache/` recorded resolutions,
`rebase-merge/`/`rebase-apply/`/`sequencer/` operation
state, the operation pseudo-refs (`MERGE_HEAD`,
`CHERRY_PICK_HEAD`, `FETCH_HEAD`, `ORIG_HEAD`, and kin),
submodule gitdirs under
`.git/modules/`):
a planted hook or a `core.hooksPath` rewrite is persistence
under your own git, so it is recorded and undoable, and the
config before-image is a journal blob like any other (a
credential embedded in a remote URL is in there, owner-only).
A symlinked `.git` or `hooks/` directory is recorded as a link
only, never followed outside the workspace.
The journal tree itself is held to the same rule: txguard
creates `journal.jsonl`, `blobs/`, `pending/`, and the lock file,
so a symlink in any of those slots is planted state and is never
followed. Recording, undo, and prune refuse naming the link, and
`txguard doctor` fails on it, because following `blobs/` into
another directory would chmod that directory and its files and
write plaintext before-images there, and a `journal.jsonl` link
would append journal lines into the target file. The journal
root itself may be a symlink you configured; its children may
not. Blob references are likewise only the content hashes
txguard minted: a path-shaped or symlinked blob reference is
refused at undo instead of copying bytes from outside the
journal into the workspace.
Parallel calls of one tool match their pending snapshots by
tool-use id or by the target paths the post payload names, never
by session and tool alone: crossed matching let one call's post
hook consume another's snapshot, leaving the second call's edit
unrecorded, and the claim itself is made under the journal lock
so a duplicate post hook cannot double-record one call. Appends and
prune rewrites hold a cross-process lock file (`.journal.lock` in the
journal root), because parallel tool calls run parallel hook
processes: without it, two hooks chaining to the same last line would
fork the chain and doctor would report tampering that never happened.
The lock covers only the append or rewrite, never snapshotting. Records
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
it only after checking the root really is a txguard journal: real
journal structure, and no top-level entry txguard did not create.
A `TXGUARD_HOME` typo aimed at a directory that merely contains a
`journal.jsonl` or a `blobs/` folder is refused, with the stranger
entries named, instead of being recursively deleted.

## Support ceiling

Single maintainer, no SLA (see README). Security reports get priority
without a promised timeline (see SECURITY.md). Pin a version.
