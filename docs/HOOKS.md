# Flight recorder hooks

txguard can record what a coding agent actually changed, outside the
workspace, and undo it later. This works with any harness that runs a
command with a JSON payload on stdin before and after a tool call.
Claude Code is the reference wiring.

## Setup

```bash
pip install git+https://github.com/aniketatgithub/txguard
txguard hooks-config   # prints the settings fragment below
```

Merge the printed fragment into `.claude/settings.json` in your
project (or `~/.claude/settings.json` for every project):

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
       "hooks": [{"type": "command", "command": "txguard hook pre"}]}
    ],
    "PostToolUse": [
      {"matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
       "hooks": [{"type": "command", "command": "txguard hook post"}]}
    ]
  }
}
```

## What happens

- Before a matched tool runs, the pre hook snapshots the before-state
  of the target file. For Bash and other unscoped tools it snapshots a
  bounded manifest of the workspace (skipping `node_modules`,
  virtualenvs, and `.git` objects/refs, but journaling the git
  control surface: `.git/config`, `hooks/`, `info/attributes`,
  `info/exclude`, `info/sparse-checkout`,
  `objects/info/alternates`, loose `refs/replace/*`, `shallow`,
  `info/grafts`, `rr-cache/` recorded resolutions,
  `rebase-merge/`/`rebase-apply/`/`sequencer/` operation
  state, the operation pseudo-refs (`MERGE_HEAD`,
  `CHERRY_PICK_HEAD`, `FETCH_HEAD`, `ORIG_HEAD`, and kin),
  and submodule gitdirs under
  `.git/modules/`, since a planted hook or a `core.hooksPath`
  rewrite is persistence under your own git, an exclude entry
  hides a planted file from `git status`, an alternates
  entry redirects object lookup to another store, and a
  replace ref, shallow boundary, or graft rewrites what
  history shows, and a planted rerere postimage decides how
  a future conflict resolves, and a planted
  `git-rebase-todo` exec line runs on `rebase --continue`; a
  linked worktree whose common git dir lives outside the
  workspace is outside this surface. Files over 2 MB are
  hashed but their bytes are not stored, and undo says so
  instead of guessing. Hashing streams
  in chunks, so a large or sparse file costs bounded memory,
  not its full size).
- After the tool runs, the post hook diffs and appends one entry to
  the journal: `~/.local/share/txguard/journal.jsonl` by default,
  override with `TXGUARD_HOME`. A journal root inside the workspace is
  refused: the agent must not be able to delete its own recorder.
- Raw tool inputs are never stored. Commands and file contents can
  carry secrets, so entries keep only the tool name, paths, hashes,
  and the content-addressed before-image blobs undo needs.
- Hooks never block the agent. If recording fails, the error goes to
  stderr and the hook still exits 0. This is a recorder, not a
  firewall; use the `Guard` API when you want enforcement.

## Log and undo

```bash
txguard log                 # recent entries, newest last
txguard log --session <id>  # one agent session
txguard undo last           # undo the newest undoable entry
txguard undo <entry-id>     # prefix is fine
```

Undo restores created, modified, and deleted files to their
before-state. If a file changed again after the agent touched it, undo
refuses to clobber that later edit, names it as a conflict, and exits
2. `txguard undo <id> --force` is the explicit human override. Undone
entries stay in the journal, marked undone; the journal is append-only.

## Honest limits

- Only matched tools are recorded. An agent using an unmatched tool,
  or a subprocess that outlives the post hook, can change files the
  recorder attributes to the wrong entry or misses.
- Manifest mode is bounded (5,000 files / 50 MB of before-images).
  Truncation is recorded on the entry, never silent.
- Directories are journaled state (existence + POSIX mode) in both
  manifest mode and as target ancestors: creating, removing, or
  chmod-ing an empty directory, swapping a file for a directory or
  back, and parents a Write creates implicitly are recorded and
  undoable. Undo removes only empty directories; contents a human
  added inside a directory the agent created are a conflict, never
  a recursive delete. The workspace root itself is an entry
  too, so a root `chmod` or xattr change records and undoes.
- File bytes, POSIX permission mode, mtime, `user.*` extended
  attributes, POSIX ACLs, file capabilities, ownership, and
  user-settable inode flags are restored; a metadata-only change
  (`chmod`, touch, identical-byte rewrite, xattr strip, or
  `chattr` with no byte change) is recorded and undoable, and a
  human `chmod`/touch/xattr/flag edit after the agent's tool ran
  is a conflict, not something undo overwrites. Directory mtime
  is not journaled (contents churn it); directories journal
  xattrs, ownership, and flags only. atime/ctime and other
  `security.*`/`system.*`/`trusted.*` xattrs (labels) are not
  recorded, a capability restore without CAP_SETFCAP or an
  immutable/append restore without CAP_LINUX_IMMUTABLE is named
  a conflict, inode flags are Linux-only and unrecorded on
  symlinks, special files, and paths this process cannot open
  for reading, and
  xattr values over 64 KiB per path are detected by digest but
  not stored, so undo names them not-undoable. Symlinks are
  journaled as links: planting,
  retargeting, deleting, or swapping a file and a link is recorded
  and undo restores the prior link or file; a human retarget after
  the agent ran is a conflict. A write through a link to its target
  is recorded (target hash before and after) but not undoable,
  because target bytes are never copied into the journal; the
  target may live outside the workspace. Targets over the 2 MB
  snapshot cap are not hashed, so a write through such a link is
  not detected.
- Hardlinks and special files are journaled state. A planted or
  deleted FIFO is recorded (kind + mode) and undo removes or
  recreates it; sockets and device nodes are recorded but cannot
  be recreated, so undo reports them as conflicts. A hardlink
  records link count and inode identity: deleting one link of an
  in-workspace pair relinks the survivor, editing an in-workspace
  pair restores in place, and a link added or removed outside the
  journal is a conflict. Bytes of a multiply-linked file are
  stored only when every link is inside the workspace manifest;
  editing through a hardlink to an outside file is recorded and
  reported not undoable, and planting such a link copies none of
  its bytes into the journal. After-images store no blobs at all.
- Undo covers files. Database and API effects need the `Guard`
  transaction API and its adapters.
