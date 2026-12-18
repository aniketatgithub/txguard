# Changelog

## 0.2.0 - 2026-12-17

Safety sprint: two measured holes from adversarial review, fixed.

- Rollback no longer clobbers concurrent edits. Each transaction now
  captures the after-image of every file and DB table it touches.
  Before restoring an item, rollback compares its current state with
  the agent's after-image; a mismatch means someone else edited it in
  between, so that item is skipped, the human edit is preserved, and
  the conflict is named in the new `RollbackReport.conflicts` list
  with `hash_match` staying False and explained. Previously the human
  edit was overwritten and the report still claimed a hash match.
  Files are all-or-nothing; DB tables merge at row level so concurrent
  rows survive while the agent's row changes are undone. Concurrent
  changes to untouched files and tables are also preserved and
  reported. `rollback(force=True)` is the explicit human override and
  still reports what it overwrote. `RollbackReport.clean` is True only
  when everything restored, nothing conflicted, and the hash verifies.
- Secret-egress scan now detects encodings. Egress arguments and
  results are checked for secret shapes and for concrete secret values
  extracted from earlier tool results (held in memory only, never
  logged), under base64, hex, URL-encoding, reversal, separator
  splitting, and case folding, with up to two decoding layers.
  Previously all six encodings passed the scan. Bench now covers the
  six encoded-egress attacks: 16/16 blocked, benign false blocks
  still 0/60.
- README: honest limits for the scan and for conflict detection, plus
  a maintenance ceiling and no-SLA statement.
- 51 unit tests, including randomized property tests asserting human
  content is always preserved under concurrent edits and normal
  rollback stays hash-identical.

## 0.1.0 - 2026-12-17

First spike release.

- Deterministic tool firewall: lethal-trifecta egress block (private data
  plus untrusted content in one task), tool-description pinning by SHA-256
  (MCP rug-pull detection), secret-egress scan on tool arguments and egress
  results, enforced code freeze, blast-radius cap on DB deletes, shell
  denylist, workspace path confinement, irreversible-action gating.
- Dry-run diff preview for file writes/deletes, DB insert/delete/drop, and
  email, shown before commit and attached to blocked verdicts.
- Snapshot + compensating rollback: files and DB tables are journaled on
  first touch inside a transaction; rollback restores prior state and
  verifies it by hash. Custom tools can register compensating actions.
- Per-task budget kill-switch: tool calls, estimated tokens, cost.
- Built-in tools: filesystem read/write/delete, shell, mock DB
  query/insert/delete/drop, mock HTTP POST, mock web fetch, mock email.
  Mocks never touch the network.
- Simulated-agent demo (Replit-style freeze replay) and a measured bench:
  10/10 attack scenarios blocked, 0/60 benign false blocks.
- 35 unit tests, CI on Python 3.10 to 3.13, stdlib only.
