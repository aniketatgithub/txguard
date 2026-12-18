# Changelog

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
