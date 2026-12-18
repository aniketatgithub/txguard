# Security

txguard is a containment layer, so bypasses are the highest-value bug
reports. If you find a tool call that should be blocked but is allowed
(secret egress, trifecta bypass, pinning bypass, rollback that does not
restore hash-identical state), please open an issue with a minimal
reproduction, or use GitHub private vulnerability reporting if the
reproduction involves a live system.

Known limits, stated plainly:

- Secret detection is pattern-based. A novel secret format or an encoded
  secret (base64 chunks, reversed strings) can pass the scan. The
  lethal-trifecta rule is the backstop: after private data plus untrusted
  content, egress is blocked regardless of payload.
- Shell commands are denylist-checked and marked non-rollbackable. A shell
  with real credentials is still a shell.
- Rollback covers journaled resources (files, DB tables, tools with a
  compensating action). It cannot unsend email, uncharge a card, or undo
  a third-party API call that has no compensating action. Those tools are
  gated, not rolled back.
