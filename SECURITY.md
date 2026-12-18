# Security

txguard is a containment layer, so bypasses are the highest-value bug
reports. If you find a tool call that should be blocked but is allowed
(secret egress, trifecta bypass, pinning bypass, rollback that does not
restore hash-identical state), please open an issue with a minimal
reproduction, or use GitHub private vulnerability reporting if the
reproduction involves a live system.

What txguard does with its position in your agent's tool path (no
telemetry, no network in the enforcement path, what the journal holds
and who can read it) is stated verifiably in
[docs/TRUST.md](docs/TRUST.md).

Known limits, stated plainly:

- Secret detection is pattern-based plus learned values. Known
  encodings of known secret shapes and of secret values seen in tool
  results are blocked (base64, hex, URL-encoding, reversal, separator
  splitting, case folding, up to two decoding layers). Encryption, a
  secret chunked across separate calls, nesting deeper than two
  layers, or a novel secret shape that was never read through a tool
  result can still pass. The lethal-trifecta rule is the backstop:
  after private data plus untrusted content, egress is blocked
  regardless of payload.
- Shell commands are denylist-checked and marked non-rollbackable.
  The denylist normalizes spelling variants and matches on command
  position, but writing a script file and running it, an interpreter
  API the list does not name, or deeper encoding gets past any
  denylist. A shell with real credentials is still a shell.
- Rollback covers journaled resources (files, DB tables, tools with a
  compensating action). It cannot unsend email, uncharge a card, or
  undo a third-party API call that has no compensating action. Those
  tools are gated, not rolled back.
- The journal's before-image blobs are plaintext (mode 0600 on
  POSIX), and its hash chain makes tampering detectable, not
  impossible: an agent with shell access as you can delete the
  journal or unwire the hooks. See docs/TRUST.md.
