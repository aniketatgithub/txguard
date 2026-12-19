# MCP stdio proxy

`txguard mcp-proxy` sits between an MCP client and a downstream MCP
server and enforces the same deterministic verdicts as the Python
API on every `tools/call`, before the call is forwarded.

## Use

Wrap the server command in your MCP client config. Where the client
would run:

```json
{"command": "npx", "args": ["-y", "some-mcp-server"]}
```

run instead:

```json
{"command": "txguard",
 "args": ["mcp-proxy", "--", "npx", "-y", "some-mcp-server"]}
```

Options:

- `--pins PATH`: where tool pins live. Default:
  `~/.local/share/txguard/mcp-pins-<hash-of-command>.json`
  (`TXGUARD_HOME` overrides the directory), outside the workspace so
  the agent cannot rewrite its own pins.
- `--config PATH`: per-tool flag overrides (below).
- `--freeze`: block every mutating tool call (enforced code freeze).
- `--allow-irreversible`: permit tools flagged irreversible.
- `--accept-new-tools`: pin tools that appeared after the first
  connect instead of blocking them.
- `--max-calls N`: per-session tool-call budget (default 10000).

## What is enforced

**Tool-description pinning.** The first `tools/list` response pins a
SHA-256 of each tool's name, description, input schema, and
annotations (trust on first use, recorded in the pins file). On
later connects, a changed description, schema, or annotation set:
the MCP rug pull, where a benign tool quietly gains instructions or
flips to `readOnlyHint` to slip past freeze: blocks calls to that
tool with a `tool_description_changed` error until a human reviews
the change and updates or deletes the pin. Tools pinned before
annotations joined the pin, presenting none, keep their legacy hash;
adding annotations later is a re-pin review. A tool listed twice in
one response is blocked as ambiguous, so the second entry cannot
clear the first entry's block or swap in looser flags. A tool that
appears after pins exist is blocked as `unpinned_tool` unless
`--accept-new-tools` is passed.
Reviewing a change is deliberate: read the new description, then
delete that tool's line from the pins file and reconnect, or delete
the whole file to re-pin everything.

**Per-call firewall.** Each `tools/call` is checked before it is
forwarded, with the same rules as the Python API: freeze,
irreversible gating, secret-egress scan (secret shapes and concrete
secret values seen in earlier results, under base64, hex,
URL-encoding, reversal, separator splitting, and case folding),
lethal-trifecta taint (private data plus untrusted content blocks
egress for the rest of the session), and the call budget. A blocked
call is never forwarded; the client receives a JSON-RPC error
(code -32001) whose `data.rules` names the rules that fired.
Protocol shapes that would skip the check are refused instead: a
`tools/call` sent as a notification (no id, or a null id) is
dropped, never forwarded; malformed `params` gets a
`malformed_call` error; and a request reusing an id that is still
pending gets `duplicate_request_id`, so a response cannot be
bookkept against the wrong call.

**Result bookkeeping.** Results and error results alike update
taint and teach the guard concrete secret values, so a later encoded
copy of a secret read through one tool, including one that arrived
in an error message, is blocked at an egress tool. An egress result
or error that itself carries a secret is withheld from the client.

**Tool flags.** MCP annotations are honored when present:
`readOnlyHint` means not mutating (unless a contradicting
`destructiveHint` is also set, which fails closed to mutating),
`openWorldHint` means egress plus untrusted. Absent or malformed
annotations, a tool is treated as mutating, the conservative
default. Override or add flags per tool in a config
file:

```json
{"tools": {
  "send_email": {"egress": true, "irreversible": true},
  "read_file": {"private": true},
  "fetch_url": {"egress": true, "untrusted": true}
}}
```

Flags: `mutating`, `egress`, `private`, `untrusted`, `irreversible`.

## Honest limits

- The proxy cannot undo a downstream effect. A mutating MCP call that
  passes the firewall has happened; undo for file edits lives in the
  hook journal (`txguard log` / `txguard undo`, see HOOKS.md), and
  irreversible tools should be flagged so they are gated, not
  pretended rollbackable.
- A call to a tool the client never listed is blocked
  (`unknown_tool`, fail closed). MCP clients list tools before
  calling them; a client that does not will need to.
- Pinning is trust on first use. If the first connect is already
  compromised, the pin records the compromised description. Pin from
  a known-good install.
- Taint is per proxy session. Restarting the proxy resets private /
  untrusted taint and learned secret values; pins persist.
- Server-initiated requests and notifications pass through
  untouched. Malformed client lines are dropped, never forwarded.
- Secret detection has the same hard limits as the core scanner:
  encryption, chunking a known secret into fragments under 8
  characters per call, or a novel secret shape never read through a
  tool result can pass. Larger fragments of a known secret are
  tracked across calls and the completing call is blocked. The lethal-trifecta rule is
  the backstop.
