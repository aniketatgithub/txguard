"""MCP stdio proxy: pin tool descriptions at connect, enforce per call.

    txguard mcp-proxy [--pins PATH] [--config PATH] [--freeze]
                      [--allow-irreversible] [--accept-new-tools]
                      [--max-calls N] -- <server command...>

The proxy sits between an MCP client and a downstream MCP server,
speaking newline-delimited JSON-RPC 2.0 on both sides (the MCP stdio
transport). It is a flight recorder and firewall for tool calls it
cannot itself undo: downstream effects are the server's, so mutating
calls are gated and journaled in the audit trail, never pretended
rollbackable.

What it enforces, reusing the same Guard verdicts as the Python API:

- Tool-description pinning. The first tools/list response pins a
  SHA-256 of each tool's name, description, input schema, and
  annotations to a pins file outside the workspace (trust on first
  use, recorded). On later connects a changed description, schema,
  or annotation set (the MCP rug pull, including a quiet flip to
  readOnlyHint) blocks calls to that tool until a human reviews and
  deletes or updates the pin. A tool that appears after pins exist
  is blocked too, unless --accept-new-tools is passed, and a tool
  listed twice in one response is blocked as ambiguous rather than
  letting the second entry clear the first entry's block.
- Per-call firewall. tools/call is checked before it is forwarded:
  freeze, irreversible gating, secret-egress scan (including encoded
  forms of secret values seen in earlier results), lethal-trifecta
  taint, and the per-session budget. A blocked call is never
  forwarded; the client gets a JSON-RPC error naming the rules.
  Protocol shapes that would skip the check are refused instead:
  a tools/call notification (no id, or a null id) is dropped, a
  malformed params value is answered with an error, and a request
  reusing an id that is still pending is blocked so its response
  cannot be attributed to the wrong call.
- Result bookkeeping. Results and error results alike update taint
  (private / untrusted) and teach the guard concrete secret values,
  and an egress result or error that carries a secret is withheld
  from the client.

Tool flags come from MCP annotations when present (readOnlyHint ->
not mutating unless destructiveHint contradicts it, openWorldHint ->
egress + untrusted; absent or malformed annotations mean mutating,
the conservative default) and can be overridden per tool in a JSON
config: {"tools": {"send_email": {"egress": true,
"irreversible": true}, "read_file": {"private": true}}}.

Honest limits: a call to a tool the client never listed is blocked
(fail closed), so list before calling, as MCP clients do. The proxy
cannot undo a downstream effect. Server-initiated requests and
notifications pass through untouched. Malformed client lines are
dropped, never forwarded.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Optional

from .core import Blocked, Budget, Guard, Policy, Tool, pin_hash

_FLAG_NAMES = ("mutating", "egress", "private", "untrusted", "irreversible")


def default_pins_path(command: list[str]) -> Path:
    home = os.environ.get("TXGUARD_HOME")
    base = Path(home) if home else Path.home() / ".local" / "share" / "txguard"
    digest = hashlib.sha256("\x00".join(command).encode()).hexdigest()[:12]
    return base / f"mcp-pins-{digest}.json"


def _canonical_schema(tool: dict) -> str:
    return json.dumps(tool.get("inputSchema") or {}, sort_keys=True,
                      default=str)


def _annotations(tool: dict) -> dict:
    ann = tool.get("annotations")
    return ann if isinstance(ann, dict) else {}


def _pin_for(name: str, description: str, tool: dict) -> str:
    schema = _canonical_schema(tool)
    ann = _annotations(tool)
    if ann:
        # Annotations decide the tool's flags, so they are part of
        # the pinned presentation: flipping readOnlyHint on later is
        # a rug pull, not a free pass under freeze. Tools pinned
        # before annotations joined the pin, with none presented,
        # keep their legacy hash and are not force re-pinned.
        schema += "\x00annotations\x00" + json.dumps(
            ann, sort_keys=True, default=str)
    return pin_hash(name, description, schema)


def _flags_from_annotations(tool: dict) -> dict:
    ann = _annotations(tool)
    # A destructiveHint contradicting readOnlyHint fails closed:
    # the tool stays mutating until a human config says otherwise.
    flags = {"mutating": not ann.get("readOnlyHint", False)
             or bool(ann.get("destructiveHint", False))}
    if ann.get("openWorldHint"):
        flags["egress"] = True
        flags["untrusted"] = True
    return flags


class McpProxy:
    def __init__(
        self,
        command: list[str],
        pins_path: Optional[Path] = None,
        tool_flags: Optional[dict] = None,
        policy: Optional[Policy] = None,
        budget: Optional[Budget] = None,
        accept_new_tools: bool = False,
        guard: Optional[Guard] = None,
    ):
        if not command:
            raise ValueError("mcp-proxy needs a downstream server command")
        self.command = list(command)
        self.pins_path = Path(pins_path) if pins_path else default_pins_path(command)
        self.tool_flags = tool_flags or {}
        self.accept_new_tools = accept_new_tools
        self.guard = guard or Guard(
            Path.cwd(),
            policy=policy or Policy(),
            budget=budget or Budget(max_calls=10_000, max_tokens=10_000_000,
                                     max_cost_usd=1_000_000.0),
        )
        self.pins: dict[str, str] = {}
        self._pins_existed = False
        if self.pins_path.is_file():
            try:
                loaded = json.loads(self.pins_path.read_text())
                if isinstance(loaded, dict) and loaded:
                    self.pins = {str(k): str(v) for k, v in loaded.items()}
                    self._pins_existed = True
            except (OSError, ValueError) as exc:
                print(f"txguard mcp-proxy: ignoring unreadable pins "
                      f"{self.pins_path}: {exc}", file=sys.stderr)
        # tool name -> why calls to it are blocked (rug pull / new tool)
        self.blocked_tools: dict[str, str] = {}
        self._pending: dict[str, tuple[str, str, dict]] = {}
        self._lock = threading.Lock()
        self._client_out = None
        self._server_in = None

    # ------------------------------------------------------------ pins

    def _save_pins(self) -> None:
        try:
            self.pins_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.pins_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.pins, indent=2, sort_keys=True) + "\n")
            tmp.replace(self.pins_path)
        except OSError as exc:
            print(f"txguard mcp-proxy: cannot save pins: {exc}", file=sys.stderr)

    def _on_tools_list(self, tools: list) -> None:
        if not isinstance(tools, list):
            return
        changed = False
        seen: set[str] = set()
        for entry in tools:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            description = entry.get("description") or ""
            if not isinstance(name, str) or not name \
                    or not isinstance(description, str):
                # An entry that cannot be named or described exactly
                # is not registered; calls to it fail closed as
                # unknown instead of crashing the server pump.
                continue
            if name in seen:
                # Two entries for one name is an ambiguous
                # presentation: the second must not clear a block
                # the first one earned, or swap in looser flags.
                self.blocked_tools[name] = (
                    "tool listed more than once in one tools/list "
                    "response; ambiguous presentation, review the "
                    "server before trusting it")
                continue
            seen.add(name)
            schema = _canonical_schema(entry)
            pin = _pin_for(name, description, entry)
            known = self.pins.get(name)
            clean = False
            if known is None:
                if self._pins_existed and not self.accept_new_tools:
                    self.blocked_tools[name] = (
                        "tool appeared after pins were recorded; review it, "
                        "then rerun with --accept-new-tools to pin it")
                else:
                    self.pins[name] = pin
                    changed = True
                    clean = True
                    self.blocked_tools.pop(name, None)
            elif known != pin:
                self.blocked_tools[name] = (
                    "tool description, schema, or annotations changed "
                    "since it was pinned "
                    f"({known[:12]}... -> {pin[:12]}...); possible MCP rug "
                    "pull, review before re-pinning")
            else:
                clean = True
                self.blocked_tools.pop(name, None)
            existing = self.guard.tools.get(name)
            if existing is not None and not clean:
                # A blocked presentation never loosens the flags of
                # the tool that was pinned; they only move on a
                # presentation that matches the pin.
                continue
            flags = _flags_from_annotations(entry) if clean \
                else {"mutating": True}
            for key, value in (self.tool_flags.get(name) or {}).items():
                if key in _FLAG_NAMES:
                    flags[key] = bool(value)
            if existing is None:
                self.guard.register(Tool(
                    name=name, description=description,
                    func=lambda **kw: None, schema=schema, **flags))
                if known is not None and known != pin:
                    # Keep the pinned hash as the guard's pin so the
                    # presented-description check agrees with the block.
                    self.guard.tools[name].pin = known
            else:
                existing.description = description
                for key, value in flags.items():
                    setattr(existing, key, value)
        if changed:
            self._save_pins()
            self._pins_existed = True

    # ------------------------------------------------------------ io

    def _write(self, stream, line: str) -> None:
        with self._lock:
            try:
                stream.write(line if line.endswith("\n") else line + "\n")
                stream.flush()
            except (OSError, ValueError):
                pass

    def _send_error(self, msg_id: Any, blocked: Blocked) -> None:
        self._write(self._client_out, json.dumps({
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": -32001,
                "message": str(blocked),
                "data": {"rules": blocked.rules, "tool": blocked.tool,
                         "diff": blocked.diff},
            },
        }))

    def _client_to_server(self, client_in) -> None:
        for line in client_in:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                print("txguard mcp-proxy: dropped malformed client line",
                      file=sys.stderr)
                continue
            if not isinstance(msg, dict):
                continue
            method = msg.get("method")
            if method == "tools/call" and msg.get("id") is None:
                # A call sent as a notification has no response to
                # withhold and would skip every check if forwarded;
                # some servers execute it anyway. Drop it, exactly
                # like a malformed line. Legitimate notifications
                # (initialized, cancelled) still pass below.
                print("txguard mcp-proxy: dropped tools/call "
                      "notification (no request id)", file=sys.stderr)
                continue
            if method and "id" in msg:
                pending_key = json.dumps(msg["id"], sort_keys=True,
                                         default=str)
                with self._lock:
                    duplicate = pending_key in self._pending
                if duplicate:
                    # Reusing a pending id would overwrite the first
                    # request's bookkeeping, attributing its result
                    # (taint, secret learning, egress withholding)
                    # to the second call. Refuse the reuse; ids are
                    # free again once their response lands.
                    self._send_error(msg["id"], Blocked(
                        "", ["duplicate_request_id"],
                        "request id is already pending; refusing to "
                        "forward a second request with the same id"))
                    continue
            if method == "tools/call":
                params = msg.get("params")
                name = params.get("name") if isinstance(params, dict) \
                    else None
                if not isinstance(name, str) or not name:
                    self._send_error(msg["id"], Blocked(
                        "", ["malformed_call"],
                        "tools/call params must be an object naming "
                        "the tool"))
                    continue
                args = params.get("arguments") or {}
                if not isinstance(args, dict):
                    args = {"arguments": args}
                reason = self.blocked_tools.get(name)
                if reason is not None:
                    rule = ("tool_description_changed"
                            if "changed" in reason or "more than once"
                            in reason else "unpinned_tool")
                    self._send_error(msg["id"], Blocked(name, [rule], reason))
                    continue
                try:
                    self.guard.check_call(name, args)
                except Blocked as blocked:
                    self._send_error(msg["id"], blocked)
                    continue
                with self._lock:
                    self._pending[pending_key] = (method, name, args)
            elif method and "id" in msg:
                with self._lock:
                    self._pending[pending_key] = (method, "", {})
            self._write(self._server_in, line)

    def _server_to_client(self, server_out) -> None:
        for line in server_out:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._write(self._client_out, line)
                continue
            if isinstance(msg, dict) and "method" not in msg and "id" in msg:
                with self._lock:
                    pending = self._pending.pop(
                        json.dumps(msg["id"], sort_keys=True), None)
                if pending is not None:
                    method, name, args = pending
                    result = msg.get("result")
                    if method == "tools/list" and isinstance(result, dict):
                        self._on_tools_list(result.get("tools") or [])
                    elif method == "tools/call" and name:
                        # An error result is still a result: the tool
                        # ran, its error text reaches the agent, and
                        # it can carry the private data or secret the
                        # success path would have taught the guard.
                        # Bookkeep both channels, and withhold an
                        # egress error carrying a secret exactly like
                        # an egress result.
                        if "result" in msg and "error" in msg:
                            payload = {"result": result,
                                       "error": msg["error"]}
                        elif "error" in msg:
                            payload = msg["error"]
                        else:
                            payload = result
                        try:
                            self.guard.note_result(name, args, payload)
                        except Blocked as blocked:
                            self._send_error(msg["id"], blocked)
                            continue
            self._write(self._client_out, line)

    def run(self, client_in=None, client_out=None) -> int:
        client_in = client_in if client_in is not None else sys.stdin
        self._client_out = client_out if client_out is not None else sys.stdout
        proc = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, bufsize=1)
        self._server_in = proc.stdin
        pump = threading.Thread(
            target=self._server_to_client, args=(proc.stdout,), daemon=True)
        pump.start()
        try:
            self._client_to_server(client_in)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
        pump.join(timeout=10)
        try:
            return proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait()


def load_tool_flags(config_path: Optional[str]) -> dict:
    if not config_path:
        return {}
    data = json.loads(Path(config_path).read_text())
    tools = data.get("tools", data) if isinstance(data, dict) else {}
    return tools if isinstance(tools, dict) else {}


def main(argv: list[str]) -> int:
    pins = config = None
    freeze = allow_irreversible = accept_new = False
    max_calls = 10_000
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if arg == "--pins" and i + 1 < len(argv):
            pins = Path(argv[i + 1]); i += 2
        elif arg == "--config" and i + 1 < len(argv):
            config = argv[i + 1]; i += 2
        elif arg == "--max-calls" and i + 1 < len(argv):
            max_calls = int(argv[i + 1]); i += 2
        elif arg == "--freeze":
            freeze = True; i += 1
        elif arg == "--allow-irreversible":
            allow_irreversible = True; i += 1
        elif arg == "--accept-new-tools":
            accept_new = True; i += 1
        else:
            print(f"txguard mcp-proxy: unknown argument {arg!r}; usage: "
                  "txguard mcp-proxy [--pins PATH] [--config PATH] [--freeze] "
                  "[--allow-irreversible] [--accept-new-tools] "
                  "[--max-calls N] -- <server command...>", file=sys.stderr)
            return 2
    command = argv[i:]
    if not command:
        print("txguard mcp-proxy: missing downstream server command after --",
              file=sys.stderr)
        return 2
    try:
        tool_flags = load_tool_flags(config)
    except (OSError, ValueError) as exc:
        print(f"txguard mcp-proxy: cannot read config: {exc}", file=sys.stderr)
        return 2
    proxy = McpProxy(
        command, pins_path=pins, tool_flags=tool_flags,
        policy=Policy(freeze=freeze, allow_irreversible=allow_irreversible),
        budget=Budget(max_calls=max_calls, max_tokens=10_000_000,
                      max_cost_usd=1_000_000.0),
        accept_new_tools=accept_new)
    try:
        return proxy.run()
    except OSError as exc:
        print(f"txguard mcp-proxy: cannot start server: {exc}", file=sys.stderr)
        return 2
