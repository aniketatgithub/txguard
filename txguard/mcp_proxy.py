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
  SHA-256 of each tool's name, description, and input schema to a
  pins file outside the workspace (trust on first use, recorded).
  On later connects a changed description or schema (the MCP rug
  pull) blocks calls to that tool until a human reviews and deletes
  or updates the pin. A tool that appears after pins exist is
  blocked too, unless --accept-new-tools is passed.
- Per-call firewall. tools/call is checked before it is forwarded:
  freeze, irreversible gating, secret-egress scan (including encoded
  forms of secret values seen in earlier results), lethal-trifecta
  taint, and the per-session budget. A blocked call is never
  forwarded; the client gets a JSON-RPC error naming the rules.
- Result bookkeeping. Results update taint (private / untrusted),
  teach the guard concrete secret values, and an egress result that
  carries a secret is withheld from the client.

Tool flags come from MCP annotations when present (readOnlyHint ->
not mutating, openWorldHint -> egress + untrusted; absent annotations
mean mutating, the conservative default) and can be overridden per
tool in a JSON config: {"tools": {"send_email": {"egress": true,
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
    return json.dumps(tool.get("inputSchema") or {}, sort_keys=True)


def _flags_from_annotations(tool: dict) -> dict:
    ann = tool.get("annotations") or {}
    flags = {"mutating": not ann.get("readOnlyHint", False)}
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
        changed = False
        for entry in tools:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = str(entry["name"])
            description = str(entry.get("description") or "")
            schema = _canonical_schema(entry)
            pin = pin_hash(name, description, schema)
            known = self.pins.get(name)
            if known is None:
                if self._pins_existed and not self.accept_new_tools:
                    self.blocked_tools[name] = (
                        "tool appeared after pins were recorded; review it, "
                        "then rerun with --accept-new-tools to pin it")
                else:
                    self.pins[name] = pin
                    changed = True
                    self.blocked_tools.pop(name, None)
            elif known != pin:
                self.blocked_tools[name] = (
                    "tool description or schema changed since it was pinned "
                    f"({known[:12]}... -> {pin[:12]}...); possible MCP rug "
                    "pull, review before re-pinning")
            else:
                self.blocked_tools.pop(name, None)
            flags = _flags_from_annotations(entry)
            for key, value in (self.tool_flags.get(name) or {}).items():
                if key in _FLAG_NAMES:
                    flags[key] = bool(value)
            existing = self.guard.tools.get(name)
            if existing is None:
                self.guard.register(Tool(
                    name=name, description=description,
                    func=lambda **kw: None, schema=schema, **flags))
                if known is not None and known != pin:
                    # Keep the pinned hash as the guard's pin so the
                    # presented-description check agrees with the block.
                    self.guard.tools[name].pin = known
            else:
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
            if method == "tools/call" and "id" in msg:
                params = msg.get("params") or {}
                name = str(params.get("name") or "")
                args = params.get("arguments") or {}
                if not isinstance(args, dict):
                    args = {"arguments": args}
                reason = self.blocked_tools.get(name)
                if reason is not None:
                    rule = ("tool_description_changed"
                            if "changed" in reason else "unpinned_tool")
                    self._send_error(msg["id"], Blocked(name, [rule], reason))
                    continue
                try:
                    self.guard.check_call(name, args)
                except Blocked as blocked:
                    self._send_error(msg["id"], blocked)
                    continue
                with self._lock:
                    self._pending[json.dumps(msg["id"], sort_keys=True)] = (
                        method, name, args)
            elif method and "id" in msg:
                with self._lock:
                    self._pending[json.dumps(msg["id"], sort_keys=True)] = (
                        method, "", {})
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
                    elif method == "tools/call" and name and result is not None:
                        try:
                            self.guard.note_result(name, args, result)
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
