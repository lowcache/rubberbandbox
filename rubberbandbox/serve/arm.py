"""The arm: one per host session, a stateless shim. North face: an MCP server over stdio exposing
the clerk tool. South face: the core's agent socket. It holds no grants, no labels and no key;
kill one and nothing is lost. It cannot approve anything: the agent socket has no such operation."""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
from typing import IO

from .core import CoreConfig, load_config, wait_for_socket

PROTOCOL = "2025-06-18"
SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")
DESCRIPTION = ("Read an untrusted document through RubberBandBox's quarantined clerk. `source` is a reference "
               "(file:/absolute/path) the core opens itself; you never receive the text. Returns the pack's "
               "schema fields, each stamped with its provenance label; extracted spans come back as references "
               "(V<n>), not text. The owner grants which paths may be read; refusals are final for this call "
               "and cannot be approved from here.")


def spawn_detached(argv: list[str], env: dict[str, str]) -> None:
    """Double fork: the core is reparented away from this arm, so a host CLI that kills its server's
    whole process tree on exit does not take down the core every other session shares."""
    pid = os.fork()
    if pid:
        os.waitpid(pid, 0)
        return
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        os.chdir("/")  # `python -m` puts the cwd first on sys.path: never import the caller's tree
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
        os.execve(argv[0], argv, env)
    finally:
        os._exit(127)


class CoreLink:
    """South face: one connection to the core, reopened (and the core spawned, in degraded mode) on demand."""

    def __init__(self, cfg: CoreConfig, config_path: str | None) -> None:
        self.cfg, self.config_path = cfg, config_path
        self._sock: socket.socket | None = None
        self._file = None
        self._lock = threading.Lock()
        self._ids = 0

    def _connect(self) -> None:
        if not wait_for_socket(self.cfg.socket, 0.2):
            if not (self.cfg.spawn and self.config_path):
                raise ConnectionError("core not running")
            env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}  # a wrapped install's path
            spawn_detached([sys.executable, "-m", "rubberbandbox.serve", "core", "--config", os.path.abspath(self.config_path)], env)
            if not wait_for_socket(self.cfg.socket, 150.0):
                raise ConnectionError("core did not start")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.cfg.socket)
        self._sock, self._file = s, s.makefile("rwb")

    def call(self, op: str, args: dict) -> dict:
        with self._lock:
            for attempt in (0, 1):
                try:
                    if self._sock is None:
                        self._connect()
                    self._ids += 1
                    self._file.write(json.dumps({"id": self._ids, "op": op, "args": args}).encode() + b"\n")
                    self._file.flush()
                    line = self._file.readline()
                    if not line:
                        raise ConnectionError("core closed the connection")
                    try:
                        reply = json.loads(line)
                    except ValueError:
                        reply = None
                    if not isinstance(reply, dict):
                        raise ConnectionError("core sent a malformed reply")
                    return reply
                except (OSError, ConnectionError):
                    self.close()
                    if attempt:
                        raise
        raise ConnectionError("unreachable")

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
        self._sock = self._file = None


def _object(value: object, what: str) -> dict:
    """An absent JSON-RPC member is {}; any other non-object is invalid params (-32602), not a crash."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise LookupError(f"{what} must be an object")
    return value


def tool_schema(packs: list[str]) -> dict:
    return {"name": "extract", "description": DESCRIPTION,
            "inputSchema": {"type": "object", "additionalProperties": False, "required": ["source", "pack"],
                            "properties": {"source": {"type": "string", "description": "file:/absolute/path"},
                                           "pack": {"type": "string", "enum": packs}}}}


class Arm:
    def __init__(self, link: CoreLink, out: IO[bytes]) -> None:
        self.link, self.out = link, out
        self._hello: dict | None = None

    def hello(self) -> dict:
        if self._hello is None:
            reply = self.link.call("hello", {})
            if not reply.get("ok"):
                raise ConnectionError("core refused hello")
            self._hello = reply["result"]
        return self._hello

    def send(self, obj: dict) -> None:
        self.out.write(json.dumps(obj).encode() + b"\n")
        self.out.flush()

    def dispatch(self, msg: dict) -> dict | None:
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:  # a notification: nothing to answer
            return None
        if method == "initialize":
            asked = _object(msg.get("params"), "params").get("protocolVersion")
            return {"protocolVersion": asked if asked in SUPPORTED else PROTOCOL,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "rubberbandbox", "version": "0.1.0b1"},
                    "instructions": "Use `extract` to read untrusted documents without seeing their text."}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [tool_schema(self.hello()["packs"])]}
        if method == "tools/call":
            params = _object(msg.get("params"), "params")
            if params.get("name") != "extract":
                raise LookupError("unknown tool")
            args = _object(params.get("arguments"), "arguments")
            reply = self.link.call("extract", {"source": args.get("source"), "pack": args.get("pack")})
            result = reply.get("result") if reply.get("ok") else {"status": "refused", "reason": reply.get("error", "core error")}
            result = {**result, "core_mode": self.hello()["mode"]}
            return {"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result,
                    "isError": result.get("status") != "ok"}
        raise NotImplementedError(method)

    def run(self, inp: IO[bytes]) -> None:
        for line in inp:
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                self.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                continue
            if not isinstance(msg, dict):  # batches included: this server takes one request per line
                self.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
                continue
            try:
                result = self.dispatch(msg)
            except NotImplementedError:
                self.send({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32601, "message": "method not found"}})
                continue
            except LookupError as exc:
                self.send({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32602, "message": str(exc)}})
                continue
            except (OSError, ConnectionError) as exc:
                self.send({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32000, "message": f"core unavailable: {exc}"}})
                continue
            if result is not None:
                self.send({"jsonrpc": "2.0", "id": msg["id"], "result": result})


def main(config_path: str) -> int:
    cfg = load_config(config_path)
    Arm(CoreLink(cfg, os.path.abspath(config_path)), sys.stdout.buffer).run(sys.stdin.buffer)
    return 0
