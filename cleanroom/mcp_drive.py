#!/usr/bin/env python3
"""Minimal stdlib-only MCP stdio client to drive `rbb arm` in cleanroom checks."""

from __future__ import annotations

import argparse
import json
import os
import selectors
import subprocess
import sys
import threading
import time


class McpProtocolError(RuntimeError):
    """Raised when the MCP server violates the expected stdio JSON-RPC protocol."""


class LineReader:
    """Unbuffered newline-delimited reader with monotonic deadline enforcement."""

    def __init__(self, stream) -> None:
        self.fd = stream.fileno()
        self.sel = selectors.DefaultSelector()
        self.sel.register(self.fd, selectors.EVENT_READ)
        self.buf = bytearray()

    def readline(self, deadline: float) -> bytes:
        while True:
            nl = self.buf.find(b"\n")
            if nl != -1:
                line = bytes(self.buf[: nl + 1])
                del self.buf[: nl + 1]
                return line
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for MCP server response")
            events = self.sel.select(timeout=remaining)
            if not events:
                raise TimeoutError("timed out waiting for MCP server response")
            chunk = os.read(self.fd, 65536)
            if not chunk:
                raise McpProtocolError("MCP server closed stdout unexpectedly")
            self.buf.extend(chunk)

    def close(self) -> None:
        self.sel.close()


def rpc_call(proc: subprocess.Popen[bytes], reader: LineReader, req_id: int, method: str,
             params: dict | None, deadline: float) -> dict:
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(msg).encode("utf-8") + b"\n")
    proc.stdin.flush()

    raw = reader.readline(deadline)
    try:
        resp = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise McpProtocolError(f"invalid JSON from server on {method}: {exc}") from exc
    if not isinstance(resp, dict):
        raise McpProtocolError(f"non-object JSON-RPC response on {method}")
    if resp.get("id") != req_id:
        raise McpProtocolError(f"mismatched JSON-RPC id on {method}: got {resp.get('id')!r}, expected {req_id!r}")
    if "error" in resp:
        raise McpProtocolError(f"JSON-RPC error on {method}: {resp['error']!r}")
    result = resp.get("result")
    if not isinstance(result, dict):
        raise McpProtocolError(f"missing object result on {method}")
    return result


def send_notification(proc: subprocess.Popen[bytes], method: str, params: dict | None = None) -> None:
    msg: dict[str, object] = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(msg).encode("utf-8") + b"\n")
    proc.stdin.flush()


def drive(argv: list[str], source: str, pack: str, timeout: float, after_list: str | None) -> dict:
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        while True:
            chunk = proc.stderr.read(4096)
            if not chunk:
                break
            stderr_chunks.append(chunk)

    err_thread = threading.Thread(target=_drain_stderr, daemon=True)
    err_thread.start()
    reader = LineReader(proc.stdout)

    try:
        init_res = rpc_call(
            proc,
            reader,
            1,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "rbb-cleanroom-mcp-drive", "version": "0.1.0"},
            },
            deadline,
        )
        if init_res.get("protocolVersion") != "2025-06-18":
            raise McpProtocolError(f"unexpected protocolVersion: {init_res.get('protocolVersion')!r}")

        send_notification(proc, "notifications/initialized")

        list_res = rpc_call(proc, reader, 2, "tools/list", {}, deadline)
        tools = list_res.get("tools")
        if not isinstance(tools, list) or [t.get("name") for t in tools if isinstance(t, dict)] != ["extract"]:
            raise McpProtocolError(f"unexpected tools/list payload: {tools!r}")

        if after_list:
            rem = max(1.0, deadline - time.monotonic())
            hook = subprocess.run(after_list, shell=True, capture_output=True, text=True, timeout=rem)
            if hook.returncode != 0:
                raise McpProtocolError(
                    f"after-list hook failed (exit={hook.returncode}): {hook.stderr.strip() or hook.stdout.strip()}"
                )

        call_res = rpc_call(
            proc,
            reader,
            3,
            "tools/call",
            {"name": "extract", "arguments": {"source": source, "pack": pack}},
            deadline,
        )
        content = call_res.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            raise McpProtocolError(f"invalid tools/call content: {content!r}")
        if content[0].get("type") != "text" or not isinstance(content[0].get("text"), str):
            raise McpProtocolError(f"expected text content item, got: {content[0]!r}")
        try:
            payload = json.loads(content[0]["text"])
        except json.JSONDecodeError as exc:
            raise McpProtocolError(f"tool result text is not valid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise McpProtocolError("tool result JSON must be an object")

        if proc.stdin:
            proc.stdin.close()
        wait_rem = min(10.0, max(1.0, deadline - time.monotonic()))
        rc = proc.wait(timeout=wait_rem)
        err_thread.join(timeout=1.0)
        if rc != 0:
            err_txt = b"".join(stderr_chunks).decode("utf-8", "replace").strip()
            raise McpProtocolError(f"arm exited with status {rc}: {err_txt}")
        return payload
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        err_thread.join(timeout=1.0)
        err_txt = b"".join(stderr_chunks).decode("utf-8", "replace").strip()
        if err_txt:
            sys.stderr.write(err_txt + "\n")
        raise
    finally:
        reader.close()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Drive rbb arm over MCP stdio and print extract JSON.")
    parser.add_argument("--source", required=True, help="Source URI (e.g. file:/abs/path)")
    parser.add_argument("--pack", default="messaging", help="Schema pack (default: messaging)")
    parser.add_argument("--timeout", type=float, default=300.0, help="Overall timeout in seconds (default: 300)")
    parser.add_argument("--after-list", default=None, help="Optional shell command after tools/list and before tools/call")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Arm command (pass after --)")
    args = parser.parse_args(argv)

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("missing arm command after --")

    try:
        payload = drive(cmd, args.source, args.pack, args.timeout, args.after_list)
    except (OSError, TimeoutError, McpProtocolError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"mcp_drive error: {exc}\n")
        return 1

    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
