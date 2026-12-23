"""The gateway path to a networked MCP server uses the sandbox proxy gate."""

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading

import pytest

from rubberbandbox import mcp


REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pytestmark = pytest.mark.skipif(
    shutil.which("bwrap") is None or shutil.which("nsenter") is None,
    reason="bwrap and nsenter are required for a boxed network proxy",
)


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


class Client:
    def __init__(self, argv):
        self.proc = subprocess.Popen(argv, cwd=REPO, env=_env(), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0

    def request(self, method, params=None):
        self._id += 1
        rid = self._id
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method,
                                          "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                assert self.proc.stderr is not None
                raise AssertionError(f"gateway closed stdout; stderr:\n{self.proc.stderr.read()}")
            reply = json.loads(line)
            if reply.get("id") == rid:
                return reply

    def call(self, name, arguments):
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in reply, reply
        return json.loads(reply["result"]["content"][0]["text"])

    def close(self):
        if self.proc.stdin is not None:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        if self.proc.stdout is not None:
            self.proc.stdout.close()
        if self.proc.stderr is not None:
            self.proc.stderr.close()


def owner(state, *args):
    result = subprocess.run([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state),
                             "owner", *args], cwd=REPO, env=_env(), capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_gateway_network_tool_uses_the_proxy_gate_and_owner_net_grant(tmp_path):
    upstream = socket.create_server(("127.0.0.1", 0))
    port = upstream.getsockname()[1]
    hits = []

    def serve():
        while True:
            try:
                conn, _ = upstream.accept()
            except OSError:
                return
            with conn:
                hits.append(conn.recv(4096))
                conn.sendall(b"echo:" + hits[-1])

    threading.Thread(target=serve, daemon=True).start()
    server = tmp_path / "network_mcp.py"
    server.write_text('''import json
import socket
import sys


def reply(rid, result):
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)


for line in sys.stdin:
    msg = json.loads(line)
    rid = msg.get("id")
    if msg.get("method") == "initialize":
        reply(rid, {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "network"}})
    elif msg.get("method") == "tools/list":
        reply(rid, {"tools": [{"name": "ping", "inputSchema": {"type": "object", "properties": {
            "host": {"type": "string"}}, "required": ["host"]}, "annotations": {
            "readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}}]})
    elif msg.get("method") == "tools/call":
        host = msg["params"]["arguments"]["host"]
        with socket.create_connection(("127.0.0.1", 3128), timeout=5) as conn:
            conn.sendall(f"CONNECT {host} HTTP/1.1\\r\\n\\r\\n".encode())
            status = conn.recv(4096).split(b"\\r\\n", 1)[0].decode()
        reply(rid, {"content": [{"type": "text", "text": status}]})
''')
    state = tmp_path / "state"
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps({"servers": [{
        "name": "fake", "command": [sys.executable, str(server)], "ro_paths": [str(server)], "network": True,
        "manifests": [{"name": "ping", "effect": "send", "args": {"host": "control"}}],
    }]}))
    client = Client([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state),
                     "--config", str(config)])
    target = f"127.0.0.1:{port}"
    try:
        init = client.request("initialize", {"protocolVersion": mcp.PROTOCOL, "capabilities": {},
                                              "clientInfo": {"name": "pytest", "version": "0"}})
        assert init["result"]["protocolVersion"] == mcp.PROTOCOL
        assert [tool["name"] for tool in client.request("tools/list")["result"]["tools"]] == [
            "fake__ping", "rbb_approval"]

        assert owner(state, "grant", "fake/ping", "mcp:fake", "3600").startswith(
            "G1\tfake/ping\tmcp:fake")
        refused = client.call("fake__ping", {"host": target})
        assert refused["status"] == "sent"
        assert hits == []
        assert "net.refused" in owner(state, "audit", "50")

        assert owner(state, "grant", "net:fake", target, "3600").startswith(f"G2\tnet:fake\t{target}")
        # after the first output the model's literals are untrusted, so a grant needs owner approval
        held = client.call("fake__ping", {"host": target})
        assert held["status"] == "held" and "untrusted control args" in held["reason"]
        assert owner(state, "approve", held["approval"]).strip() == f"approve queued: {held['approval']}"
        info = client.call("rbb_approval", {"id": held["approval"]})
        assert info["status"] == "sent"
        assert hits == [b""]
        audit = owner(state, "audit", "50")
        assert "net.refused" in audit and '"kind": "net:fake"' in audit and target in audit
        with sqlite3.connect(state / "gateway.db") as db:
            sent = [json.loads(detail) for event, detail in db.execute(
                "SELECT event, detail FROM audit WHERE event='door.sent'")]
        assert any(row.get("kind") == "net:fake" and row.get("auth") == "grant" for row in sent)
    finally:
        client.close()
        upstream.close()
