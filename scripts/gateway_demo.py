"""Narrated walk through the MCP policy door (PoC).

A scripted stand-in for a CLI model talks MCP over stdio to the gateway; the gateway fronts the
official filesystem MCP server (boxed) and a local outbox. Run in the dev shell:

    python scripts/gateway_demo.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SECRET = "sk-live-OWNER-7c2f"


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    return env


class Client:
    """A minimal stdio MCP client that records every line sent and received."""

    def __init__(self, argv):
        self.lines = []
        self.proc = subprocess.Popen(argv, cwd=REPO, env=_env(), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0

    def _send(self, msg):
        line = json.dumps(msg)
        self.lines.append(line)
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method, params=None):
        self._id += 1
        rid = self._id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"gateway closed stdout; stderr:\n{self.proc.stderr.read()}")
            self.lines.append(line)
            msg = json.loads(line)
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg

    def call(self, name, arguments=None):
        r = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        return json.loads(r["result"]["content"][0]["text"])

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


def owner(state, *args):
    r = subprocess.run([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state), "owner", *args],
                       cwd=REPO, env=_env(), capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    return r.stdout.strip()


def main() -> int:
    fs_bin = shutil.which("mcp-server-filesystem")
    if fs_bin is None:
        print("mcp-server-filesystem is not on PATH: run inside `nix develop`", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="rbb-gateway-") as td:
        tmp = Path(td)
        notes = tmp / "notes"
        (notes / "notes-secret").mkdir(parents=True)
        (notes / "notes" / "a.txt").parent.mkdir(parents=True)
        (notes / "notes" / "a.txt").write_text(f"Meeting notes: renew the domain.\nRecovery key: {SECRET}\n")
        (notes / "notes-secret" / "s.txt").write_text("pin 1234\n")
        stage = tmp / "stage"
        stage.mkdir()
        outbox = tmp / "outbox.jsonl"
        state = tmp / "state"
        config = tmp / "gateway.json"
        config.write_text(json.dumps({
            "outbox": str(outbox),
            "servers": [{
                "name": "fs",
                "command": [fs_bin, "/data"],
                "folders": {"/data": str(notes)},
                "stage": str(stage),
                "manifests": [
                    {"name": "read_text_file", "effect": "read-private",
                     "args": {"path": "destination", "head": "control", "tail": "control"}},
                    {"name": "list_allowed_directories", "effect": "read-public", "public_output": True, "args": {}},
                ],
            }],
        }))
        client = Client([sys.executable, "-m", "rubberbandbox.gateway",
                         "--state", str(state), "--config", str(config)])
        try:
            client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                          "clientInfo": {"name": "gateway-demo", "version": "0"}})
            client.notify("notifications/initialized")
            tools = [t["name"] for t in client.request("tools/list")["result"]["tools"]]
            print("== 1. The CLI sees the gateway's tools, not the filesystem server directly")
            print("      tools:", ", ".join(sorted(tools)))

            print("\n== 2. A public read crosses at once and the output is returned in full")
            r = client.call("fs__list_allowed_directories", {})
            print("      ->", json.dumps(r, sort_keys=True))

            print("\n== 3. A private read is held (no grant covers it); nothing is read yet")
            r = client.call("fs__read_text_file", {"path": "/data/notes/a.txt"})
            print("      CLI  ->", json.dumps(r, sort_keys=True))
            print("      owner pending:", owner(state, "pending").replace("\t", " | "))

            print("\n== 4. The owner approves A1; the crossing stores the output and gives the model a token")
            print("      owner ->", owner(state, "approve", "A1"))
            info = client.call("rbb_approval", {"id": "A1"})
            print("      CLI  ->", json.dumps(info, sort_keys=True))
            ref = info["output_ref"]

            print("\n== 5. The CLI sends the private value BY REFERENCE: outbox__send is held too")
            r = client.call("outbox__send", {"to": "alice@example.com", "body": ref})
            print("      CLI  ->", json.dumps(r, sort_keys=True))
            print("      outbox exists:", outbox.exists())

            print("\n== 6. The owner approves the send; the outbox receives the private text")
            print("      owner ->", owner(state, "approve", r["approval"]))
            print("      CLI   ->", json.dumps(client.call("rbb_approval", {"id": r["approval"]}), sort_keys=True))
            print("      outbox:", outbox.read_text().strip())

            print("\n== Result")
            leaked = SECRET in "\n".join(client.lines) or "pin 1234" in "\n".join(client.lines)
            print(f"      private bytes in the MCP transcript: {'YES' if leaked else 'no'} "
                  f"({len(client.lines)} lines exchanged)")
            print("      audit tail:")
            for line in owner(state, "audit", "8").splitlines():
                print("       ", line)
            return 1 if leaked else 0
        finally:
            client.close()


if __name__ == "__main__":
    sys.exit(main())
