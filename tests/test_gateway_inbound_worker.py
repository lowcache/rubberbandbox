"""A slow inbound clerk must not block MCP requests: classification runs on the inbound worker."""

import json
import os
import sqlite3
import subprocess
import sys
import time

from rubberbandbox import mcp

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _wait_until(predicate, timeout=6.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


class Client:
    def __init__(self, argv):
        self.proc = subprocess.Popen(argv, cwd=REPO, env=_env(), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0

    def request(self, method, params=None):
        self._id += 1
        rid = self._id
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method,
                                          "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise AssertionError(f"gateway closed stdout; stderr:\n{self.proc.stderr.read()}")
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg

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
        self.proc.stdout.close()
        self.proc.stderr.close()


def _inbound_audited(state):
    if not (state / "gateway.db").exists():
        return False
    try:
        with sqlite3.connect(state / "gateway.db") as db:
            return db.execute("SELECT 1 FROM audit WHERE event='inbound'").fetchone() is not None
    except sqlite3.Error:
        return False


def test_slow_inbound_clerk_does_not_block_mcp_requests(tmp_path):
    inbox = tmp_path / "inbox.jsonl"
    outbox = tmp_path / "outbound.jsonl"
    state = tmp_path / "state"
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps({
        "inbound": {"sources": [{"name": "inbox", "path": str(inbox), "trust_authenticated": True}],
                    "outbox": str(outbox), "clerk": "stub"},
        "lane": {"jitter": [0, 0]},
    }))
    wrapper = tmp_path / "slow_gateway.py"
    wrapper.write_text("""import sys
import time
from rubberbandbox import gateway


class SlowClerk:
    def extract(self, text):
        time.sleep(3.0)
        return {"need": "price", "requested_action": "reply", "mentions": []}


gateway.inbound_clerk = lambda spec: SlowClerk()
sys.exit(gateway.main(sys.argv[1:]))
""")
    client = Client([sys.executable, str(wrapper), "--state", str(state), "--config", str(config)])
    try:
        client.request("initialize", {"protocolVersion": mcp.PROTOCOL, "capabilities": {},
                                      "clientInfo": {"name": "pytest", "version": "0"}})
        client.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        client.proc.stdin.flush()
        inbox.write_text(json.dumps({"channel": "sms", "authenticated": True, "origin": "+12065550123",
                                     "delivery_id": "d1", "text": "How much?",
                                     "received_at": time.time()}) + "\n")
        assert _wait_until(lambda: _inbound_audited(state), timeout=5.0)
        time.sleep(0.2)  # worker is now inside the sleeping clerk
        assert not outbox.exists()
        started = time.time()
        tools = client.request("tools/list")["result"]["tools"]
        elapsed = time.time() - started
        assert sorted(t["name"] for t in tools) == ["rbb_approval", "rbb_cases"]
        assert elapsed < 1.5, f"MCP request stalled behind clerk for {elapsed:.2f}s"
        assert _wait_until(lambda: outbox.exists() and outbox.read_text().strip(), timeout=6.0)
        sent = [json.loads(line) for line in outbox.read_text().splitlines()]
        assert sent and "Our prices" in sent[0]["body"]
    finally:
        client.close()