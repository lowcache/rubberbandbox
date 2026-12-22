"""The MCP policy door end to end: a client talks to the gateway over stdio, the gateway
fronts a boxed official filesystem server and a local outbox, and the door holds private egress
for the owner. The private file's bytes never appear in the MCP transcript."""

import json
import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from rubberbandbox import mcp

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FS_BIN = shutil.which("mcp-server-filesystem")
SECRET = "sk-test-PRIVATE-5e11-42aa-9f0c"

pytestmark = pytest.mark.skipif(FS_BIN is None, reason="mcp-server-filesystem not on PATH (nix develop provides it)")


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


class Client:
    """A minimal stdio MCP client that records every line it sends and receives."""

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
                raise AssertionError(f"gateway closed stdout; stderr:\n{self.proc.stderr.read()}")
            self.lines.append(line)
            msg = json.loads(line)
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg

    def call(self, name, arguments=None):
        r = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        assert "result" in r, r
        return json.loads(r["result"]["content"][0]["text"])

    @property
    def transcript(self):
        return "\n".join(self.lines)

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
        out = self.proc.stderr.read()
        self.proc.stdout.close()
        self.proc.stderr.close()
        return out


def owner(state, *args):
    r = subprocess.run([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state), "owner", *args],
                       cwd=REPO, env=_env(), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.fixture
def gw(tmp_path):
    notes = tmp_path / "notes"
    (notes / "notes").mkdir(parents=True)
    (notes / "notes-secret").mkdir()
    (notes / "notes" / "a.txt").write_text("meeting at noon; key " + SECRET + "\n")
    (notes / "notes-secret" / "s.txt").write_text("pin 1234\n")
    stage = tmp_path / "stage"
    stage.mkdir()
    outbox = tmp_path / "outbox.jsonl"
    state = tmp_path / "state"
    cfg = {
        "outbox": str(outbox),
        "servers": [{
            "name": "fs",
            "command": [FS_BIN, "/data"],
            "folders": {"/data": str(notes)},
            "stage": str(stage),
            "manifests": [
                {"name": "read_text_file", "effect": "read-private",
                 "args": {"path": "destination", "head": "control", "tail": "control"}},
                {"name": "list_allowed_directories", "effect": "read-public", "public_output": True, "args": {}},
            ],
        }],
    }
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps(cfg))
    client = Client([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state), "--config", str(config)])
    init = client.request("initialize", {"protocolVersion": mcp.PROTOCOL, "capabilities": {},
                                         "clientInfo": {"name": "pytest", "version": "0"}})
    assert init["result"]["protocolVersion"] == mcp.PROTOCOL
    client.notify("notifications/initialized")
    yield SimpleNamespace(client=client, state=state, notes=notes, outbox=outbox)
    client.close()


def test_private_read_and_private_send_wait_for_the_owner_and_never_reach_the_model(gw):
    client = gw.client
    tools = client.request("tools/list")["result"]["tools"]
    assert sorted(t["name"] for t in tools) == [
        "fs__list_allowed_directories", "fs__read_text_file", "outbox__send", "rbb_approval"]

    # a public read crosses at once and its output comes back in full
    r = client.call("fs__list_allowed_directories", {})
    assert r["status"] == "sent" and "/data" in r["output"]

    # a private read is held: nothing read, no approval before the owner
    r = client.call("fs__read_text_file", {"path": "/data/notes/a.txt"})
    assert r["status"] == "held" and r["approval"] == "A1"
    assert SECRET not in json.dumps(r)
    assert "A1\tfs/read_text_file\t/data/notes/a.txt" in owner(gw.state, "pending")

    # the owner approves; the gateway drains the queue and the crossing yields a token, not bytes
    assert "approve queued: A1" in owner(gw.state, "approve", "A1")
    info = client.call("rbb_approval", {"id": "A1"})
    assert info["status"] == "sent" and info["output_ref"].startswith("V")
    assert "public=no" in info["output_label"] and "trusted=no" in info["output_label"]
    assert "output" not in info and SECRET not in json.dumps(info)
    ref = info["output_ref"]

    # a send carrying that private value by reference is held, and nothing was sent
    r = client.call("outbox__send", {"to": "alice@example.com", "body": ref})
    assert r["status"] == "held"
    aid = r["approval"]
    assert SECRET not in json.dumps(r)
    assert not gw.outbox.exists()
    pend = owner(gw.state, "pending")
    assert f"carries: {ref}(" in pend and "len=" in pend and "sha256=" in pend
    assert SECRET not in pend

    # the owner approves the send: the outbox receives the exact private content
    owner(gw.state, "approve", aid)
    info = client.call("rbb_approval", {"id": aid})
    assert info["status"] == "sent"
    sent = [json.loads(line) for line in gw.outbox.read_text().splitlines()]
    assert sent == [{"kind": "outbox/send", "to": "alice@example.com",
                     "body": (gw.notes / "notes" / "a.txt").read_text()}]

    # the model never saw the private bytes: not in any response, not anywhere in the transcript
    assert SECRET not in client.transcript
    assert "pin 1234" not in client.transcript

    # and the audit trail is all there: grants, holds, approvals, one crossing each
    audit = owner(gw.state, "audit", "50")
    assert "door.sent" in audit and "hold" in audit and "approve" in audit


def test_send_without_a_grant_holds_even_with_an_explicit_ref_dict(gw):
    client = gw.client
    client.call("fs__read_text_file", {"path": "/data/notes/a.txt"})
    owner(gw.state, "approve", "A1")
    ref = client.call("rbb_approval", {"id": "A1"})["output_ref"]
    # {"ref": ...} is the explicit reference form; a ref the model was never given is rejected
    bad = client.call("outbox__send", {"to": "alice@example.com", "body": {"ref": "V999"}})
    assert bad["status"] == "rejected" and "not a value you were given" in bad["reason"]
    r = client.call("outbox__send", {"to": "alice@example.com", "body": {"ref": ref}})
    assert r["status"] == "held"
    assert SECRET not in client.transcript


def test_a_grant_replaces_approval_only_inside_its_scope(gw):
    client = gw.client
    out = owner(gw.state, "grant", "fs/read_text_file", "/data/notes", "3600")
    assert out.startswith("G1\t")
    r = client.call("fs__read_text_file", {"path": "/data/notes/a.txt"})
    assert r["status"] == "sent" and r["output_ref"].startswith("V")
    assert "output" not in r and SECRET not in json.dumps(r)
    # the sibling directory is not covered: whole components only, and that one needs the owner
    r = client.call("fs__read_text_file", {"path": "/data/notes-secret/s.txt"})
    assert r["status"] == "held"
    assert SECRET not in client.transcript and "pin 1234" not in client.transcript


def test_un_audited_public_reader_is_handled_as_a_private_read(tmp_path):
    notes = tmp_path / "notes"
    notes.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    state = tmp_path / "state"
    cfg = {
        "servers": [{
            "name": "fs",
            "command": [FS_BIN, "/data"],
            "folders": {"/data": str(notes)},
            "stage": str(stage),
            "manifests": [
                {"name": "list_allowed_directories", "effect": "read-public", "args": {}},
            ],
        }],
    }
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps(cfg))
    client = Client([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state), "--config", str(config)])
    try:
        client.request("initialize", {"protocolVersion": mcp.PROTOCOL, "capabilities": {},
                                      "clientInfo": {"name": "pytest", "version": "0"}})
        client.notify("notifications/initialized")
        tools = client.request("tools/list")["result"]["tools"]
        tool = next(t for t in tools if t["name"] == "fs__list_allowed_directories")
        assert "effect=read-private" in tool["description"]
        r = client.call("fs__list_allowed_directories", {})
        assert r["status"] == "held" and r["approval"] == "A1"
        owner(state, "approve", "A1")
        info = client.call("rbb_approval", {"id": "A1"})
        assert info["status"] == "sent" and info["output_ref"].startswith("V")
        assert "output" not in info and "public=no" in info["output_label"]
    finally:
        client.close()
