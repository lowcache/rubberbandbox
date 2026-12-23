import json
import os
import socket
import subprocess
import sys
import threading

import pytest

from rubberbandbox import mcp
from rubberbandbox.gateway import Gateway, SmtpAdapter, outbox_adapter

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO + os.pathsep + env.get("PYTHONPATH", "")
    return env


class Client:
    def __init__(self, argv):
        self.lines = []
        self.proc = subprocess.Popen(
            argv,
            cwd=REPO,
            env=_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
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
    r = subprocess.run(
        [sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state), "owner", *args],
        cwd=REPO,
        env=_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def _gateway_client(tmp_path, cfg):
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps(cfg))
    client = Client(
        [
            sys.executable,
            "-m",
            "rubberbandbox.gateway",
            "--state",
            str(tmp_path / "state"),
            "--config",
            str(config),
        ]
    )
    client.request(
        "initialize",
        {
            "protocolVersion": mcp.PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "0"},
        },
    )
    client.notify("notifications/initialized")
    return client


class _FakeSMTP(threading.Thread):
    def __init__(self, rcpt_reply="250 OK"):
        super().__init__(daemon=True)
        self.rcpt_reply = rcpt_reply
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.sock.settimeout(15)
        self.port = self.sock.getsockname()[1]
        self.messages = []
        self.recipients = []
        self.error = None

    def run(self):
        try:
            conn, _ = self.sock.accept()
            with conn:
                stream = conn.makefile("rwb", buffering=0)

                def send(line):
                    conn.sendall(line.encode() + b"\r\n")

                send("220 fake ESMTP")
                data_mode, buf = False, []
                while True:
                    raw = stream.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if data_mode:
                        if line == ".":
                            self.messages.append("\n".join(buf))
                            buf, data_mode = [], False
                            send("250 queued")
                        else:
                            buf.append(line)
                        continue
                    verb = line.split(" ", 1)[0].upper()
                    if verb == "EHLO":
                        send("250-fake")
                        send("250 OK")
                    elif verb == "HELO":
                        send("250 fake")
                    elif verb == "MAIL":
                        send("250 OK")
                    elif verb == "RCPT":
                        addr = line.split(":", 1)[1].strip().strip("<>")
                        self.recipients.append(addr)
                        send(self.rcpt_reply)
                    elif verb == "DATA":
                        data_mode = True
                        send("354 end with .")
                    elif verb == "RSET":
                        send("250 OK")
                    elif verb == "QUIT":
                        send("221 bye")
                        break
                    else:
                        send("250 OK")
        except Exception as exc:  # pragma: no cover
            self.error = exc
        finally:
            self.sock.close()


def test_smtp_recipient_refusal_is_reported_as_failed_with_audit(tmp_path):
    fake = _FakeSMTP(rcpt_reply="550 5.1.1 mailbox unavailable")
    fake.start()
    cfg = {
        "outbox": {
            "kind": "smtp",
            "host": "127.0.0.1",
            "port": fake.port,
            "from": "owner@example.com",
            "subject": "Door test",
        }
    }
    client = _gateway_client(tmp_path, cfg)
    try:
        assert owner(tmp_path / "state", "grant", "outbox/send", "alice@example.com", "600").startswith("G1\t")
        r = client.call("outbox__send", {"to": "alice@example.com", "body": "hello"})
        assert r["status"] == "failed", r
        audit = owner(tmp_path / "state", "audit", "50")
        assert "door.failed" in audit
        assert "SMTPRecipientsRefused" in audit
        client.request("tools/list")
    finally:
        client.close()
    fake.join(timeout=10)
    assert fake.error is None
    assert fake.recipients == ["alice@example.com"]
    assert fake.messages == []


def test_unreachable_smtp_port_is_reported_as_failed(tmp_path):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    cfg = {
        "outbox": {
            "kind": "smtp",
            "host": "127.0.0.1",
            "port": port,
            "from": "owner@example.com",
        }
    }
    client = _gateway_client(tmp_path, cfg)
    try:
        assert owner(tmp_path / "state", "grant", "outbox/send", "alice@example.com", "600").startswith("G1\t")
        r = client.call("outbox__send", {"to": "alice@example.com", "body": "hello"})
        assert r["status"] == "failed", r
        audit = owner(tmp_path / "state", "audit", "50")
        assert "door.failed" in audit
        assert "ConnectionRefusedError" in audit
        client.request("tools/list")
    finally:
        client.close()


def test_smtp_adapter_strips_email_prefix_marks_reply_and_rejects_sms():
    fake = _FakeSMTP()
    fake.start()
    adapter = SmtpAdapter(
        {
            "host": "127.0.0.1",
            "port": fake.port,
            "from": "owner@example.com",
            "subject": "Reply test",
        }
    )
    try:
        assert adapter.execute("msg.reply", "email:alice@example.com", ["hello there"]) == "sent"
    finally:
        fake.join(timeout=10)
    assert fake.error is None
    assert fake.recipients == ["alice@example.com"]
    assert len(fake.messages) == 1
    assert "To: alice@example.com" in fake.messages[0]
    assert "email:alice@example.com" not in fake.messages[0]
    assert "Auto-Submitted: auto-replied" in fake.messages[0]
    with pytest.raises(ValueError, match="smtp adapter cannot deliver sms"):
        adapter.execute("msg.reply", "sms:+12065550123", ["hello"])


def test_invalid_outbox_config_kind_raises_system_exit(tmp_path):
    with pytest.raises(SystemExit):
        outbox_adapter({"kind": "carrier-pigeon", "path": str(tmp_path / "outbox.jsonl")})
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps({"outbox": {"kind": "carrier-pigeon"}}))
    with pytest.raises(SystemExit):
        Gateway(str(tmp_path / "state"), str(config))
