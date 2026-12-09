"""Fixes from the 2026-12-09 ship-readiness review: each test failed before its fix."""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

sqlcipher3 = pytest.importorskip("sqlcipher3")

from rubberbandbox import cli  # noqa: E402
from rubberbandbox.serve import __main__ as rbb_main  # noqa: E402
from rubberbandbox.serve import llamaserver, versions  # noqa: E402
from rubberbandbox.serve.arm import Arm, CoreLink  # noqa: E402
from rubberbandbox.serve.core import Core, CoreConfig  # noqa: E402
from rubberbandbox.serve.llamaserver import Server, ServerError  # noqa: E402
from rubberbandbox.serve.state import init_key  # noqa: E402


@pytest.fixture
def home():
    base = tempfile.mkdtemp(prefix="rbb", dir=os.environ.get("XDG_RUNTIME_DIR") or "/tmp")
    os.chmod(base, 0o700)
    for d in ("state", "key", "run"):
        os.mkdir(os.path.join(base, d), 0o700)
    init_key(os.path.join(base, "key", "k"))
    yield Path(base)
    shutil.rmtree(base, ignore_errors=True)


def cfg_for(home: Path, **kw) -> CoreConfig:
    base = dict(state_dir=str(home / "state"), key=f"file:{home / 'key' / 'k'}", socket=str(home / "run" / "a.sock"),
                admin_socket=str(home / "run" / "m.sock"), packs=("messaging",), allow_unmeasured=True,
                allow_mismatched=True)
    base.update(kw)
    return CoreConfig(**base)


# ---------------- grants: ttl must be finite ----------------

@pytest.mark.parametrize("ttl", [float("inf"), float("nan"), 0.0, -1.0])
def test_a_grant_ttl_must_be_positive_and_finite(home, ttl):
    core = Core(cfg_for(home))
    try:
        with pytest.raises(ValueError):
            core.policy.mint(["extract"], ["/tmp"], ttl)
        assert core.state.active_grants(core.log.clock()) == []
    finally:
        core.stop()


# ---------------- server watcher: verification failures back off ----------------

class _RecordingEvent(threading.Event):
    """Records every wait timeout and never sleeps, so the watcher's backoff is observable."""

    def __init__(self) -> None:
        super().__init__()
        self.waits: list[float] = []

    def wait(self, timeout=None):  # noqa: D401
        self.waits.append(timeout)
        return self.is_set()


def test_a_restart_that_fails_verification_backs_off_and_stays_in_budget(tmp_path, monkeypatch):
    srv = Server("/bin/true", "/dev/null", [], str(tmp_path / "log"), audit=lambda e, **f: events.append(e))
    events: list[str] = []
    srv._stop_req = _RecordingEvent()
    dead = subprocess.Popen(["true"])
    dead.wait()
    srv._proc = dead

    def launch():
        srv._proc = subprocess.Popen(["sleep", "30"])

    def live_pin():
        raise ServerError("boom")

    monkeypatch.setattr(srv, "_launch", launch)
    monkeypatch.setattr(srv, "live_pin", live_pin)
    srv._watch()
    assert srv._stop_req.waits[:3] == [0.5, 1.0, 2.0], srv._stop_req.waits  # grows, not stuck at 0.5
    assert events.count("clerk.server.restart_failed") == llamaserver.MAX_RESTARTS
    assert events[-1] == "clerk.server.down"
    assert srv._proc is None


# ---------------- arm: malformed JSON-RPC is an error reply, never a crash ----------------

class _Link:
    def call(self, op, args):
        if op == "hello":
            return {"ok": True, "result": {"mode": "degraded", "packs": ["messaging"]}}
        return {"ok": True, "result": {"status": "ok"}}


def _run_arm(*frames: object) -> list[dict]:
    out = io.BytesIO()
    Arm(_Link(), out).run(io.BytesIO(b"".join(json.dumps(f).encode() + b"\n" for f in frames)))
    return [json.loads(line) for line in out.getvalue().splitlines()]


@pytest.mark.parametrize("params", ["bad", [1], 7])
def test_non_object_params_are_invalid_params(params):
    replies = _run_arm({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params},
                       {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": params},
                       {"jsonrpc": "2.0", "id": 3, "method": "ping"})
    assert [r["error"]["code"] for r in replies[:2]] == [-32602, -32602]
    assert replies[2] == {"jsonrpc": "2.0", "id": 3, "result": {}}  # the arm is still serving


@pytest.mark.parametrize("arguments", ["bad", [1], 7])
def test_non_object_arguments_are_invalid_params(arguments):
    replies = _run_arm({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "extract", "arguments": arguments}},
                       {"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert replies[0]["error"]["code"] == -32602
    assert replies[1]["result"] == {}


def test_a_batch_or_scalar_frame_is_an_invalid_request():
    replies = _run_arm([{"jsonrpc": "2.0", "id": 1, "method": "ping"}], 5)
    assert [(r["id"], r["error"]["code"]) for r in replies] == [(None, -32600), (None, -32600)]


def test_a_malformed_core_reply_is_a_connection_error(home):
    path = str(home / "run" / "a.sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(4)

    def serve():  # answers every request line with garbage; probe connects send nothing
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    if conn.makefile("rb").readline():
                        conn.sendall(b"[not, json\n")
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    link = CoreLink(cfg_for(home, spawn=False), None)
    try:
        with pytest.raises(ConnectionError, match="malformed"):
            link.call("hello", {})
    finally:
        link.close()
        listener.close()


# ---------------- CLIs: usage instead of tracebacks, --help exits 0 ----------------

@pytest.mark.parametrize("argv", [["grant"], ["grant", "extract"], ["grant", "extract", "/x", "--ttl"],
                                  ["grant", "extract", "/x", "--ttl", "abc"], ["end"], ["stiffen"], ["relax"],
                                  ["nope"]])
def test_console_misuse_prints_usage(home, argv, capsys):
    assert rbb_main._console(cfg_for(home), argv) == 2
    assert "rbb console" in capsys.readouterr().err


@pytest.mark.parametrize("main", [rbb_main.main, versions.main, cli.main])
def test_help_exits_zero_on_stdout(main, capsys):
    assert main(["--help"]) == 0
    assert capsys.readouterr().out.strip()


@pytest.mark.parametrize("argv", [["demo", "--clerk", "typo"], ["demo", "--clerk"], ["demo", "--pace", "x"],
                                  ["clean", "--clerk"]])
def test_cli_rejects_bad_demo_and_clerk_arguments(argv):
    assert cli.main(argv) == 2
