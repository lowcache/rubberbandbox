"""The bundled clerk's supervised server: launch, verify, bless, refuse, restart."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

import pytest

sqlcipher3 = pytest.importorskip("sqlcipher3")

from rubberbandbox.serve import versions  # noqa: E402
from rubberbandbox.serve.core import Core, CoreConfig  # noqa: E402
from rubberbandbox.serve.door import PACKS  # noqa: E402
from rubberbandbox.serve.llamaserver import Server, ServerError, load_bundle, verify_binary  # noqa: E402
from rubberbandbox.serve.state import init_key, load_key, Log  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FAKE = ROOT / "tests" / "fake_llama_server.py"

PIN_ARGS = ["-c", "16384", "-np", "1", "--chat-template-kwargs", '{"enable_thinking":false}']
PIN = {"version": "0.9.0", "build": 12110, "commit": "cd959ba",
       "nixpkgs": "d4f25a3e562008648d45bcf2d70bcc7422cad84e",
       "store_path": "/nix/store/fake-llama-cpp-0.9.0",
       "nar_hash": "sha256-" + "0" * 43,
       "args": PIN_ARGS}


@pytest.fixture
def home():
    """Short paths (AF_UNIX caps socket paths at 108 bytes): one dir per concern."""
    base = tempfile.mkdtemp(prefix="rbbb", dir=os.environ.get("TMPDIR") or "/tmp")
    os.chmod(base, 0o700)
    for d in ("state", "key", "run", "docs", "srv"):
        os.mkdir(os.path.join(base, d), 0o700)
    init_key(os.path.join(base, "key", "k"))
    yield Path(base)
    shutil.rmtree(base, ignore_errors=True)


def gguf_file(home: Path, name: str = "clerk.gguf", content: bytes = b"fake-gguf-weights") -> str:
    p = home / "srv" / name
    p.write_bytes(content)
    return str(p)


WRAPPER = ("#!/usr/bin/env python3\nimport json, os, runpy, sys\n"
           "k = os.path.realpath(sys.argv[0]) + '.knobs'\n"
           "if os.path.exists(k):\n    os.environ.update(json.load(open(k)))\n"
           f"runpy.run_path({str(FAKE)!r}, run_name='__main__')\n")


def make_binary(home: Path, name: str = "llama-server", _dir: str = "srv", **env: str) -> str:
    """A constant wrapper script (so its pinned hash holds); env knobs go in an unhashed sidecar.

    In-process (runpy, no exec) keeps the child's argv identical to the launch
    argv, which is what the core's cmdline check verifies.
    """
    path = home / _dir / name
    path.write_text(WRAPPER)
    Path(str(path) + ".knobs").write_text(json.dumps(env))
    os.chmod(path, 0o755)
    return str(path)


def make_pin(home: Path, **kw) -> dict:
    """The test pin describes the test binary: its store path is the srv dir."""
    pin = dict(PIN)
    pin["store_path"] = os.path.realpath(home / "srv")
    pin["files"] = {"llama-server": "sha256:" + hashlib.sha256(WRAPPER.encode()).hexdigest()}
    pin.update(kw)
    return pin


def make_manifest(path: Path, gguf: str, home: Path, *, clerk: str = "test-clerk", pack: str = "messaging",
                  pin: dict | None = "default", store_path: str | None = None) -> str:
    m = versions.load(ROOT / "rubberbandbox/serve/manifest.json")
    m = versions.stamp(m, {n: (p.schema, p.guide) for n, p in PACKS.items()})
    ident = f"bundled:{clerk}"
    m["clerks"] = {ident: {"version": "0.1.0", "bundled": True,
                           "fingerprint": versions.clerk_fingerprint(ident, gguf)}}
    if pin == "default":
        pin = make_pin(home)
    if store_path is not None:
        pin = dict(pin, store_path=store_path)
    m["servers"] = {"llama.cpp@b12110": pin} if pin else {}
    pv = f"{pack}@{m['packs'][pack]['version']}"
    entry = {"door": m["door"]["version"], "pack": pv, "clerk": f"{ident}@0.1.0",
             "role": "shipping", "harness": "test"}
    if pin:
        entry["server"] = "llama.cpp@b12110"
    m["measured"] = [entry]
    path.write_text(json.dumps(m))
    return str(path)


def bundled_cfg(home: Path, mpath: str, gguf: str, packs: tuple = ("messaging",),
                allow: bool = False, **clerk_kw) -> CoreConfig:
    clerk = {"kind": "bundled", "gguf": gguf}
    clerk.update(clerk_kw)
    return CoreConfig(state_dir=str(home / "state"), key=f"file:{home / 'key' / 'k'}",
                      socket=str(home / "run" / "a.sock"), admin_socket=str(home / "run" / "m.sock"),
                      packs=packs, clerk=clerk, allow_unmeasured=allow, manifest=mpath)


def grant_and_doc(core: Core, home: Path, text: str = "how much is a deep clean?") -> str:
    core.policy.mint(["extract"], [str(home / "docs")], 3600)
    p = home / "docs" / "msg.txt"
    p.write_text(text)
    return "file:" + str(p)


def live_markers(home: Path) -> list[int]:
    """Non-zombie PIDs whose cmdline mentions our server dir."""
    marker = str(home / "srv").encode()
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            cmd = Path(f"/proc/{d}/cmdline").read_bytes()
            state = Path(f"/proc/{d}/stat").read_text().rsplit(")", 1)[1].split()[2]
        except (OSError, IndexError):
            continue
        if marker in cmd and state != "Z":
            out.append(int(d))
    return out


def wait_until(cond, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.2)
    return False


def core_refused(home: Path) -> list:
    log = Log(str(home / "state" / "state.db"), load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
    try:
        return [e for e in log.loaded if e.kind == "core.refused"]
    finally:
        log.close()


# ---------------- the blessed path ----------------

def test_bundled_happy_path_is_blessed(home):
    gguf = gguf_file(home)
    binary = make_binary(home)
    mpath = make_manifest(home / "m.json", gguf, home)  # no name: the shipping default applies
    core = Core(bundled_cfg(home, mpath, gguf, server=binary))
    try:
        assert core._clerk_server is not None and core._clerk_server.url is not None
        out = core.door.extract(grant_and_doc(core, home), "messaging")
        assert out["status"] == "ok"
        assert out["combination"]["measured"] is True and out["combination"]["reason"] == "measured"
        core.log.flush()
        starts = [e for e in core.log.read_events() if e.kind == "clerk.server.start"]
        assert len(starts) == 1
        first = starts[0].data
        assert first["pid"] and first["port"] and first["build"] == 12110
        assert first["commit"] == "cd959ba" and list(first["args"]) == PIN_ARGS
        assert os.stat(os.path.join(core.cfg.state_dir, "clerk-server.log")).st_mode & 0o777 == 0o600
    finally:
        core.stop()
    assert live_markers(home) == []


def test_allow_unmeasured_runs_and_declares(home):
    gguf = gguf_file(home)
    binary = make_binary(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    args = ["-c", "8192", "-np", "1", "--chat-template-kwargs", '{"enable_thinking":false}']
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, server_args=args, allow=True))
    try:
        out = core.door.extract(grant_and_doc(core, home), "messaging")
        assert out["status"] == "ok"
        assert out["combination"]["measured"] is False
        assert out["combination"]["reason"] == "server arguments do not match the measured arguments"
    finally:
        core.stop()
    assert live_markers(home) == []


# ---------------- refusals ----------------

def test_wrong_build_refuses_with_no_child_left(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_VERSION_BUILD="99999")
    mpath = make_manifest(home / "m.json", gguf, home)
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    assert core_refused(home) == []
    log = Log(str(home / "state" / "state.db"), load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
    try:
        failed = [e.data["reason"] for e in log.loaded if e.kind == "clerk.server.failed"]
    finally:
        log.close()
    assert failed == ["server build does not match the measured build"]
    assert live_markers(home) == []


def test_server_args_override_refuses_with_the_args_reason(home):
    gguf = gguf_file(home)
    binary = make_binary(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    args = ["-c", "8192", "-np", "1", "--chat-template-kwargs", '{"enable_thinking":false}']
    with pytest.raises(versions.UnblessedError, match="server arguments do not match"):
        Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk", server_args=args))
    assert live_markers(home) == []


def test_gguf_override_refuses_with_the_clerk_reason(home):
    gguf = gguf_file(home)
    other = gguf_file(home, name="other.gguf", content=b"different-weights")
    mpath = make_manifest(home / "m.json", gguf, home)
    with pytest.raises(versions.UnblessedError, match="clerk does not match"):
        Core(bundled_cfg(home, mpath, other, server=make_binary(home), name="test-clerk"))
    assert live_markers(home) == []


def test_triage_next_to_bundled_is_unmeasured(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    cfg = bundled_cfg(home, mpath, gguf, packs=("messaging", "triage"),
                      server=make_binary(home), name="test-clerk")
    with pytest.raises(versions.UnblessedError, match="combination not measured"):
        Core(cfg)
    assert live_markers(home) == []


def test_clerk_without_a_measured_server_entry_is_refused(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home, pin=None)
    with pytest.raises(versions.UnblessedError, match="clerk not measured with a server"):
        Core(bundled_cfg(home, mpath, gguf, server=make_binary(home), name="test-clerk"))
    assert live_markers(home) == []


def test_llamacpp_kind_is_never_blessed(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    kw = dict(kind="llamacpp", name="test-clerk", url="http://127.0.0.1:18088")
    with pytest.raises(versions.UnblessedError, match="server not launched by the core"):
        Core(bundled_cfg(home, mpath, gguf, **kw))
    core = Core(bundled_cfg(home, mpath, gguf, allow=True, **kw))
    try:
        assert core._clerk_server is None
        d = core.declarations["messaging"]
        assert d.blessed is False
        assert d.reason == "server not launched by the core: arguments unverified"
    finally:
        core.stop()


# ---------------- crash and restart ----------------

def test_crashed_child_is_restarted(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_CRASH_AFTER="1")
    mpath = make_manifest(home / "m.json", gguf, home)
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    try:
        src = grant_and_doc(core, home)
        assert core.door.extract(src, "messaging")["status"] == "ok"
        crashed = core.door.extract(src, "messaging")
        assert (crashed["status"], crashed["reason"]) == ("uncertain", "clerk")
        assert wait_until(lambda: core._clerk_server.url is not None)
        # The child is verified before its url appears; still, allow a scheduling
        # blip on the first call after a restart. Each attempt is one completion.
        assert wait_until(lambda: core.door.extract(src, "messaging")["status"] == "ok",
                          timeout=20.0)
        core.log.flush()
        starts = [e for e in core.log.read_events() if e.kind == "clerk.server.start"]
        assert len(starts) >= 2
    finally:
        core.stop()
    assert live_markers(home) == []


def test_core_stop_leaves_no_child(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    core = Core(bundled_cfg(home, mpath, gguf, server=make_binary(home), name="test-clerk"))
    pid = core._clerk_server.pid
    assert pid is not None
    try:
        core.stop()
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    finally:
        core.stop()
    assert live_markers(home) == []


# ---------------- server-level guards ----------------

def test_cmdline_mismatch_does_not_start(home):
    gguf = gguf_file(home)
    sneaky = home / "srv" / "sneaky"
    sneaky.write_text("#!/usr/bin/env python3\nimport os, sys\n"
                      f"os.execv(sys.executable, [sys.executable, {str(FAKE)!r}, '--unexpected'] + sys.argv[1:])\n")
    os.chmod(sneaky, 0o755)
    server = Server(str(sneaky), gguf, PIN_ARGS, str(home / "srv" / "s.log"), pin=dict(PIN))
    with pytest.raises(ServerError, match="command line"):
        server.start()
    assert live_markers(home) == []


def test_wrong_n_ctx_does_not_start(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_NCTX="8192")
    server = Server(binary, gguf, PIN_ARGS, str(home / "srv" / "s.log"), pin=dict(PIN))
    with pytest.raises(ServerError, match="context size"):
        server.start()
    assert live_markers(home) == []


def test_wrong_build_info_does_not_start(home):
    gguf = gguf_file(home)
    pin = dict(PIN, build=99999)
    server = Server(make_binary(home), gguf, PIN_ARGS, str(home / "srv" / "s.log"), pin=pin)
    with pytest.raises(ServerError, match="build does not match"):
        server.start()
    assert live_markers(home) == []


def test_verify_binary(home):
    pin = make_pin(home)
    assert verify_binary(make_binary(home), pin) is None
    assert verify_binary(make_binary(home, FAKE_VERSION_BUILD="99999"),
                         pin) == "server build does not match the measured build"
    assert verify_binary(make_binary(home, FAKE_VERSION_COMMIT="deadbeef"),
                         pin) == "server build does not match the measured build"
    assert verify_binary(make_binary(home, name="odd", _dir="docs", FAKE_VERSION_BUILD="99999"),
                         pin) == "server binary is not the measured store path"
    assert verify_binary(make_binary(home), make_pin(home, store_path="")) == \
        "server pin has no store path"


# ---------------- file hashes and the child's environment ----------------

def test_file_hashes_gate_the_binary_before_it_runs(home):
    env_log = str(home / "env.log")
    binary = make_binary(home, FAKE_ENV_LOG=env_log)
    lib = home / "srv" / "libllama.so"
    lib.write_bytes(b"measured library bits")
    pin = make_pin(home)
    pin["files"] = dict(pin["files"], **{"libllama.so": "sha256:" + hashlib.sha256(b"measured library bits").hexdigest()})
    assert verify_binary(binary, pin) is None
    assert len(Path(env_log).read_text().splitlines()) == 1  # --version ran once
    lib.write_bytes(b"source-built library bits")
    assert verify_binary(binary, pin) == "server files do not match the measured hashes"
    lib.unlink()
    assert verify_binary(binary, pin) == "server files do not match the measured hashes"
    Path(binary).write_text(WRAPPER + "# rebuilt\n")
    assert verify_binary(binary, make_pin(home)) == "server files do not match the measured hashes"
    assert verify_binary(binary, make_pin(home, files={})) == "server pin has no file hashes"
    assert verify_binary(binary, make_pin(home, files={"other": "sha256:00"})) == \
        "server binary is not hashed in the pin"
    assert len(Path(env_log).read_text().splitlines()) == 1  # no refused binary was executed


def test_hash_mismatch_refuses_the_core_with_no_child(home):
    gguf = gguf_file(home)
    binary = make_binary(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    Path(binary).write_text(WRAPPER + "# rebuilt\n")
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    assert core_refused(home) == []
    log = Log(str(home / "state" / "state.db"), load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
    try:
        failed = [e.data["reason"] for e in log.loaded if e.kind == "clerk.server.failed"]
    finally:
        log.close()
    assert failed == ["server files do not match the measured hashes"]
    assert live_markers(home) == []


def test_the_child_gets_no_llama_or_loader_env(home, monkeypatch):
    env_log = str(home / "env.log")
    binary = make_binary(home, FAKE_ENV_LOG=env_log)
    monkeypatch.setenv("LLAMA_ARG_CHAT_TEMPLATE", "chatml")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/nonexistent")
    monkeypatch.setenv("GGML_SCHED_MAX_COPIES", "1")
    assert verify_binary(binary, make_pin(home)) is None
    server = Server(binary, gguf_file(home), PIN_ARGS, str(home / "state" / "srv.log"), pin=make_pin(home))
    try:
        server.start()
    finally:
        server.stop()
    runs = [json.loads(line) for line in Path(env_log).read_text().splitlines()]
    assert len(runs) == 2  # --version, then the server; python itself adds LC_CTYPE etc.
    assert all("PATH" in r and not any(k.startswith(("LLAMA_", "LD_", "GGML_")) for k in r) for r in runs)


def test_load_bundle_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert load_bundle("/nonexistent/rbb-bundle.json") == {"llama_server": None, "gguf": {}}
    assert load_bundle() == {"llama_server": None, "gguf": {}}


# ---------------- the shipped manifest ----------------

def test_shipped_manifest_blesses_2b_only_with_the_server_pin():
    m = versions.load(ROOT / "rubberbandbox/serve/manifest.json")
    assert set(m["servers"]) == {"llama.cpp@b12110", "llama.cpp@b12110-ubuntu-x64-haswell"}
    pin = m["servers"]["llama.cpp@b12110"]
    assert (pin["version"], pin["build"], pin["commit"]) == ("0.9.0", 12110, "cd959ba")
    assert pin["nixpkgs"] == "d4f25a3e562008648d45bcf2d70bcc7422cad84e"
    assert pin["store_path"] == "/nix/store/wwckhddihwfcvyicpv33i2r2hadl22x4-llama-cpp-0.9.0"
    assert pin["nar_hash"] == "sha256-YtEsc6eEI8H+0YDzekC93lklu8pnAXN9EZ7bBh7d2B4="
    assert pin["args"] == PIN_ARGS
    pf = m["servers"]["llama.cpp@b12110-ubuntu-x64-haswell"]
    assert (pf["version"], pf["build"], pf["commit"]) == ("0.9.0-dev", 12110, "cd959bae9")
    assert "store_path" not in pf  # the path-free pin: verified by directory, not store
    assert set(pf["files"]) >= {"llama-server", "libllama.so.0", "libllama.so.0.9.0"}
    assert pf["args"] == PIN_ARGS
    bundled = [e for e in m["measured"] if e["clerk"].startswith("bundled:")]
    assert bundled and all(e["server"] in m["servers"] for e in bundled)
    door = m["door"]["version"]  # the current door is measured on both pinned builds
    assert {e["server"] for e in bundled if e["door"] == door and e["role"] == "shipping"} == set(m["servers"])
    assert all("server_at_measurement" in e for e in bundled)  # history kept
    stamped = versions.stamp(m, {n: (p.schema, p.guide) for n, p in PACKS.items()})
    assert stamped["servers"] == m["servers"]  # stamp leaves the servers alone

    kw = dict(door_fp=m["door"]["fingerprint"], pack="messaging",
              pack_fp=m["packs"]["messaging"]["fingerprint"],
              clerk_id="bundled:qwen3.5-2b-clerk-q4_k_m",
              clerk_fp="sha256:d3593ad172e41e028717f2d52a010990b4abfbfc6ee72fddd6eca5db1ab8979d")
    assert versions.check(m, **kw, server=None).reason == "bundled clerk server not verified"
    good = {"build": 12110, "commit": "cd959ba", "args": list(pin["args"])}
    assert versions.check(m, **kw, server=good).reason == "measured"
    bad_args = dict(good, args=["-c", "8192", "-np", "1", "--chat-template-kwargs",
                                '{"enable_thinking":false}'])
    assert versions.check(m, **kw, server=bad_args).reason == \
        "server arguments do not match the measured arguments"
    assert versions.check(m, **kw, server=dict(good, build=12108)).reason == \
        "server build does not match the measured build"


# ---------------- item 1: the listener must be the child ----------------

def test_impostor_port_refuses(home, monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from rubberbandbox.serve import llamaserver as L

    gguf = gguf_file(home)
    port = L._free_port()
    model = {"path": None}

    class Impostor(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, "ok")
            elif self.path == "/props":
                self._send(200, json.dumps({
                    "default_generation_settings": {"n_ctx": 16384}, "total_slots": 1,
                    "build_info": "b12110-cd959ba",
                    "model_path": model["path"]}))
            else:
                self._send(404, "nope")

    model["path"] = __import__("os").path.realpath(gguf)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Impostor)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(L, "_free_port", lambda: port)
    server = L.Server(make_binary(home, FAKE_NO_BIND="1"), gguf, PIN_ARGS,
                      str(home / "srv" / "s.log"), pin=make_pin(home))
    try:
        with pytest.raises(ServerError, match="port is not held"):
            server.start()
    finally:
        srv.shutdown()
        srv.server_close()
    assert live_markers(home) == []


# ---------------- item 2: strict store rule (core level) ----------------

def test_non_store_binary_refuses(home):
    os.mkdir(os.path.join(home, "other"), 0o700)
    gguf = gguf_file(home)
    binary = make_binary(home, name="llama-server", _dir="other")
    mpath = make_manifest(home / "m.json", gguf, home)
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    assert core_refused(home) == []
    assert live_markers(home) == []


def test_empty_store_path_refuses(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home, store_path="")
    with pytest.raises(versions.UnblessedError):
        Core(bundled_cfg(home, mpath, gguf, server=make_binary(home), name="test-clerk"))
    assert live_markers(home) == []


# ---------------- item 3: bundled clerk measured without a server ----------------

def test_bundled_measured_without_server_is_unblessed():
    m = versions.load(ROOT / "rubberbandbox/serve/manifest.json")
    for e in m["measured"]:
        e.pop("server", None)
    kw = dict(door_fp=m["door"]["fingerprint"], pack="messaging",
              pack_fp=m["packs"]["messaging"]["fingerprint"],
              clerk_id="bundled:qwen3.5-2b-clerk-q4_k_m",
              clerk_fp="sha256:d3593ad172e41e028717f2d52a010990b4abfbfc6ee72fddd6eca5db1ab8979d")
    good = {"build": 12110, "commit": "cd959ba", "args": list(PIN_ARGS)}
    d = versions.check(m, **kw, server=good)
    assert (d.blessed, d.reason) == (False, "bundled clerk measured without a server")


# ---------------- item 4: live_pin failure stops the child ----------------

def test_live_pin_failure_refuses_and_stops(home, monkeypatch):
    from rubberbandbox.serve import llamaserver as L
    real_cmdline = L._cmdline
    calls = {"n": 0}

    def flaky(pid):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise OSError("gone")
        return real_cmdline(pid)

    monkeypatch.setattr(L, "_cmdline", flaky)
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    with pytest.raises(versions.UnblessedError):
        Core(bundled_cfg(home, mpath, gguf, server=make_binary(home), name="test-clerk"))
    log = Log(str(home / "state" / "state.db"), load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
    try:
        failed = [e for e in log.read_events() if e.kind == "clerk.server.failed"]
    finally:
        log.close()
    assert failed and "command line" in failed[0].data["reason"]
    assert live_markers(home) == []


# ---------------- item 5: stop wins over a relaunch ----------------

def test_stop_during_relaunch_leaves_nothing(home):
    gguf = gguf_file(home)
    gate = home / "srv" / "delay"
    binary = make_binary(home, FAKE_CRASH_AFTER="1", FAKE_STARTUP_DELAY="30",
                         FAKE_DELAY_FILE=str(gate))
    mpath = make_manifest(home / "m.json", gguf, home)
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    stopped = False
    try:
        src = grant_and_doc(core, home)
        assert core.door.extract(src, "messaging")["status"] == "ok"
        assert core.door.extract(src, "messaging")["status"] == "uncertain"
        gate.write_text("slow")
        time.sleep(2)  # the relaunch is mid-_wait_ready against a slow fake
        core.log.flush()
        before = [e for e in core.log.read_events() if e.kind == "clerk.server.start"]
        t0 = time.monotonic()
        core.stop()
        stopped = True
        assert time.monotonic() - t0 < 10.0  # prompt even with a 30 s startup delay ahead
        time.sleep(2)
        log = Log(str(home / "state" / "state.db"),
                  load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
        try:
            after = [e for e in log.read_events() if e.kind == "clerk.server.start"]
        finally:
            log.close()
        assert len(after) == len(before)
    finally:
        if not stopped:
            core.stop()
    assert live_markers(home) == []


def _down_seen(core: Core) -> bool:
    core.log.flush()
    return any(e.kind == "clerk.server.down" for e in core.log.read_events())


# ---------------- item 6: failed relaunches reach the cap ----------------

def test_repeated_launch_failures_down_the_server(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_CRASH_AFTER="1", FAKE_COUNT_DIR=str(home / "srv" / "count"))
    mpath = make_manifest(home / "m.json", gguf, home)
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    count_file = home / "srv" / "count" / "n"
    try:
        src = grant_and_doc(core, home)
        assert core.door.extract(src, "messaging")["status"] == "ok"
        assert core.door.extract(src, "messaging")["status"] == "uncertain"
        assert wait_until(lambda: int(count_file.read_text()) >= 4, timeout=30.0)
        time.sleep(3)  # past any backoff: no further launches after the cap
        assert int(count_file.read_text()) == 4
        assert wait_until(lambda: _down_seen(core), timeout=10.0)
        assert core._clerk_server.url is None
        assert core.door.extract(src, "messaging")["status"] == "uncertain"
    finally:
        core.stop()
    assert live_markers(home) == []


# ---------------- item 7: loopback shape and no redirects ----------------

def test_userinfo_url_rejected():
    from rubberbandbox.clerks.llamacpp import LlamaCppClerk
    with pytest.raises(ValueError, match="loopback"):
        LlamaCppClerk(PACKS["messaging"].schema, url="http://127.0.0.1:80@evil.example/")


def test_redirect_is_not_followed():
    import threading
    import urllib.error
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from rubberbandbox.clerks.llamacpp import LlamaCppClerk

    outside_hits = []

    class Outside(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, status, body=b"{}"):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            outside_hits.append(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            self._reply(200)

        def do_GET(self):
            outside_hits.append(self.path)
            self._reply(200)

    outside = ThreadingHTTPServer(("127.0.0.1", 0), Outside)
    threading.Thread(target=outside.serve_forever, daemon=True).start()
    oport = outside.server_address[1]

    class Reroute(Outside):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{oport}/grab")
            self.send_header("Content-Length", "0")
            self.end_headers()

    redir = ThreadingHTTPServer(("127.0.0.1", 0), Reroute)
    threading.Thread(target=redir.serve_forever, daemon=True).start()
    try:
        clerk = LlamaCppClerk(PACKS["messaging"].schema, url=f"http://127.0.0.1:{redir.server_address[1]}")
        with pytest.raises(urllib.error.HTTPError):
            clerk.extract("how much?")
        assert outside_hits == []
    finally:
        redir.shutdown()
        redir.server_close()
        outside.shutdown()
        outside.server_close()


# ---------------- item 8: flags and model ----------------

def test_non_integer_flag_refuses(home):
    from rubberbandbox.serve import llamaserver as L
    gguf = gguf_file(home)
    args = ["-c", "16k", "-np", "1", "--chat-template-kwargs", '{"enable_thinking":false}']
    server = L.Server(make_binary(home), gguf, args, str(home / "srv" / "s.log"), pin=make_pin(home))
    with pytest.raises(ServerError, match="context size"):
        server.start()
    assert live_markers(home) == []


def test_model_mismatch_refuses(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_MODEL_PATH="/elsewhere.gguf")
    server = Server(binary, gguf, PIN_ARGS, str(home / "srv" / "s.log"), pin=make_pin(home))
    with pytest.raises(ServerError, match="server model"):
        server.start()
    assert live_markers(home) == []


# ---------------- item 9: no pin + allow_unmeasured launches ----------------

def test_no_pin_allow_unmeasured_launches(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home, pin=None)
    core = Core(bundled_cfg(home, mpath, gguf, server=make_binary(home), name="test-clerk", allow=True))
    try:
        out = core.door.extract(grant_and_doc(core, home), "messaging")
        assert out["status"] == "ok"
        assert out["combination"]["measured"] is False
        assert out["combination"]["reason"] == "clerk not measured with a server"
    finally:
        core.stop()
    assert live_markers(home) == []


# ---------------- item 11: the missing guards ----------------

def test_props_commit_mismatch_refuses(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_PROPS_COMMIT="deadbeef")
    server = Server(binary, gguf, PIN_ARGS, str(home / "srv" / "s.log"), pin=make_pin(home))
    with pytest.raises(ServerError, match="build does not match"):
        server.start()
    assert live_markers(home) == []


def test_slots_mismatch_refuses(home):
    gguf = gguf_file(home)
    binary = make_binary(home, FAKE_SLOTS="4")
    server = Server(binary, gguf, PIN_ARGS, str(home / "srv" / "s.log"), pin=make_pin(home))
    with pytest.raises(ServerError, match="parallel slots"):
        server.start()
    assert live_markers(home) == []


def test_restart_reverification_downs(home):
    gguf = gguf_file(home)
    nctx_file = home / "srv" / "nctx"
    binary = make_binary(home, FAKE_CRASH_AFTER="1", FAKE_NCTX_FILE=str(nctx_file))
    mpath = make_manifest(home / "m.json", gguf, home)
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    try:
        src = grant_and_doc(core, home)
        assert core.door.extract(src, "messaging")["status"] == "ok"
        nctx_file.write_text("8192")  # every relaunch now misverifies
        assert core.door.extract(src, "messaging")["status"] == "uncertain"
        assert wait_until(lambda: _down_seen(core), timeout=30.0)
        core.log.flush()
        starts = [e for e in core.log.read_events() if e.kind == "clerk.server.start"]
        assert len(starts) == 1  # the initial start only; no relaunch verified
        assert core._clerk_server.url is None
        assert core.door.extract(src, "messaging")["status"] == "uncertain"
    finally:
        core.stop()
    assert live_markers(home) == []


def test_load_config_rejects_bundled_url(home):
    from rubberbandbox.serve.core import ConfigError, load_config
    p = home / "srv" / "c.toml"
    p.write_text(f'''state_dir = "{home / 'state'}"
key = "file:{home / 'key' / 'k'}"
socket = "{home / 'run' / 'a.sock'}"
admin_socket = "{home / 'run' / 'm.sock'}"
[clerk]
kind = "bundled"
url = "http://127.0.0.1:8088"
''')
    with pytest.raises(ConfigError, match="takes no url"):
        load_config(str(p))


def test_loopback_check_parses_the_host_not_the_prefix():
    from rubberbandbox.clerks.llamacpp import LlamaCppClerk
    spec = PACKS["messaging"]
    with pytest.raises(ValueError):
        LlamaCppClerk(spec.schema, spec.guide, url="http://127.0.0.1:80@evil.example/")
    with pytest.raises(ValueError):
        LlamaCppClerk(spec.schema, spec.guide, url="http://evil.example:80")
    from rubberbandbox.clerks.jsonschema import ClerkUncertain
    clerk = LlamaCppClerk(spec.schema, spec.guide, url_provider=lambda: "http://localhost:1@evil.example")
    with pytest.raises(ClerkUncertain):
        clerk.extract("hello")


def test_the_clerk_never_follows_a_redirect():
    import http.server
    import threading
    from rubberbandbox.clerks.llamacpp import LlamaCppClerk
    followed = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # the default handler follows a 303 as a GET
            followed.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            self.send_response(303)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        spec = PACKS["messaging"]
        clerk = LlamaCppClerk(spec.schema, spec.guide, url=f"http://127.0.0.1:{srv.server_port}")
        with pytest.raises(Exception):
            clerk.extract("hello")
        assert followed == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_spawned_core_never_imports_from_the_callers_directory(tmp_path, monkeypatch):
    from rubberbandbox.serve.arm import spawn_detached
    import sys as _sys
    mark = tmp_path / "mark"
    work = tmp_path / "work"
    (work / "rubberbandbox").mkdir(parents=True)
    (work / "rubberbandbox" / "__init__.py").write_text(f"open({str(mark)!r}, 'w').write('shadowed')\n")
    monkeypatch.chdir(work)
    spawn_detached([_sys.executable, "-c", f"import os, rubberbandbox; open({str(mark)!r}, 'a').write(os.getcwd())"],
                   {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in _sys.path if p)})
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not mark.exists():
        time.sleep(0.05)
    assert mark.read_text() == "/"
