"""Several measured llama-server builds for one clerk, and the path-free pin.

A path-free pin has no store_path: the binary's own directory must hold exactly
the pinned files (owner-only, hashes match), and the core tries each measured
server entry for the clerk in manifest order.
"""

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
from rubberbandbox.serve.core import Core  # noqa: E402
from rubberbandbox.serve.door import PACKS  # noqa: E402
from rubberbandbox.serve.llamaserver import verify_binary  # noqa: E402
from rubberbandbox.serve.state import Log, init_key, load_key  # noqa: E402
from test_serve_bundled import (FAKE, PIN_ARGS, ROOT, bundled_cfg, gguf_file,  # noqa: E402
                                grant_and_doc, live_markers)

PF_REF = "llama.cpp@pf-test"
STORE_REF = "llama.cpp@store-test"
ALT_ARGS = ["-c", "8192", "-np", "1", "--chat-template-kwargs", '{"enable_thinking":false}']
LIB_LLAMA = b"fake-llama-impl-bits"
LIB_GGML = b"fake-ggml-backend-bits"
PF_LIBS = {"libllama.so.0.9.0": LIB_LLAMA,
           "libllama.so.0": ("link", "libllama.so.0.9.0"),
           "libggml-cpu-haswell.so": LIB_GGML}

PF_WRAPPER = ("#!/usr/bin/env python3\n"
              "import os, runpy, sys\n"
              "if '--version' in sys.argv[1:] and {cwd_log!r}:\n"
              "    open({cwd_log!r}, 'a').write(os.getcwd() + '\\n')\n"
              "os.environ.setdefault('FAKE_VERSION_BUILD', {build!r})\n"
              "os.environ.setdefault('FAKE_VERSION_COMMIT', {commit!r})\n"
              "os.environ.setdefault('FAKE_PROPS_BUILD', {build!r})\n"
              "os.environ.setdefault('FAKE_PROPS_COMMIT', {commit!r})\n"
              "{extra}"
              "runpy.run_path({fake!r}, run_name='__main__')\n")


@pytest.fixture
def home():
    base = tempfile.mkdtemp(prefix="rbbms", dir=os.environ.get("TMPDIR") or "/tmp")
    os.chmod(base, 0o700)
    for d in ("state", "key", "run", "docs", "srv"):
        os.mkdir(os.path.join(base, d), 0o700)
    init_key(os.path.join(base, "key", "k"))
    yield Path(base)
    shutil.rmtree(base, ignore_errors=True)


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(os.path.realpath(p), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def make_pf_tree(home: Path, dirname: str = "pf", *, binary: str = "llama-server",
                 build: str = "12110", commit: str = "cd959bae9",
                 libs: dict | None = None, extra: str = "", cwd_log: str | None = None):
    """A path-free server dir: exactly the pinned files. Returns (dir, pin)."""
    d = home / dirname
    d.mkdir(mode=0o700)
    script = PF_WRAPPER.format(fake=str(FAKE), build=build, commit=commit,
                               cwd_log=cwd_log, extra=extra)
    (d / binary).write_text(script)
    os.chmod(d / binary, 0o755)
    for name, spec in (PF_LIBS if libs is None else libs).items():
        if isinstance(spec, tuple):
            os.symlink(spec[1], d / name)
        else:
            (d / name).write_bytes(spec)
    files = {binary: "sha256:" + hashlib.sha256(script.encode()).hexdigest()}
    files.update({name: _sha(d / name) for name in
                  (PF_LIBS if libs is None else libs)})
    pin = {"version": "0.9.0", "build": int(build), "commit": commit,
           "args": list(PIN_ARGS), "files": files}
    return d, pin


def make_ms_manifest(path: Path, gguf: str, *, clerk: str = "test-clerk",
                     servers: dict, refs: list[str]) -> str:
    m = versions.load(ROOT / "rubberbandbox/serve/manifest.json")
    ident = f"bundled:{clerk}"
    m["clerks"] = {ident: {"version": "0.1.0", "bundled": True,
                           "fingerprint": versions.clerk_fingerprint(ident, gguf)}}
    m = versions.stamp(m, {n: (p.schema, p.guide) for n, p in PACKS.items()})
    m["servers"] = servers
    pv = f"messaging@{m['packs']['messaging']['version']}"
    m["measured"] = [{"door": m["door"]["version"], "pack": pv, "clerk": f"{ident}@0.1.0",
                      "role": "test", "harness": "test", "server": r} for r in refs]
    path.write_text(json.dumps(m))
    return str(path)


def failed_reason(home: Path) -> list:
    log = Log(str(home / "state" / "state.db"),
              load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
    try:
        return [e.data["reason"] for e in log.loaded if e.kind == "clerk.server.failed"]
    finally:
        log.close()


def pf_markers(bindir: Path) -> list[int]:
    """Non-zombie PIDs whose cmdline mentions the path-free server dir."""
    marker = os.path.realpath(bindir).encode()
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


def check_kw(mpath: str, gguf: str, clerk: str = "test-clerk") -> dict:
    m = json.loads(Path(mpath).read_text())
    ident = f"bundled:{clerk}"
    return dict(door_fp=versions.door_fingerprint(), pack="messaging",
                pack_fp=versions.pack_fingerprint(PACKS["messaging"].schema,
                                                  PACKS["messaging"].guide),
                clerk_id=ident, clerk_fp=versions.clerk_fingerprint(ident, gguf))


# ---------------- path-free happy path ----------------

def test_path_free_happy_path_is_blessed(home, monkeypatch):
    gguf = gguf_file(home)
    cwd_log = str(home / "version-cwd.log")
    bindir, pin = make_pf_tree(home, "pf", cwd_log=cwd_log)
    binary = str(bindir / "llama-server")
    mpath = make_ms_manifest(home / "m.json", gguf, servers={PF_REF: pin}, refs=[PF_REF])
    monkeypatch.chdir(home / "docs")  # neither check may depend on the caller's cwd
    seen: dict = {}
    real_check = versions.check

    def spy(manifest, **kw):
        seen.update(kw)
        return real_check(manifest, **kw)

    monkeypatch.setattr(versions, "check", spy)
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    try:
        assert core._clerk_server is not None and core._clerk_server.url is not None
        out = core.door.extract(grant_and_doc(core, home), "messaging")
        assert out["status"] == "ok"
        assert out["combination"]["measured"] is True
        assert out["combination"]["reason"] == "measured"
        assert seen["server"]["ref"] == PF_REF  # the live pin names the chosen build
        pid = core._clerk_server.pid
        assert os.readlink(f"/proc/{pid}/cwd") == os.path.realpath(core.cfg.state_dir)
        assert Path(cwd_log).read_text().splitlines() == [os.path.realpath(bindir)]
    finally:
        core.stop()
    assert live_markers(home) == [] and pf_markers(bindir) == []


# ---------------- path-free refusals ----------------

def test_path_free_extra_file_refused(home):
    gguf = gguf_file(home)
    bindir, pin = make_pf_tree(home, "pf")
    (bindir / "libggml-cuda-probe.so").write_bytes(b"unpinned backend library")
    mpath = make_ms_manifest(home / "m.json", gguf, servers={PF_REF: pin}, refs=[PF_REF])
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=str(bindir / "llama-server"),
                         name="test-clerk"))
    assert failed_reason(home) == ["server directory holds files the pin does not name"]
    assert live_markers(home) == [] and pf_markers(bindir) == []


def test_path_free_group_writable_refused(home):
    gguf = gguf_file(home)
    bindir, pin = make_pf_tree(home, "pf")
    os.chmod(bindir / "libggml-cpu-haswell.so", 0o664)
    mpath = make_ms_manifest(home / "m.json", gguf, servers={PF_REF: pin}, refs=[PF_REF])
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=str(bindir / "llama-server"),
                         name="test-clerk"))
    assert failed_reason(home) == ["server files are writable by others"]
    assert live_markers(home) == [] and pf_markers(bindir) == []


def test_path_free_symlink_outside_refused(home):
    gguf = gguf_file(home)
    outside = home / "outside"
    outside.mkdir(mode=0o700)
    (outside / "libggml-cpu-haswell.so").write_bytes(LIB_GGML)
    libs = dict(PF_LIBS, **{"libggml-cpu-haswell.so":
                            ("link", str(outside / "libggml-cpu-haswell.so"))})
    bindir, pin = make_pf_tree(home, "pf", libs=libs)
    mpath = make_ms_manifest(home / "m.json", gguf, servers={PF_REF: pin}, refs=[PF_REF])
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=str(bindir / "llama-server"),
                         name="test-clerk"))
    assert failed_reason(home) == ["server files do not match the measured hashes"]
    assert live_markers(home) == [] and pf_markers(bindir) == []


def test_no_candidate_verifies_reports_the_first_reason(home):
    gguf = gguf_file(home)
    bindir, pin = make_pf_tree(home, "pf")
    pin = dict(pin, build=99999)  # hashes hold, the build check fails
    store_pin = {"version": "0.9.0", "build": 12110, "commit": "cd959ba",
                 "store_path": "/nix/store/fake-no-such-store-path",
                 "files": {"llama-server": "sha256:" + "0" * 64}, "args": list(PIN_ARGS)}
    mpath = make_ms_manifest(home / "m.json", gguf,
                             servers={STORE_REF: store_pin, PF_REF: pin},
                             refs=[STORE_REF, PF_REF])
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(bundled_cfg(home, mpath, gguf, server=str(bindir / "llama-server"),
                         name="test-clerk"))
    assert failed_reason(home) == ["server binary is not the measured store path"]
    assert live_markers(home) == [] and pf_markers(bindir) == []


# ---------------- several measured builds for one clerk ----------------

def test_second_candidate_chosen_and_check_selects_by_ref(home, monkeypatch):
    gguf = gguf_file(home)
    bindir, pf_pin = make_pf_tree(home, "pf")
    binary = str(bindir / "llama-server")
    store_pin = {"version": "0.9.0", "build": 12110, "commit": "cd959ba",
                 "store_path": "/nix/store/fake-no-such-store-path",
                 "files": {"llama-server": "sha256:" + "0" * 64}, "args": list(ALT_ARGS)}
    mpath = make_ms_manifest(home / "m.json", gguf,
                             servers={STORE_REF: store_pin, PF_REF: pf_pin},
                             refs=[STORE_REF, PF_REF])
    seen: dict = {}
    real_check = versions.check

    def spy(manifest, **kw):
        seen.update(kw)
        return real_check(manifest, **kw)

    monkeypatch.setattr(versions, "check", spy)
    core = Core(bundled_cfg(home, mpath, gguf, server=binary, name="test-clerk"))
    try:
        assert core._clerk_server is not None and core._clerk_server.url is not None
        out = core.door.extract(grant_and_doc(core, home), "messaging")
        assert out["status"] == "ok"
        assert (out["combination"]["measured"], out["combination"]["reason"]) == (True, "measured")
        assert seen["server"]["ref"] == PF_REF
    finally:
        core.stop()
    assert live_markers(home) == [] and pf_markers(bindir) == []

    kw = check_kw(mpath, gguf)
    m = json.loads(Path(mpath).read_text())
    live = {"build": 12110, "commit": "cd959bae9", "args": list(PIN_ARGS)}
    assert versions.check(m, **kw, server=dict(live, ref=PF_REF)).reason == "measured"
    # The same bits against the first entry's pin: its args differ, so it is not blessed.
    assert versions.check(m, **kw, server=dict(live, ref=STORE_REF,
                                              commit="cd959ba")).reason == \
        "server arguments do not match the measured arguments"
    # The triple is measured, but no entry names this ref.
    assert versions.check(m, **kw, server=dict(live, ref="llama.cpp@nope")).reason == \
        "server build does not match the measured build"


# ---------------- the static check, without the core ----------------

def test_verify_binary_path_free_reasons(home):
    bindir, pin = make_pf_tree(home, "pf")
    binary = str(bindir / "llama-server")
    assert verify_binary(binary, pin) is None
    other = bindir / "other"
    other.write_text("#!/bin/sh\nexit 1\n")
    os.chmod(other, 0o755)
    assert verify_binary(str(other), pin) == "server binary is not hashed in the pin"
    other.unlink()
    assert verify_binary(binary, dict(pin, files={})) == "server pin has no file hashes"
    assert verify_binary(binary, dict(pin, build=99999)) == \
        "server build does not match the measured build"


def test_version_runs_in_the_binary_dir(home, monkeypatch):
    cwd_log = str(home / "version-cwd.log")
    bindir, pin = make_pf_tree(home, "pf", cwd_log=cwd_log)
    monkeypatch.chdir(home)
    assert verify_binary(str(bindir / "llama-server"), pin) is None
    assert Path(cwd_log).read_text().splitlines() == [os.path.realpath(bindir)]
    deadline = time.monotonic() + 10
    while pf_markers(bindir) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert pf_markers(bindir) == []
