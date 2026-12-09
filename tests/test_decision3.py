"""Decision 3: `allow_unmeasured` no longer admits fingerprint mismatches.

A mismatch (door/pack/clerk fingerprint that does not match its declared version) runs only
with `allow_mismatched = true`. A merely unmeasured combination runs only with
`allow_unmeasured = true`. Neither flag implies the other.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

sqlcipher3 = pytest.importorskip("sqlcipher3")

from rubberbandbox.serve import versions  # noqa: E402
from rubberbandbox.serve.core import ConfigError, Core, load_config  # noqa: E402
from rubberbandbox.serve.state import init_key, load_key, Log  # noqa: E402

from test_serve import blessed_manifest, cfg_for, doc, open_log  # noqa: E402
from test_serve_bundled import (bundled_cfg, gguf_file, live_markers,  # noqa: E402
                                make_manifest)


@pytest.fixture
def home():
    base = tempfile.mkdtemp(prefix="rbbd3", dir=os.environ.get("TMPDIR") or "/tmp")
    os.chmod(base, 0o700)
    for d in ("state", "key", "run", "docs", "srv"):
        os.mkdir(os.path.join(base, d), 0o700)
    init_key(os.path.join(base, "key", "k"))
    yield Path(base)
    shutil.rmtree(base, ignore_errors=True)


def tampered_door_manifest(home: Path) -> str:
    path = home / "m.json"
    blessed_manifest(path)
    m = json.loads(path.read_text())
    m["door"]["fingerprint"] = "sha256:" + "0" * 64  # the door code no longer matches 0.1.0
    path.write_text(json.dumps(m))
    return str(path)


def test_mismatch_reasons_are_exactly_the_six_integrity_failures():
    assert versions.MISMATCH_REASONS == frozenset({
        "door engine does not match its declared version",
        "door engine unstamped",
        "schema pack does not match its declared version",
        "schema pack not in manifest",
        "clerk does not match its declared version",
        "clerk not in manifest",
    })
    assert versions.Declaration(False, "combination not measured", "d", "p", "c").mismatch is False
    assert versions.Declaration(False, "door engine unstamped", "d", "p", "c").mismatch is True
    assert versions.Declaration(True, "measured", "d", "p", "c").mismatch is False
    d = versions.Declaration(False, "door engine unstamped", "d", "p", "c", "beta")
    assert set(d.as_json()) == {"measured", "reason", "door", "pack", "clerk", "clerk_stage"}


def test_door_mismatch_refuses_under_allow_unmeasured_only(home):
    mpath = tampered_door_manifest(home)
    cfg = cfg_for(home, allow_unmeasured=True, allow_mismatched=False, manifest=mpath)
    with pytest.raises(versions.UnblessedError, match="door engine does not match"):
        Core(cfg)
    log = open_log(home)
    try:
        refused = [e for e in log.loaded if e.kind == "core.refused"]
    finally:
        log.close()
    assert len(refused) == 1
    assert refused[0].data["reason"] == "fingerprint mismatch"
    assert refused[0].data["packs"] == {"messaging": "door engine does not match its declared version"}


def test_door_mismatch_runs_under_allow_mismatched(home):
    mpath = tampered_door_manifest(home)
    cfg = cfg_for(home, allow_unmeasured=False, allow_mismatched=True, manifest=mpath)
    core = Core(cfg)
    try:
        d = core.declarations["messaging"]
        assert (d.blessed, d.mismatch) == (False, True)
        assert d.reason == "door engine does not match its declared version"
        core.policy.mint(["extract"], [str(home / "docs")], 3600)
        out = core.door.extract("file:" + doc(home, "a.txt", "price?"), "messaging")
        assert out["status"] == "ok"
        assert out["combination"]["reason"] == "door engine does not match its declared version"
    finally:
        core.stop()


def test_pack_mismatch_runs_under_allow_mismatched(home):
    path = home / "m.json"
    blessed_manifest(path)
    m = json.loads(path.read_text())
    m["packs"]["messaging"]["fingerprint"] = "sha256:" + "1" * 64
    path.write_text(json.dumps(m))
    core = Core(cfg_for(home, allow_unmeasured=False, allow_mismatched=True, manifest=str(path)))
    try:
        d = core.declarations["messaging"]
        assert (d.blessed, d.mismatch) == (False, True)
        assert d.reason == "schema pack does not match its declared version"
    finally:
        core.stop()


def test_triage_refuses_under_allow_mismatched_only(home):
    mpath = blessed_manifest(home / "m.json")  # triage stamped but never measured
    cfg = cfg_for(home, packs=("triage",), allow_unmeasured=False, allow_mismatched=True,
                  manifest=mpath)
    with pytest.raises(versions.UnblessedError, match="combination not measured"):
        Core(cfg)
    log = open_log(home)
    try:
        refused = [e for e in log.loaded if e.kind == "core.refused"]
    finally:
        log.close()
    assert refused and refused[-1].data["reason"] == "unblessed combination"


def test_triage_runs_under_allow_unmeasured(home):
    mpath = blessed_manifest(home / "m.json")
    core = Core(cfg_for(home, packs=("triage",), allow_unmeasured=True, allow_mismatched=False,
                        manifest=mpath))
    try:
        d = core.declarations["triage"]
        assert (d.blessed, d.mismatch) == (False, False)
        assert d.reason == "combination not measured"
        core.policy.mint(["extract"], [str(home / "docs")], 3600)
        out = core.door.extract("file:" + doc(home, "a.txt", "x"), "triage")
        assert out["status"] == "ok"
    finally:
        core.stop()


def test_llamacpp_kind_does_not_mask_a_door_mismatch(home):
    from rubberbandbox.packs.messaging import KeywordClerk

    gguf = home / "w.gguf"
    gguf.write_bytes(b"weights")
    path = Path(blessed_manifest(home / "m.json"))
    m = json.loads(path.read_text())
    m["door"]["fingerprint"] = "sha256:" + "0" * 64
    m["clerks"]["bundled:x"] = {"version": "0",
                                "fingerprint": versions.clerk_fingerprint("bundled:x", str(gguf))}
    path.write_text(json.dumps(m))
    core = Core(cfg_for(home, manifest=str(path),
                        clerk={"kind": "llamacpp", "name": "x", "gguf": str(gguf)},
                        allow_unmeasured=True, allow_mismatched=True),
                clerks={"messaging": (KeywordClerk(), "bundled:x", str(gguf))})
    try:
        d = core.declarations["messaging"]
        assert (d.blessed, d.mismatch) == (False, True)
        assert d.reason == "door engine does not match its declared version"
    finally:
        core.stop()


def test_pinned_clerk_with_wrong_server_binary_refuses_despite_both_flags(home):
    gguf = gguf_file(home)
    mpath = make_manifest(home / "m.json", gguf, home)
    cfg = dataclasses.replace(bundled_cfg(home, mpath, gguf, server="/bin/echo", name="test-clerk",
                                          allow=True),
                              allow_mismatched=True)
    with pytest.raises(versions.UnblessedError, match="bundled clerk server refused"):
        Core(cfg)
    log = Log(str(home / "state" / "state.db"),
              load_key(f"file:{home / 'key' / 'k'}", str(home / "state")))
    try:
        failed = [e.data["reason"] for e in log.loaded if e.kind == "clerk.server.failed"]
    finally:
        log.close()
    assert failed == ["server binary is not the measured store path"]
    assert live_markers(home) == []


def test_load_config_accepts_allow_mismatched(home):
    p = home / "c.toml"
    p.write_text(f'''state_dir = "{home / 'state'}"
key = "file:{home / 'key' / 'k'}"
socket = "{home / 'run' / 'a.sock'}"
admin_socket = "{home / 'run' / 'm.sock'}"
allow_unmeasured = true
allow_mismatched = true
''')
    assert load_config(str(p)).allow_mismatched is True
    assert load_config(str(p)).allow_unmeasured is True


def test_load_config_defaults_allow_mismatched_to_false(home):
    p = home / "c.toml"
    p.write_text(f'''state_dir = "{home / 'state'}"
key = "file:{home / 'key' / 'k'}"
socket = "{home / 'run' / 'a.sock'}"
admin_socket = "{home / 'run' / 'm.sock'}"
''')
    assert load_config(str(p)).allow_mismatched is False


def test_load_config_rejects_a_non_bool_allow_mismatched(home):
    p = home / "c.toml"
    p.write_text(f'''state_dir = "{home / 'state'}"
key = "file:{home / 'key' / 'k'}"
socket = "{home / 'run' / 'a.sock'}"
admin_socket = "{home / 'run' / 'm.sock'}"
allow_mismatched = 1
''')
    with pytest.raises(ConfigError, match="must be boolean"):
        load_config(str(p))


def test_load_config_allow_mismatched_runs_a_mismatch(home):
    mpath = tampered_door_manifest(home)
    p = home / "c.toml"
    p.write_text(f'''state_dir = "{home / 'state'}"
key = "file:{home / 'key' / 'k'}"
socket = "{home / 'run' / 'a.sock'}"
admin_socket = "{home / 'run' / 'm.sock'}"
manifest = "{mpath}"
allow_unmeasured = false
allow_mismatched = true
''')
    core = Core(load_config(str(p)))
    try:
        assert core.declarations["messaging"].reason == "door engine does not match its declared version"
    finally:
        core.stop()


# ---------------- set-level declaration: one statement for the mounted packs ----------------

@pytest.mark.parametrize("measured", [True, False])
def test_pack_set_reports_whether_every_mounted_pack_is_measured(home, measured):
    mpath = blessed_manifest(home / "m.json", measured=measured)
    core = Core(cfg_for(home, manifest=mpath))
    try:
        want = {"packs": ["messaging"], "all_measured": measured}
        assert core.handle("agent", "hello", {})["pack_set"] == want
        core.log.flush()
        starts = [e for e in core.log.read_events() if e.kind == "core.start"]
        assert starts[-1].data["pack_set"] == want
        # each extract keeps its own declaration
        assert core.declarations["messaging"].blessed is measured
    finally:
        core.stop()
