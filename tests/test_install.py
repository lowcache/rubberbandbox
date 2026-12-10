"""Tests for `rbb clerk install` and user bundle merging (all offline, using local fixtures)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import stat
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from rubberbandbox.serve import __main__ as rbb_main
from rubberbandbox.serve import install as install_mod
from rubberbandbox.serve import llamaserver
from rubberbandbox.serve.install import _HttpsOnlyRedirectHandler, default_fetch, install

ROOT = Path(__file__).resolve().parent.parent
SERVER_REF = "llama.cpp@b12110-ubuntu-x64-haswell"
CLERK_ID = "bundled:qwen3.5-2b-clerk-q4_k_m"
GGUF_NAME = "clerk-2b-Q4_K_M.gguf"


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_fixture(
    tmp_path: Path,
    *,
    server_script: bytes = b'#!/bin/sh\necho "version: 0.9.0-dev (build 12110, commit cd959bae9)"\n',
    lib_bytes: bytes = b"fake-libllama-bits",
    gguf_bytes: bytes = b"fake-clerk-gguf-weights",
    extra_members: list[tuple[str, bytes | tuple[bytes, str]]] | None = None,
    link_override: tuple[bytes, str, bytes] | None = None,
) -> dict:
    """Create a local tar.gz, gguf and manifest matching them (zero network)."""
    src_dir = tmp_path / "fixtures"
    src_dir.mkdir(exist_ok=True)

    tar_path = src_dir / "llama.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for rel, content in [("llama-server", server_script), ("libllama.so.0.9.0", lib_bytes)]:
            ti = tarfile.TarInfo(f"llama-b12110/{rel}")
            ti.size = len(content)
            ti.mode = 0o755 if rel == "llama-server" else 0o644
            tf.addfile(ti, io.BytesIO(content))

        sym = tarfile.TarInfo("llama-b12110/libllama.so.0")
        if link_override is None:
            sym.type = tarfile.SYMTYPE
            sym.linkname = "libllama.so.0.9.0"
            sym_resolved = lib_bytes
        else:
            sym.type, sym.linkname, sym_resolved = link_override
        tf.addfile(sym)

        unpinned = b"unpinned-extra-member"
        ex = tarfile.TarInfo("llama-b12110/extra.txt")
        ex.size = len(unpinned)
        tf.addfile(ex, io.BytesIO(unpinned))

        for name, spec in extra_members or []:
            if isinstance(spec, tuple):
                typ, link = spec
                ti = tarfile.TarInfo(name)
                ti.type = typ
                ti.linkname = link
                tf.addfile(ti)
            else:
                ti = tarfile.TarInfo(name)
                ti.size = len(spec)
                tf.addfile(ti, io.BytesIO(spec))

    tar_bytes = tar_path.read_bytes()
    gguf_path = src_dir / GGUF_NAME
    gguf_path.write_bytes(gguf_bytes)

    manifest = json.loads((ROOT / "rubberbandbox/serve/manifest.json").read_text())
    manifest["clerks"][CLERK_ID]["fingerprint"] = "sha256:" + _sha_bytes(gguf_bytes)
    srv = manifest["servers"][SERVER_REF]
    srv["source"]["sha256"] = _sha_bytes(tar_bytes)
    srv["source"]["size"] = len(tar_bytes)
    srv["files"] = {
        "llama-server": "sha256:" + _sha_bytes(server_script),
        "libllama.so.0.9.0": "sha256:" + _sha_bytes(lib_bytes),
        "libllama.so.0": "sha256:" + _sha_bytes(sym_resolved),
    }

    mpath = src_dir / "manifest.json"
    mpath.write_text(json.dumps(manifest))

    urls_seen: list[str] = []

    def fetch(url: str, dest: Path) -> None:
        urls_seen.append(url)
        if url == srv["source"]["url"]:
            Path(dest).write_bytes(tar_bytes)
        elif url.endswith("/" + GGUF_NAME):
            Path(dest).write_bytes(gguf_bytes)
        else:
            raise AssertionError(f"unexpected URL {url}")

    return {
        "manifest_path": mpath,
        "manifest": manifest,
        "tar_path": tar_path,
        "gguf_path": gguf_path,
        "fetch": fetch,
        "urls": urls_seen,
    }


def test_happy_path_and_bundle_merge(tmp_path, monkeypatch, capsys):
    fix = _build_fixture(tmp_path)
    xdg = tmp_path / "xdg"
    data_dir = xdg / "rubberbandbox"
    data_dir.mkdir(parents=True)
    # Pre-existing user gguf entry must be preserved across bundle.json writes.
    (data_dir / "bundle.json").write_text(json.dumps({
        "llama_server": "/old/llama-server",
        "gguf": {"bundled:other": "/old/other.gguf"},
    }))

    rc = install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"])
    assert rc == 0

    out = capsys.readouterr().out
    assert "core.toml" in out and "not needed" in out.lower()
    assert len(fix["urls"]) == 2
    assert f"clerk-0.1.0/{GGUF_NAME}" in fix["urls"][1]

    srv_dir = data_dir / SERVER_REF
    assert sorted(p.name for p in srv_dir.iterdir()) == [
        "libllama.so.0",
        "libllama.so.0.9.0",
        "llama-server",
    ]
    assert not (srv_dir / "extra.txt").exists()
    assert (srv_dir / "libllama.so.0").is_symlink()
    assert os.readlink(srv_dir / "libllama.so.0") == "libllama.so.0.9.0"

    assert stat.S_IMODE(srv_dir.stat().st_mode) == 0o755
    assert stat.S_IMODE((srv_dir / "llama-server").stat().st_mode) == 0o755
    assert stat.S_IMODE((srv_dir / "libllama.so.0.9.0").stat().st_mode) == 0o644

    installed_gguf = data_dir / "gguf" / GGUF_NAME
    assert installed_gguf.read_bytes() == b"fake-clerk-gguf-weights"

    bundle = json.loads((data_dir / "bundle.json").read_text())
    assert bundle == {
        "llama_server": str(srv_dir / "llama-server"),
        "gguf": {
            "bundled:other": "/old/other.gguf",
            CLERK_ID: str(installed_gguf),
        },
    }

    # Package bundle is empty -> load_bundle() picks user values.
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    assert llamaserver.load_bundle() == bundle

    # Explicit path ignores user bundle.
    explicit = tmp_path / "explicit.json"
    explicit.write_text(json.dumps({"llama_server": "/explicit/srv", "gguf": {}}))
    assert llamaserver.load_bundle(explicit) == {"llama_server": "/explicit/srv", "gguf": {}}

    # Package bundle non-null value wins over user value and overlays gguf keys.
    fake_pkg = tmp_path / "pkg"
    fake_pkg.mkdir()
    (fake_pkg / "bundle.json").write_text(json.dumps({
        "llama_server": "/nix/store/x/bin/llama-server",
        "gguf": {CLERK_ID: "/nix/store/x/model.gguf"},
    }))
    monkeypatch.setattr(llamaserver, "__file__", str(fake_pkg / "llamaserver.py"))
    assert llamaserver.load_bundle() == {
        "llama_server": "/nix/store/x/bin/llama-server",
        "gguf": {
            "bundled:other": "/old/other.gguf",
            CLERK_ID: "/nix/store/x/model.gguf",
        },
    }


def test_load_bundle_defaults_to_home_local_share(tmp_path, monkeypatch):
    home = tmp_path / "home"
    user_dir = home / ".local" / "share" / "rubberbandbox"
    user_dir.mkdir(parents=True)
    (user_dir / "bundle.json").write_text(json.dumps({"llama_server": "/u/srv", "gguf": {"k": "/u/g"}}))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    assert llamaserver.load_bundle() == {"llama_server": "/u/srv", "gguf": {"k": "/u/g"}}


def test_load_bundle_handles_missing_and_malformed_user_bundle(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    user_dir = xdg / "rubberbandbox"
    user_dir.mkdir(parents=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))

    assert llamaserver.load_bundle() == {"llama_server": None, "gguf": {}}

    (user_dir / "bundle.json").write_text("{not-json")
    assert llamaserver.load_bundle() == {"llama_server": None, "gguf": {}}

    (user_dir / "bundle.json").write_text("[]")
    assert llamaserver.load_bundle() == {"llama_server": None, "gguf": {}}

    (user_dir / "bundle.json").write_bytes(b"\xff\xfe")
    assert llamaserver.load_bundle() == {"llama_server": None, "gguf": {}}


def test_tarball_hash_mismatch_installs_nothing(tmp_path):
    fix = _build_fixture(tmp_path)
    m = fix["manifest"]
    # Keep size matching so only the sha256 check rejects it.
    m["servers"][SERVER_REF]["source"]["sha256"] = "0" * 64
    fix["manifest_path"].write_text(json.dumps(m))

    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert not (data_dir / SERVER_REF).exists()
    assert not (data_dir / "gguf").exists()
    assert not (data_dir / "bundle.json").exists()
    assert list(data_dir.iterdir()) == []


def test_tarball_size_mismatch_installs_nothing(tmp_path):
    fix = _build_fixture(tmp_path)
    m = fix["manifest"]
    m["servers"][SERVER_REF]["source"]["size"] += 1
    fix["manifest_path"].write_text(json.dumps(m))

    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert list(data_dir.iterdir()) == []


def test_gguf_hash_mismatch_installs_nothing(tmp_path):
    fix = _build_fixture(tmp_path)
    m = fix["manifest"]
    m["clerks"][CLERK_ID]["fingerprint"] = "sha256:" + "0" * 64
    fix["manifest_path"].write_text(json.dumps(m))

    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert not (data_dir / SERVER_REF).exists()
    assert not (data_dir / "gguf").exists()
    assert not (data_dir / "bundle.json").exists()
    assert list(data_dir.iterdir()) == []


@pytest.mark.parametrize("bad_name", ["../escaped.txt", "/abs/escaped.txt", "llama-b12110/../../escaped.txt"])
def test_tarball_traversal_or_absolute_member_refused(tmp_path, bad_name):
    fix = _build_fixture(tmp_path, extra_members=[(bad_name, b"pwned")])
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert not (tmp_path / "escaped.txt").exists()
    assert not (data_dir / SERVER_REF).exists()


def test_tarball_data_filter_blocks_unsafe_external_link(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"host-secret-file")

    # Pinned member is a hardlink to an external path with matching sha256:
    # only tarfile filter="data" catches this before extraction creates the link.
    fix = _build_fixture(
        tmp_path,
        link_override=(tarfile.LNKTYPE, str(outside), b"host-secret-file"),
    )
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert not (data_dir / SERVER_REF).exists()


@pytest.mark.parametrize("link_target", ["../outside.txt", "../../outside.txt", "/etc/passwd"])
def test_tarball_escaping_symlink_refused(tmp_path, link_target):
    fix = _build_fixture(
        tmp_path,
        link_override=(tarfile.SYMTYPE, link_target, b"anything"),
    )
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert not (data_dir / SERVER_REF).exists()


def test_existing_valid_install_is_idempotent(tmp_path):
    fix = _build_fixture(tmp_path)
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 0

    def fail_if_called(url: str, dest: Path) -> None:
        raise AssertionError(f"should not download on valid existing install: {url}")

    assert install(data_dir, fetch=fail_if_called, manifest_path=fix["manifest_path"]) == 0


def test_existing_tampered_server_refused_and_untouched(tmp_path, capsys):
    fix = _build_fixture(tmp_path)
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 0

    tampered = data_dir / SERVER_REF / "libllama.so.0.9.0"
    tampered.write_bytes(b"tampered-bits")
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert tampered.read_bytes() == b"tampered-bits"
    assert "remove" in capsys.readouterr().err.lower()


def test_existing_tampered_gguf_refused_and_untouched(tmp_path, capsys):
    fix = _build_fixture(tmp_path)
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 0

    tampered = data_dir / "gguf" / GGUF_NAME
    tampered.write_bytes(b"tampered-gguf")
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    assert tampered.read_bytes() == b"tampered-gguf"
    assert "remove" in capsys.readouterr().err.lower()


@pytest.mark.parametrize("machine", ["aarch64", "armv7l"])
def test_non_x86_64_refused_with_exit_2(tmp_path, monkeypatch, machine, capsys):
    monkeypatch.setattr(platform, "machine", lambda: machine)
    assert install(tmp_path / "data") == 2
    assert capsys.readouterr().err.strip()


def test_non_linux_or_missing_data_filter_refused_with_exit_2(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    assert install(tmp_path / "data") == 2
    monkeypatch.undo()
    monkeypatch.delattr(tarfile, "data_filter")
    assert install(tmp_path / "data") == 2


def test_smoke_test_build_mismatch_leaves_files_and_returns_1(tmp_path, capsys):
    bad_srv = (
        b"#!/bin/sh\n"
        b'echo "version: 0.9.0-dev (build 99999, commit cd959bae9)"\n'
        b'echo "err1" >&2\necho "err2" >&2\necho "err3" >&2\n'
        b'echo "err4" >&2\necho "err5" >&2\necho "err6" >&2\n'
    )
    fix = _build_fixture(tmp_path, server_script=bad_srv)
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=fix["manifest_path"]) == 1
    err = capsys.readouterr().err
    for req in ("Linux x86_64", "AVX2", "glibc >= 2.34", "GLIBCXX_3.4.30", "libssl3", "libgomp1"):
        assert req in err
    assert "err5" in err and "err6" not in err
    assert (data_dir / SERVER_REF / "llama-server").exists()
    assert (data_dir / "gguf" / GGUF_NAME).exists()
    assert not (data_dir / "bundle.json").exists()


def test_cli_clerk_install_dispatch(tmp_path, monkeypatch):
    seen: list[object] = []
    monkeypatch.setattr(install_mod, "install",
                        lambda *, data_dir=None, clerk=None: seen.append((data_dir, clerk)) or 0)

    assert rbb_main.main(["clerk", "install"]) == 0
    assert rbb_main.main(["clerk", "install", "--data-dir", str(tmp_path)]) == 0
    assert rbb_main.main(["clerk", "install", f"--data-dir={tmp_path}"]) == 0
    assert rbb_main.main(["clerk", "install", "--clerk", "c4"]) == 0
    assert rbb_main.main(["clerk", "install", "--clerk=c4", "--data-dir", str(tmp_path)]) == 0
    assert seen == [(None, None), (str(tmp_path), None), (str(tmp_path), None), (None, "c4"), (str(tmp_path), "c4")]
    assert rbb_main.main(["clerk", "install", "--clerk"]) == 2
    assert rbb_main.main(["clerk", "install", "--clerk", "a", "--clerk", "b"]) == 2
    assert rbb_main.main(["clerk", "install", "--data-dir", "--clerk"]) == 2

    assert rbb_main.main(["clerk", "--help"]) == 0
    assert rbb_main.main(["clerk", "install", "--help"]) == 0
    assert rbb_main.main(["clerk"]) == 2
    assert rbb_main.main(["clerk", "unknown"]) == 2
    assert rbb_main.main(["clerk", "install", "--data-dir"]) == 2
    assert rbb_main.main(["clerk", "install", "--config", "/etc/rbb.toml"]) == 2


def test_default_fetch_refuses_non_https_without_network(tmp_path):
    with pytest.raises(ValueError, match="non-https"):
        default_fetch("http://example.com/llama.tar.gz", tmp_path / "out")

    req = urllib.request.Request("https://example.com/llama.tar.gz")
    with pytest.raises(urllib.error.HTTPError, match="non-https"):
        _HttpsOnlyRedirectHandler().redirect_request(
            req, None, 302, "Found", {}, "http://example.com/evil"
        )


def test_manifest_requires_exactly_one_shipping_and_one_source_server(tmp_path):
    fix = _build_fixture(tmp_path)
    base = fix["manifest"]

    no_ship = json.loads(json.dumps(base))
    for e in no_ship["measured"]:
        e.pop("role", None)
    p = tmp_path / "m_noship.json"
    p.write_text(json.dumps(no_ship))
    assert install(tmp_path / "d1", fetch=fix["fetch"], manifest_path=p) == 2

    two_ship = json.loads(json.dumps(base))
    two_ship["measured"][0]["role"] = "shipping"
    p2 = tmp_path / "m_twoship.json"
    p2.write_text(json.dumps(two_ship))
    assert install(tmp_path / "d2", fetch=fix["fetch"], manifest_path=p2) == 2

    no_src = json.loads(json.dumps(base))
    no_src["servers"][SERVER_REF].pop("source")
    p3 = tmp_path / "m_nosrc.json"
    p3.write_text(json.dumps(no_src))
    assert install(tmp_path / "d3", fetch=fix["fetch"], manifest_path=p3) == 2

    two_src = json.loads(json.dumps(base))
    two_src["servers"]["extra"] = json.loads(json.dumps(two_src["servers"][SERVER_REF]))
    p4 = tmp_path / "m_twosrc.json"
    p4.write_text(json.dumps(two_src))
    assert install(tmp_path / "d4", fetch=fix["fetch"], manifest_path=p4) == 2


CLERK_4B = "bundled:qwen3.5-4b-clerk-q4_k_m"
GGUF_4B = "clerk-4b-Q4_K_M.gguf"


def _with_4b(fix: dict, tmp_path: Path, *, door: str | None = None, server: str = SERVER_REF) -> tuple[Path, object]:
    """The fixture manifest plus a 4B measured entry (current door unless `door`), and a fetch serving the 4B GGUF."""
    m = json.loads(json.dumps(fix["manifest"]))
    m["measured"] = [e for e in m["measured"] if not e["clerk"].startswith(CLERK_4B + "@")]
    gguf = b"fake-4b-weights"
    m["clerks"][CLERK_4B]["fingerprint"] = "sha256:" + _sha_bytes(gguf)
    entry = json.loads(json.dumps(next(e for e in m["measured"] if e["role"] == "shipping"
                                       and e["server"] == SERVER_REF and e["door"] == m["door"]["version"])))
    entry.update(clerk=CLERK_4B + "@0.1.0", role="measured option", server=server, door=door or m["door"]["version"])
    m["measured"].append(entry)
    p = tmp_path / "m_4b.json"
    p.write_text(json.dumps(m))

    def fetch(url: str, dest: Path) -> None:
        if url.endswith("/" + GGUF_4B):
            fix["urls"].append(url)
            Path(dest).write_bytes(gguf)
        else:
            fix["fetch"](url, dest)
    return p, fetch


def test_named_measured_clerk_installs_beside_the_shipping_one(tmp_path, capsys):
    fix = _build_fixture(tmp_path)
    mpath, fetch = _with_4b(fix, tmp_path)
    data_dir = tmp_path / "data"
    assert install(data_dir, fetch=fix["fetch"], manifest_path=mpath) == 0
    assert install(data_dir, fetch=fetch, manifest_path=mpath, clerk="qwen3.5-4b-clerk-q4_k_m") == 0
    assert fix["urls"][-1].endswith(f"/clerk-0.1.0/{GGUF_4B}")
    assert (data_dir / "gguf" / GGUF_4B).read_bytes() == b"fake-4b-weights"
    bundle = json.loads((data_dir / "bundle.json").read_text())
    assert set(bundle["gguf"]) == {CLERK_ID, CLERK_4B}
    assert 'name = "qwen3.5-4b-clerk-q4_k_m"' in capsys.readouterr().out
    # The prefixed id is accepted too; already installed and verified, so nothing is fetched.
    n = len(fix["urls"])
    assert install(data_dir, fetch=fetch, manifest_path=mpath, clerk=CLERK_4B) == 0
    assert len(fix["urls"]) == n


@pytest.mark.parametrize("variant", ["no_entry", "old_door", "other_server", "not_bundled", "unknown"])
def test_named_clerk_without_a_current_measurement_is_refused(tmp_path, capsys, variant):
    fix = _build_fixture(tmp_path)
    name = "qwen3.5-4b-clerk-q4_k_m"
    if variant == "no_entry":  # no measured entry for the 4B at all
        m = json.loads(json.dumps(fix["manifest"]))
        m["measured"] = [e for e in m["measured"] if not e["clerk"].startswith(CLERK_4B + "@")]
        mpath, fetch = tmp_path / "m_no4b.json", fix["fetch"]
        mpath.write_text(json.dumps(m))
    elif variant == "old_door":
        mpath, fetch = _with_4b(fix, tmp_path, door="0.0.9")
    elif variant == "other_server":
        mpath, fetch = _with_4b(fix, tmp_path, server="llama.cpp@b12110")
    elif variant == "not_bundled":
        mpath, fetch, name = fix["manifest_path"], fix["fetch"], "stub:keyword"
    else:
        mpath, fetch, name = fix["manifest_path"], fix["fetch"], "no-such-clerk"
    assert install(tmp_path / "data", fetch=fetch, manifest_path=mpath, clerk=name) == 2
    assert fix["urls"] == []
    assert not (tmp_path / "data").exists()
    err = capsys.readouterr().err
    assert ("no measured entry" in err) if variant in ("no_entry", "old_door", "other_server") else ("not found" in err)


def test_shipping_clerk_without_a_measurement_for_this_door_is_refused(tmp_path):
    fix = _build_fixture(tmp_path)
    m = json.loads(json.dumps(fix["manifest"]))
    m["door"]["version"] = "9.9.9"
    p = tmp_path / "m_door.json"
    p.write_text(json.dumps(m))
    assert install(tmp_path / "data", fetch=fix["fetch"], manifest_path=p) == 2
    assert fix["urls"] == []
