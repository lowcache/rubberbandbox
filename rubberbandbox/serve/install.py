"""Download, verify and install the bundled clerk's weights and pinned llama-server."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .llamaserver import BUNDLE_FILENAME

USER_AGENT = "rubberbandbox-installer"
DOWNLOAD_TIMEOUT = 60
HOST_REQUIREMENTS = "Linux x86_64 with AVX2, glibc >= 2.34, libstdc++ with GLIBCXX_3.4.30, libssl3, libgomp1"
_SMOKE_ERR = f"llama-server smoke test failed; host requires {HOST_REQUIREMENTS}"
_DEFAULT_MANIFEST = Path(__file__).with_name("manifest.json")


@dataclass(frozen=True)
class _InstallPlan:
    clerk_id: str
    gguf_name: str
    gguf_url: str
    gguf_sha256: str
    server_ref: str
    tar_url: str
    tar_sha256: str
    tar_size: int
    tar_prefix: str
    files: dict[str, str]
    build: int
    commit: str


def default_data_dir() -> Path:
    """Default per-user data directory ($XDG_DATA_HOME/rubberbandbox)."""
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "rubberbandbox"


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects away from HTTPS before following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, "refusing redirect to non-https URL", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_fetch(url: str, dest_path: str | Path) -> None:
    """Stream an HTTPS URL to dest_path, following HTTPS redirects only."""
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise ValueError(f"refusing non-https URL: {url}")
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with opener.open(req, timeout=DOWNLOAD_TIMEOUT) as resp:
        if urllib.parse.urlsplit(resp.geturl()).scheme.lower() != "https":
            raise ValueError(f"refusing non-https final URL: {resp.geturl()}")
        with open(dest_path, "wb") as out:
            while chunk := resp.read(1 << 20):
                out.write(chunk)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _is_safe_rel(name: object) -> bool:
    if not isinstance(name, str) or not name or name.startswith(("/", "\\")):
        return False
    return ".." not in name.replace("\\", "/").split("/")


def _load_plan(manifest_path: Path, clerk_name: str | None = None) -> _InstallPlan | None:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _err(f"failed to read manifest: {exc}")
        return None
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        _err("invalid manifest format")
        return None

    measured = manifest.get("measured")
    if not isinstance(measured, list):
        _err("manifest has no measured list")
        return None
    door = manifest.get("door")
    door_ver = door.get("version") if isinstance(door, dict) else None
    if not isinstance(door_ver, str) or not door_ver:
        _err("manifest has no door version")
        return None
    if clerk_name is None:
        shipping = [m for m in measured if isinstance(m, dict) and m.get("role") == "shipping"]
        if len({m.get("clerk") for m in shipping}) != 1:  # one entry per measured server, all for one clerk
            _err("manifest must name exactly one shipping clerk")
            return None
        clerk_spec = shipping[0].get("clerk")
        if not isinstance(clerk_spec, str) or not clerk_spec:
            _err("shipping entry has no clerk")
            return None
        clerk_id, sep, clerk_ver = clerk_spec.rpartition("@")
        if not sep:
            clerk_id, clerk_ver = clerk_spec, ""
    else:  # the name as written in core.toml's [clerk] name; the "bundled:" prefix is optional
        clerk_id = clerk_name if clerk_name.startswith("bundled:") else f"bundled:{clerk_name}"
        clerk_ver = ""

    clerks = manifest.get("clerks")
    clerk_entry = clerks.get(clerk_id) if isinstance(clerks, dict) else None
    if not isinstance(clerk_entry, dict):
        _err(f"bundled clerk {clerk_id!r} not found in manifest")
        return None
    version = clerk_entry.get("version")
    gguf_name = clerk_entry.get("gguf")
    gguf_fp = clerk_entry.get("fingerprint")
    if (not isinstance(version, str) or not version or (clerk_ver and clerk_ver != version)
            or not isinstance(gguf_name, str) or not gguf_name
            or Path(gguf_name).name != gguf_name or gguf_name in (".", "..")
            or not isinstance(gguf_fp, str) or not gguf_fp.startswith("sha256:")):
        _err(f"invalid shipping clerk entry for {clerk_id!r}")
        return None
    gguf_url = f"https://github.com/lowcache/rubberbandbox/releases/download/clerk-{version}/{gguf_name}"

    servers = manifest.get("servers")
    if not isinstance(servers, dict):
        _err("manifest has no servers table")
        return None
    sourced = [(ref, entry) for ref, entry in servers.items()
               if isinstance(entry, dict) and entry.get("source") is not None]
    if len(sourced) != 1:
        _err("manifest must have exactly one server entry with source")
        return None
    server_ref, srv = sourced[0]
    if not isinstance(server_ref, str) or not server_ref or "/" in server_ref or "\\" in server_ref or server_ref in (".", ".."):
        _err("invalid server reference in manifest")
        return None
    # Install only what the core would run measured: this clerk version, this door, this server build.
    want = f"{clerk_id}@{version}"
    if not any(isinstance(m, dict) and m.get("clerk") == want and m.get("door") == door_ver
               and m.get("server") == server_ref for m in measured):
        _err(f"clerk {want} has no measured entry for door {door_ver} on server {server_ref}; refusing to install it")
        return None

    source = srv["source"]
    files = srv.get("files")
    build = srv.get("build")
    commit = srv.get("commit")
    if not isinstance(source, dict) or not isinstance(files, dict) or not files or "llama-server" not in files:
        _err("invalid server source or file pin in manifest")
        return None
    tar_url = source.get("url")
    tar_sha = source.get("sha256")
    tar_size = source.get("size")
    raw_prefix = source.get("prefix", "")
    if (not isinstance(tar_url, str) or not tar_url
            or not isinstance(tar_sha, str) or not tar_sha
            or type(tar_size) is not int or tar_size < 0
            or not isinstance(raw_prefix, str)
            or type(build) is not int or not isinstance(commit, str) or not commit):
        _err("incomplete server source metadata in manifest")
        return None
    if raw_prefix and not _is_safe_rel(raw_prefix.rstrip("/")):
        _err("unsafe server archive prefix in manifest")
        return None
    tar_prefix = raw_prefix.rstrip("/") + "/" if raw_prefix else ""
    for k, v in files.items():
        if not _is_safe_rel(k) or not isinstance(v, str) or not v.startswith("sha256:"):
            _err("invalid file pin in manifest")
            return None

    return _InstallPlan(
        clerk_id=clerk_id,
        gguf_name=gguf_name,
        gguf_url=gguf_url,
        gguf_sha256=gguf_fp,
        server_ref=server_ref,
        tar_url=tar_url,
        tar_sha256=tar_sha.removeprefix("sha256:").lower(),
        tar_size=tar_size,
        tar_prefix=tar_prefix,
        files=dict(files),
        build=build,
        commit=commit,
    )


def _allowed_dirs(pinned_files: dict[str, str]) -> set[str]:
    dirs: set[str] = set()
    for rel in pinned_files:
        parts = Path(rel).parts
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    return dirs


def _verify_server_dir(server_dir: Path, pinned_files: dict[str, str]) -> str | None:
    if server_dir.is_symlink() or not server_dir.is_dir():
        return "server path is not a directory"
    allowed = _allowed_dirs(pinned_files)
    found: set[str] = set()

    def _walk(cur: Path, rel_prefix: str) -> str | None:
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError as exc:
            return f"cannot scan server directory: {exc}"
        for entry in entries:
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            if entry.is_symlink() or entry.is_file(follow_symlinks=False):
                found.add(rel)
            elif entry.is_dir(follow_symlinks=False):
                if rel not in allowed:
                    return f"unexpected directory in server directory: {rel}"
                err = _walk(Path(entry.path), rel)
                if err is not None:
                    return err
            else:
                return f"unexpected special entry in server directory: {rel}"
        return None

    walk_err = _walk(server_dir, "")
    if walk_err is not None:
        return walk_err
    if found != set(pinned_files):
        return "server directory entries do not match manifest"

    root_real = Path(os.path.realpath(server_dir))
    for rel, want in pinned_files.items():
        real = Path(os.path.realpath(server_dir / rel))
        if real == root_real or not real.is_relative_to(root_real):
            return f"server file resolves outside directory: {rel}"
        if not real.is_file():
            return f"server file target missing or not regular file: {rel}"
        try:
            digest = "sha256:" + _sha256_file(real)
        except OSError as exc:
            return f"cannot read server file {rel}: {exc}"
        if digest != want:
            return f"server file hash mismatch: {rel}"
    return None


def _verify_gguf_file(gguf_path: Path, want_fp: str) -> str | None:
    if gguf_path.is_symlink() or not gguf_path.is_file():
        return "GGUF path is not a regular file"
    try:
        digest = "sha256:" + _sha256_file(gguf_path)
    except OSError as exc:
        return f"cannot read GGUF file: {exc}"
    if digest != want_fp:
        return "GGUF file hash does not match manifest"
    return None


def _extract_server_tarball(tar_path: Path, stage_dir: Path, plan: _InstallPlan) -> Path:
    pinned_files = plan.files
    prefix = plan.tar_prefix
    with tarfile.open(tar_path, "r:gz") as tf:
        selected: list[tarfile.TarInfo] = []
        seen: set[str] = set()
        for m in tf.getmembers():
            parts = m.name.replace("\\", "/").split("/")
            if m.name.startswith(("/", "\\")) or os.path.isabs(m.name) or ".." in parts:
                raise ValueError(f"unsafe archive member path: {m.name}")
            if prefix and not m.name.startswith(prefix):
                continue
            rel = m.name[len(prefix):] if prefix else m.name
            if rel in pinned_files:
                if rel in seen:
                    raise ValueError(f"duplicate archive member: {m.name}")
                seen.add(rel)
                selected.append(m)
        tf.extractall(stage_dir, members=selected, filter="data")

    if prefix:
        cur = stage_dir
        for part in Path(prefix.rstrip("/")).parts:
            children = os.listdir(cur)
            if children != [part]:
                raise ValueError("archive extracted unexpected entries outside prefix")
            cur = cur / part
        server_stage = cur
    else:
        server_stage = stage_dir

    err = _verify_server_dir(server_stage, pinned_files)
    if err is not None:
        raise ValueError(err)

    os.chmod(server_stage, 0o755)
    for dirpath, dirnames, filenames in os.walk(server_stage):
        for d in dirnames:
            dp = Path(dirpath) / d
            if not dp.is_symlink():
                os.chmod(dp, 0o755)
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            rel = fp.relative_to(server_stage).as_posix()
            os.chmod(fp, 0o755 if rel == "llama-server" else 0o644)
    return server_stage


def _smoke_test(server_dir: Path, want_build: int, want_commit: str) -> str | None:
    binary = server_dir / "llama-server"
    env = {"PATH": os.environ.get("PATH", os.defpath)}
    try:
        proc = subprocess.run(
            [str(binary), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=str(server_dir),
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{_SMOKE_ERR}\n{exc}"
    out = ((proc.stdout or b"") + b"\n" + (proc.stderr or b"")).decode("utf-8", errors="replace")
    mb = re.search(r"build\s+(\d+)", out)
    mc = re.search(r"commit\s+([0-9a-fA-F]+)", out)
    build = int(mb.group(1)) if mb else None
    commit = mc.group(1) if mc else None
    if proc.returncode != 0 or build != want_build or commit != want_commit:
        err_lines = (proc.stderr or b"").decode("utf-8", errors="replace").splitlines()[:5]
        return _SMOKE_ERR + ("\n" + "\n".join(err_lines) if err_lines else "")
    return None


def _write_bundle(data_dir: Path, server_bin: Path, clerk_id: str, gguf_path: Path) -> None:
    bundle_path = data_dir / BUNDLE_FILENAME
    gguf_map: dict[str, str] = {}
    try:
        existing = json.loads(bundle_path.read_text(encoding="utf-8"))
        if isinstance(existing, dict) and isinstance(existing.get("gguf"), dict):
            gguf_map.update(existing["gguf"])
    except (OSError, ValueError):
        pass
    gguf_map[clerk_id] = str(gguf_path)
    payload = {"llama_server": str(server_bin), "gguf": gguf_map}
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-bundle-", dir=data_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(payload, indent=2) + "\n")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, bundle_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _new_temp_file(data_dir: Path, prefix: str) -> Path:
    fd, name = tempfile.mkstemp(prefix=prefix, dir=data_dir)
    os.close(fd)
    return Path(name)


def install(
    data_dir: str | Path | None = None,
    *,
    fetch: Callable[[str, Path], None] | None = None,
    manifest_path: str | Path | None = None,
    clerk: str | None = None,
) -> int:
    """Download, verify and install a measured bundled clerk's GGUF (default: the shipping clerk) and pinned llama-server."""
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
        _err(f"unsupported platform {platform.system()} {platform.machine()}: requires Linux x86_64")
        return 2
    if not hasattr(tarfile, "data_filter"):
        _err("Python tarfile.data_filter is required (Python >= 3.12)")
        return 2

    mpath = Path(manifest_path) if manifest_path is not None else _DEFAULT_MANIFEST
    plan = _load_plan(mpath, clerk)
    if plan is None:
        return 2

    target_dir = (
        Path(os.path.abspath(os.path.expanduser(os.fspath(data_dir))))
        if data_dir is not None
        else default_data_dir()
    )
    final_server_dir = target_dir / plan.server_ref
    final_gguf = target_dir / "gguf" / plan.gguf_name

    need_server = True
    if os.path.lexists(final_server_dir):
        if _verify_server_dir(final_server_dir, plan.files) is not None:
            _err(f"existing server install at {final_server_dir} failed verification; remove it and retry")
            return 1
        need_server = False

    need_gguf = True
    if os.path.lexists(final_gguf):
        if _verify_gguf_file(final_gguf, plan.gguf_sha256) is not None:
            _err(f"existing GGUF install at {final_gguf} failed verification; remove it and retry")
            return 1
        need_gguf = False

    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _err(f"cannot create data directory {target_dir}: {exc}")
        return 1
    downloader = fetch if fetch is not None else default_fetch

    tar_tmp: Path | None = None
    gguf_tmp: Path | None = None
    stage_dir: Path | None = None
    try:
        server_stage: Path | None = None
        if need_server:
            tar_tmp = _new_temp_file(target_dir, ".tmp-server-tar-")
            try:
                downloader(plan.tar_url, tar_tmp)
            except Exception as exc:
                _err(f"failed to download server tarball: {exc}")
                return 1
            if tar_tmp.stat().st_size != plan.tar_size:
                _err("downloaded server tarball size does not match manifest")
                return 1
            if _sha256_file(tar_tmp) != plan.tar_sha256:
                _err("downloaded server tarball hash does not match manifest")
                return 1
            stage_dir = Path(tempfile.mkdtemp(prefix=f".tmp-{plan.server_ref}-", dir=target_dir))
            try:
                server_stage = _extract_server_tarball(tar_tmp, stage_dir, plan)
            except (tarfile.TarError, OSError, ValueError, EOFError, zlib.error) as exc:
                _err(f"failed to extract or verify server tarball: {exc}")
                return 1

        if need_gguf:
            gguf_tmp = _new_temp_file(target_dir, ".tmp-gguf-")
            try:
                downloader(plan.gguf_url, gguf_tmp)
            except Exception as exc:
                _err(f"failed to download clerk GGUF: {exc}")
                return 1
            if "sha256:" + _sha256_file(gguf_tmp) != plan.gguf_sha256:
                _err("downloaded GGUF hash does not match manifest")
                return 1

        if need_server and server_stage is not None:
            os.replace(server_stage, final_server_dir)
        if need_gguf and gguf_tmp is not None:
            os.chmod(gguf_tmp, 0o644)
            final_gguf.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            os.replace(gguf_tmp, final_gguf)
            gguf_tmp = None
    finally:
        if tar_tmp is not None:
            tar_tmp.unlink(missing_ok=True)
        if gguf_tmp is not None:
            gguf_tmp.unlink(missing_ok=True)
        if stage_dir is not None:
            shutil.rmtree(stage_dir, ignore_errors=True)

    smoke_err = _smoke_test(final_server_dir, plan.build, plan.commit)
    if smoke_err is not None:
        _err(smoke_err)
        return 1

    server_bin = final_server_dir / "llama-server"
    _write_bundle(target_dir, server_bin, plan.clerk_id, final_gguf)
    print(f"installed server: {server_bin}")
    print(f"installed clerk weights ({plan.clerk_id}): {final_gguf}")
    print(f"wrote user bundle: {target_dir / BUNDLE_FILENAME}")
    if clerk is None:
        print("core.toml needs only [clerk] kind = \"bundled\"; server and gguf lines are not needed (the core reads the user bundle)")
    else:
        name = plan.clerk_id.removeprefix("bundled:")
        print(f"core.toml needs [clerk] kind = \"bundled\" and name = \"{name}\"; server and gguf lines are not needed (the core reads the user bundle)")
    return 0
