"""The bundled clerk's server, launched and supervised by the core.

The core starts llama-server itself with the manifest's measured arguments and
verifies the pinned file hashes, then the actual running child (binary build,
exact argv, port ownership, live /props) before versions.check may bless the
combination. The child gets a fixed environment, so env vars cannot add args. A hand-started
server is never blessed: its arguments are unverified.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import signal
import socket
import stat
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

BUNDLE_FILENAME = "bundle.json"
HEALTH_TIMEOUT = 120.0
RESTART_WINDOW = 600.0
MAX_RESTARTS = 3


def load_bundle(path: str | Path | None = None) -> dict:
    """Owner/mill defaults: {"llama_server": path|null, "gguf": {id: path}}.

    A missing or unreadable file is the same as an empty one: no defaults.
    When path is None, merge the package bundle.json over $XDG_DATA_HOME/rubberbandbox/bundle.json.
    """
    def _read(target: Path) -> dict:
        default: dict = {"llama_server": None, "gguf": {}}
        try:
            data = json.loads(target.read_text())
        except (OSError, ValueError):
            return default
        if not isinstance(data, dict):
            return default
        gguf = data.get("gguf")
        return {"llama_server": data.get("llama_server"),
                "gguf": dict(gguf) if isinstance(gguf, dict) else {}}

    if path is not None:
        return _read(Path(path))
    pkg = _read(Path(__file__).with_name(BUNDLE_FILENAME))
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    user = _read(Path(xdg) / "rubberbandbox" / BUNDLE_FILENAME)
    return {
        "llama_server": pkg["llama_server"] if pkg["llama_server"] is not None else user["llama_server"],
        "gguf": {**user["gguf"], **pkg["gguf"]},
    }


def _parse_version(text: str) -> tuple[int | None, str | None]:
    """`version: 0.9.0 (build 12110, commit cd959ba)` -> (12110, "cd959ba")."""
    mb = re.search(r"build\s+(\d+)", text)
    mc = re.search(r"commit\s+([0-9a-fA-F]+)", text)
    return (int(mb.group(1)) if mb else None, mc.group(1) if mc else None)


def _parse_build_info(text: object) -> tuple[int | None, str | None]:
    """`b12110-cd959ba` -> (12110, "cd959ba")."""
    m = re.match(r"b(\d+)-([0-9a-fA-F]+)$", text) if isinstance(text, str) else None
    return ((int(m.group(1)), m.group(2)) if m else (None, None))


def _child_env() -> dict:
    """llama-server reads LLAMA_ARG_* (and the loader LD_*) from its environment, past the argv pin."""
    return {"PATH": os.environ.get("PATH", os.defpath)}


def _verify_files(binary: str, root: str, files: object) -> str | None:
    """Every pinned file under the store path hashes as pinned; the binary itself is one of them."""
    if not isinstance(files, dict) or not files:
        return "server pin has no file hashes"
    if binary[len(root):] not in files:
        return "server binary is not hashed in the pin"
    for rel, want in files.items():
        if not isinstance(rel, str) or not os.path.realpath(root + rel).startswith(root):
            return "server files do not match the measured hashes"
        p = os.path.realpath(root + rel)
        h = hashlib.sha256()
        try:
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return "server files do not match the measured hashes"
        if want != "sha256:" + h.hexdigest():
            return "server files do not match the measured hashes"
    return None


def _pinned_dir_entries(root: str) -> tuple[set[str], set[str]]:
    """(plain entries, subdirectories) under root, relative paths, links not followed."""
    plain, dirs = set(), set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in (*dirnames, *filenames):
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue  # vanished mid-walk: the hash check below refuses
            (dirs if stat.S_ISDIR(st.st_mode) else plain).add(os.path.relpath(full, root))
    return plain, dirs


def _verify_path_free(path: str, pin: dict) -> str | None:
    """A pin without store_path: the binary's own directory holds exactly the pinned files."""
    root = os.path.realpath(os.path.dirname(os.path.abspath(path))) + "/"
    real = os.path.realpath(path)
    files = pin.get("files")
    if not isinstance(files, dict) or not files:
        return "server pin has no file hashes"
    rel = real[len(root):] if real.startswith(root) else ""
    if "/" in rel or rel not in files:
        return "server binary is not hashed in the pin"
    seen, dirs = _pinned_dir_entries(root)
    if seen != set(files):
        return "server directory holds files the pin does not name"
    for d in dirs:  # a subdirectory is only a container for pinned content
        if not any(f == d or f.startswith(d + "/") for f in seen):
            return "server directory holds files the pin does not name"
    me = os.getuid()
    for full in [root] + [root + key for key in sorted(files)]:
        try:
            st = os.lstat(full)
        except OSError:
            continue  # gone: the hash check below refuses
        if st.st_uid != me and st.st_uid != 0:
            return "server files are writable by others"
        if stat.S_ISLNK(st.st_mode):
            # A link itself is always 0777: the owner check above still applies,
            # and its target must be owner-only too.
            try:
                tst = os.stat(full)
            except OSError:
                continue  # dangling: the hash check below refuses
            if (tst.st_uid != me and tst.st_uid != 0) or tst.st_mode & 0o022:
                return "server files are writable by others"
        elif st.st_mode & 0o022:
            return "server files are writable by others"
    reason = _verify_files(real, root, files)
    if reason is not None:  # hashes first: never execute bits the pin does not name
        return reason
    try:
        proc = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL, env=_child_env(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                              cwd=os.path.dirname(real))
    except (OSError, subprocess.TimeoutExpired):
        return "server binary failed to report its version"
    if proc.returncode != 0:
        return "server binary failed to report its version"
    out = (proc.stdout or b"") + b"\n" + (proc.stderr or b"")
    build, commit = _parse_version(out.decode("utf-8", errors="replace"))
    if build != pin.get("build") or commit != pin.get("commit"):
        return "server build does not match the measured build"
    return None


def verify_binary(path: str, pin: dict) -> str | None:
    """Static check that path is the measured binary. None, else a fixed reason."""
    if "store_path" not in pin:  # path-free pin; a present but malformed store path is refused below
        return _verify_path_free(path, pin)
    store = pin.get("store_path")
    if not isinstance(store, str) or not store or store == "/":
        return "server pin has no store path"
    real, root = os.path.realpath(path), store.rstrip("/") + "/"
    if real != store and not real.startswith(root):
        return "server binary is not the measured store path"
    reason = _verify_files(real, root, pin.get("files"))
    if reason is not None:  # hashes first: never execute bits the pin does not name
        return reason
    try:
        proc = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL, env=_child_env(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                              cwd=os.path.dirname(real))
    except (OSError, subprocess.TimeoutExpired):
        return "server binary failed to report its version"
    if proc.returncode != 0:
        return "server binary failed to report its version"
    out = (proc.stdout or b"") + b"\n" + (proc.stderr or b"")
    build, commit = _parse_version(out.decode("utf-8", errors="replace"))
    if build != pin.get("build") or commit != pin.get("commit"):
        return "server build does not match the measured build"
    return None


def _deathsig(parent: int) -> None:
    """preexec_fn: if the recorded parent is gone, die instead of serving orphaned."""
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
    except Exception as exc:
        raise OSError("prctl unavailable") from exc
    if libc.prctl(1, signal.SIGTERM) != 0:  # PR_SET_PDEATHSIG
        raise OSError("prctl failed")
    if os.getppid() != parent:
        os._exit(1)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Loopback control plane: never follow a redirect, fail loudly instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_OPENER = urllib.request.build_opener(  # loopback never uses a proxy and never redirects
    urllib.request.ProxyHandler({}), _NoRedirect())


def _get(url: str, timeout: float) -> tuple[int, bytes]:
    with _OPENER.open(url, timeout=timeout) as response:
        return response.status, response.read()


def _get_json(url: str, timeout: float) -> dict:
    _, body = _get(url, timeout)
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return data


def _cmdline(pid: int) -> list[str]:
    raw = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    if raw and raw[-1] == b"":
        raw.pop()
    return [c.decode("utf-8", errors="replace") for c in raw]


def _flag(args: list[str], flag: str) -> str | None:
    return args[args.index(flag) + 1] if flag in args[:-1] else None


def _port_owner(port: int) -> int | None:
    """The pid holding a LISTEN socket on 127.0.0.1:port, or None."""
    try:
        rows = Path("/proc/net/tcp").read_text().splitlines()[1:]
    except OSError:
        return None
    want = f"0100007F:{port:04X}"
    inodes = set()
    for row in rows:
        parts = row.split()
        if len(parts) < 10 or parts[3] != "0A" or parts[1] != want:
            continue
        inodes.add(parts[9])
    if not inodes:
        return None
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            fds = os.listdir(f"/proc/{d}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{d}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:[") and link[8:-1] in inodes:
                return int(d)
    return None


def _kill(proc: subprocess.Popen) -> None:
    try:
        proc.terminate()
    except (OSError, ProcessLookupError):
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except (OSError, ProcessLookupError):
            return
        proc.wait()


class ServerError(RuntimeError):
    """The child failed verification; the message is a fixed reason string."""


class Server:
    """llama-server as the core's supervised child. One Server serves one Core."""

    def __init__(self, binary: str, gguf: str, args: list[str], log_path: str, *, pin: dict | None = None,
                 audit=None, health_timeout: float = HEALTH_TIMEOUT) -> None:
        self.binary, self.gguf, self.args = binary, gguf, list(args)
        self.log_path, self.pin = log_path, dict(pin) if pin else None
        self._audit, self._health_timeout = audit, health_timeout
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._port: int | None = None
        self._logf = None
        self._stop_req = threading.Event()
        self._watcher: threading.Thread | None = None
        self._restarts: list[float] = []

    # ---- state ----

    @property
    def pid(self) -> int | None:
        with self._lock:
            return self._proc.pid if self._proc is not None else None

    @property
    def port(self) -> int | None:
        with self._lock:
            return self._port

    @property
    def url(self) -> str | None:
        """The server's current URL, or None while it is down."""
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                return None
            return f"http://127.0.0.1:{self._port}"

    def live_pin(self) -> dict:
        """{"build", "commit", "args"} read from the running child, not the request."""
        with self._lock:
            proc, port = self._proc, self._port
        if proc is None or proc.poll() is not None or port is None:
            raise ServerError("server is not running")
        try:
            argv = _cmdline(proc.pid)
            args = argv[argv.index("--port") + 2:]
        except (OSError, ValueError, IndexError):
            raise ServerError("server command line does not match the launched arguments") from None
        try:
            props = _get_json(f"http://127.0.0.1:{port}/props", timeout=10)
        except (OSError, ValueError):
            raise ServerError("server did not become ready") from None
        build, commit = _parse_build_info(props.get("build_info"))
        return {"build": build, "commit": commit, "args": args}

    # ---- lifetime ----

    def start(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return
            self._stop_req.clear()
        self._open_log()
        try:
            self._launch()
        except BaseException:
            self._close_log()
            raise
        self._watcher = threading.Thread(target=self._watch, daemon=True)
        self._watcher.start()

    def stop(self) -> None:
        self._stop_req.set()
        with self._lock:
            proc = self._proc
        if proc is not None:
            _kill(proc)
        while True:  # join the watcher until it exits, killing anything it installs
            with self._lock:
                watcher = self._watcher
            if watcher is None or watcher is threading.current_thread() or not watcher.is_alive():
                break
            watcher.join(timeout=2.0)
            with self._lock:
                proc = self._proc
            if proc is not None and proc.poll() is None:
                _kill(proc)
        with self._lock:
            self._watcher = None
            self._proc = None
        self._close_log()

    # ---- internals ----

    def _note(self, event: str, **fields: object) -> None:
        if self._audit is not None:
            self._audit(event, **fields)

    def _open_log(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), mode=0o700, exist_ok=True)
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            self._logf = os.fdopen(fd, "ab")
        except BaseException:
            os.close(fd)
            raise

    def _close_log(self) -> None:
        logf, self._logf = self._logf, None
        if logf is not None:
            logf.close()

    def _budget(self) -> bool:
        """Consume one restart attempt within the window; False when the cap is hit."""
        now = time.monotonic()
        with self._lock:
            self._restarts = [t for t in self._restarts if t >= now - RESTART_WINDOW]
            if len(self._restarts) >= MAX_RESTARTS:
                return False
            self._restarts.append(now)
            return True

    def _launch(self) -> None:
        port = _free_port()
        argv = [os.path.realpath(self.binary), "-m", self.gguf, "--host", "127.0.0.1",
                "--port", str(port), *self.args]
        parent = os.getpid()

        def _die_with_parent() -> None:
            _deathsig(parent)

        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=self._logf, env=_child_env(),
                                    stderr=subprocess.STDOUT, preexec_fn=_die_with_parent,
                                    cwd=os.path.dirname(os.path.abspath(self.log_path)))
        except OSError as exc:
            raise ServerError("server failed to start") from exc
        try:
            self._wait_ready(proc, port)
            if _port_owner(port) != proc.pid:
                raise ServerError("server port is not held by the launched server")
            self._verify(proc, argv, port)
        except BaseException:
            _kill(proc)
            raise
        with self._lock:
            if self._stop_req.is_set():
                stopping = True
            else:
                self._proc, self._port = proc, port
                stopping = False
        if stopping:
            _kill(proc)
            raise ServerError("server stopped")

    def _wait_ready(self, proc: subprocess.Popen, port: int) -> None:
        deadline = time.monotonic() + self._health_timeout
        while time.monotonic() < deadline:
            if self._stop_req.is_set():
                raise ServerError("server stopped")
            if proc.poll() is not None:
                raise ServerError("server exited during startup")
            try:
                status, _ = _get(f"http://127.0.0.1:{port}/health", timeout=2)
            except OSError:
                time.sleep(0.2)
                continue
            if status == 200:
                return
            time.sleep(0.2)
        raise ServerError("server did not become ready")

    def _flag_int(self, flag: str, reason: str) -> int | None:
        raw = _flag(self.args, flag)
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError:
            raise ServerError(reason) from None

    def _verify(self, proc: subprocess.Popen, argv: list[str], port: int) -> None:
        try:
            cmdline = _cmdline(proc.pid)
        except OSError:
            raise ServerError("server command line does not match the launched arguments") from None
        # The kernel prepends the interpreter to argv for script binaries (and resolves it),
        # so cmdline is argv itself (an ELF binary, the measured case) or argv with exactly
        # one extra leading element. The script path stays pinned either way: it is argv[0].
        extra = len(cmdline) - len(argv)
        if extra < 0 or extra > 1 or cmdline[extra:] != argv:
            raise ServerError("server command line does not match the launched arguments")
        try:
            props = _get_json(f"http://127.0.0.1:{port}/props", timeout=10)
        except (OSError, ValueError):
            raise ServerError("server did not become ready") from None
        want_c = self._flag_int("-c", "server context size does not match the measured arguments")
        want_np = self._flag_int("-np", "server parallel slots do not match the measured arguments")
        n_ctx = (props.get("default_generation_settings") or {}).get("n_ctx") if isinstance(
            props.get("default_generation_settings"), dict) else None
        if want_c is not None and n_ctx != want_c:
            raise ServerError("server context size does not match the measured arguments")
        if want_np is not None and props.get("total_slots") != want_np:
            raise ServerError("server parallel slots do not match the measured arguments")
        mpath = props.get("model_path")
        if mpath and os.path.realpath(mpath) != os.path.realpath(self.gguf):
            raise ServerError("server model does not match the configured weights")
        if self.pin is not None:
            want = f"b{self.pin.get('build')}-{self.pin.get('commit')}"
            if props.get("build_info") != want:
                raise ServerError("server build does not match the measured build")

    def _watch(self) -> None:
        failures = 0
        while not self._stop_req.is_set():
            with self._lock:
                proc = self._proc
            if proc is None:
                return
            if proc.poll() is None:
                if self._stop_req.wait(0.5):
                    return
                continue
            if self._stop_req.is_set():
                return
            self._note("clerk.server.exit", pid=proc.pid, returncode=proc.returncode)
            if not self._budget():
                with self._lock:
                    self._proc = None
                self._note("clerk.server.down", reason="too many restarts")
                return
            if self._stop_req.wait(min(0.5 * 2 ** failures, 30.0)):
                return
            try:
                self._launch()
            except ServerError as exc:
                self._note("clerk.server.restart_failed", reason=str(exc))
                failures += 1
                continue
            try:
                pin = self.live_pin()
            except ServerError as exc:
                self._note("clerk.server.restart_failed", reason=str(exc))
                with self._lock:
                    bad = self._proc
                if bad is not None:
                    _kill(bad)
                failures += 1  # a child that fails verification backs off like one that fails to launch
                continue
            failures = 0
            self._note("clerk.server.start", pid=self.pid, port=self.port,
                       build=pin["build"], commit=pin["commit"], args=pin["args"])
