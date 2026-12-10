"""The core process: sole opener of the state, serving every session's arm over a Unix socket.

Two sockets, each authenticated by kernel peer credentials (SO_PEERCRED): the agent socket serves
only `hello` and `extract`; the admin socket serves only owner changes (grant, end, stiffen, relax)
and reads (grants, head, verify). Approvals never exist on the agent socket. In dedicated mode the
core runs under its own account and the admin socket admits only that account, so policy changes
are out-of-band for an agent running as the user. When the core shares the agent's uid it says so:
mode "degraded" in hello and in the audit, because that agent could reach the key and the admin
socket.

Started on demand: by systemd socket activation (dedicated mode) or spawned by the first arm
(degraded mode). A second core on the same state refuses to start (flock on the state dir)."""

from __future__ import annotations

import fcntl
import json
import os
import socket
import socketserver
import struct
import subprocess
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import versions
from .door import PACKS, ExtractDoor
from .llamaserver import Server, ServerError, load_bundle, verify_binary
from .state import Log, Policy, StateError, load_key, replay, secure_dir

MAX_LINE = 1 << 20
DEFAULT_MANIFEST = str(Path(__file__).with_name("manifest.json"))
AGENT_OPS = {"hello", "extract"}
ADMIN_OPS = {"grant", "end", "stiffen", "relax", "grants", "head", "verify"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class CoreConfig:
    state_dir: str
    key: str
    socket: str
    admin_socket: str
    agent_uids: frozenset[int] = field(default_factory=lambda: frozenset({os.getuid()}))
    admin_uids: frozenset[int] = field(default_factory=lambda: frozenset({os.getuid()}))
    packs: tuple[str, ...] = ("messaging", "triage")
    clerk: dict = field(default_factory=lambda: {"kind": "stub"})
    allow_unmeasured: bool = False
    allow_mismatched: bool = False
    manifest: str = DEFAULT_MANIFEST
    spawn: bool = True  # degraded mode: an arm may start the core itself
    anchor_command: tuple[str, ...] = ()
    anchor_interval: float = 3600.0

    @property
    def db(self) -> str:
        return os.path.join(self.state_dir, "state.db")


_KEYS = {"state_dir", "key", "socket", "admin_socket", "agent_uids", "admin_uids", "packs", "clerk",
         "allow_unmeasured", "allow_mismatched", "manifest", "spawn", "anchor"}


def load_config(path: str) -> CoreConfig:
    with open(path, "rb") as f:
        data = tomllib.load(f)
    unknown = set(data) - _KEYS
    if unknown:
        raise ConfigError(f"unknown keys: {sorted(unknown)}")
    for k in ("state_dir", "socket", "admin_socket"):
        if not isinstance(data.get(k), str) or not data[k].startswith("/"):
            raise ConfigError(f"{k} must be an absolute path")
    if not isinstance(data.get("key"), str) or not data["key"].startswith(("file:/", "credential:")):
        raise ConfigError("key must be file:/abs/path or credential:<name>")
    kw: dict = {k: data[k] for k in ("state_dir", "key", "socket", "admin_socket")}
    for k in ("agent_uids", "admin_uids"):
        if k in data:
            if not isinstance(data[k], list) or not all(type(u) is int for u in data[k]) or not data[k]:
                raise ConfigError(f"{k} must be a nonempty list of uids")
            kw[k] = frozenset(data[k])
    if "packs" in data:
        if not isinstance(data["packs"], list) or not set(data["packs"]) <= set(PACKS) or not data["packs"]:
            raise ConfigError(f"packs must be a nonempty subset of {sorted(PACKS)}")
        kw["packs"] = tuple(data["packs"])
    if "clerk" in data:
        clerk = data["clerk"]
        if not isinstance(clerk, dict) or clerk.get("kind") not in {"stub", "codex", "openrouter", "claude", "llamacpp", "bundled"}:
            raise ConfigError("[clerk] kind must be stub, codex, openrouter, claude, llamacpp or bundled")
        if set(clerk) - {"kind", "model", "url", "gguf", "name", "server", "server_args"}:
            raise ConfigError("unknown [clerk] keys")
        if clerk.get("kind") == "bundled" and "url" in clerk:
            raise ConfigError("bundled clerk takes no url: the core launches its own server")
        for k in ("gguf", "name", "server"):
            if k in clerk and not isinstance(clerk[k], str):
                raise ConfigError(f"[clerk] {k} must be a string")
        if "server_args" in clerk and (not isinstance(clerk["server_args"], list)
                                       or not all(isinstance(a, str) for a in clerk["server_args"])):
            raise ConfigError("[clerk] server_args must be a list of strings")
        kw["clerk"] = dict(clerk)
    for k in ("allow_unmeasured", "allow_mismatched", "spawn"):
        if k in data:
            if type(data[k]) is not bool:
                raise ConfigError(f"{k} must be boolean")
            kw[k] = data[k]
    if "manifest" in data:
        kw["manifest"] = data["manifest"]
    if "anchor" in data:
        a = data["anchor"]
        cmd, interval = a.get("command"), a.get("interval", 3600.0)
        if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
            raise ConfigError("[anchor] command must be a nonempty list of strings")
        if not isinstance(interval, (int, float)) or interval <= 0:
            raise ConfigError("[anchor] interval must be positive")
        kw["anchor_command"], kw["anchor_interval"] = tuple(cmd), float(interval)
    return CoreConfig(**kw)


def build_clerk(cfg: dict, pack: str):
    """Return (clerk, identity, weights path or None)."""
    spec = PACKS[pack]
    kind, model = cfg["kind"], cfg.get("model")
    if kind == "stub":
        return spec.stub(), "stub:keyword", None
    if kind == "codex":
        from rubberbandbox.clerks.codex import CodexClerk
        return CodexClerk(spec.schema, spec.guide, model=model), f"codex:{model or 'default'}", None
    if kind == "openrouter":
        from rubberbandbox.clerks.openrouter import DEFAULT_MODEL, OpenRouterClerk
        m = model or DEFAULT_MODEL
        return OpenRouterClerk(spec.schema, spec.guide, model=m), f"openrouter:{m}", None
    if kind == "claude":
        from rubberbandbox.clerks.claude import DEFAULT_MODEL, ClaudeClerk
        m = model or DEFAULT_MODEL
        return ClaudeClerk(spec.schema, spec.guide, model=m), f"claude:{m}", None
    if kind == "bundled":
        raise ConfigError("bundled clerk is started by the core, not built directly")
    from rubberbandbox.clerks.llamacpp import DEFAULT_URL, LlamaCppClerk
    if not cfg.get("gguf") or not cfg.get("name"):
        raise ConfigError("llamacpp clerk needs name and gguf (the weights are its version identity)")
    return LlamaCppClerk(spec.schema, spec.guide, url=cfg.get("url", DEFAULT_URL)), f"bundled:{cfg['name']}", cfg["gguf"]


def peer(sock: socket.socket) -> tuple[int, int, int]:
    pid, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return pid, uid, gid


class Core:
    def __init__(self, cfg: CoreConfig, *, clerks: dict | None = None) -> None:
        """`clerks` maps pack -> (clerk, identity, weights); tests inject them."""
        self.cfg = cfg
        self._clerk_server: Server | None = None
        os.umask(0o077)
        secure_dir(cfg.state_dir)
        self._lockf = open(os.path.join(cfg.state_dir, "core.lock"), "a")
        try:
            fcntl.flock(self._lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._lockf.close()
            raise StateError("another core holds this state") from None
        try:
            self.log = Log(cfg.db, load_key(cfg.key, cfg.state_dir))
            self.state = replay(self.log.loaded)
            self.policy = Policy(self.log, self.state)
            self.mode = "degraded" if os.getuid() in cfg.agent_uids else "dedicated"
            manifest = versions.load(cfg.manifest)
            door_fp = versions.door_fingerprint()
            bundled = cfg.clerk.get("kind") == "bundled" and clerks is None
            server_live: dict | None = None
            server_override: str | None = None
            if bundled:
                built, server_live, server_override = self._start_bundled(cfg, manifest)
            else:
                built = clerks or {p: build_clerk(cfg.clerk, p) for p in cfg.packs}
            self.declarations = {}
            for p in cfg.packs:
                _, ident, weights = built[p]
                d = versions.check(manifest, door_fp=door_fp, pack=p,
                                   pack_fp=versions.pack_fingerprint(PACKS[p].schema, PACKS[p].guide),
                                   clerk_id=ident, clerk_fp=versions.clerk_fingerprint(ident, weights),
                                   server=server_live)
                if cfg.clerk.get("kind") == "llamacpp" and not d.mismatch:
                    d = versions.Declaration(False, "server not launched by the core: arguments unverified",
                                             d.door, d.pack, d.clerk, d.clerk_stage)
                elif server_override is not None and not d.mismatch:
                    d = versions.Declaration(False, server_override, d.door, d.pack, d.clerk, d.clerk_stage)
                self.declarations[p] = d
            refused = {p: d.reason for p, d in self.declarations.items() if not d.blessed
                       and ((d.mismatch and not cfg.allow_mismatched)
                            or (not d.mismatch and not cfg.allow_unmeasured))}
            if refused:
                reason = ("fingerprint mismatch" if any(self.declarations[p].mismatch for p in refused)
                          else "unblessed combination")
                self.log.append("core.refused", reason=reason, packs=refused)
                self.log.flush()
                raise versions.UnblessedError(f"unblessed combination(s): {refused}")
            self.door = ExtractDoor(self.log, self.state, {p: built[p][0] for p in cfg.packs}, self.declarations)
            self.log.append("core.start", mode=self.mode, pid=os.getpid(), pack_set=self.pack_set(),
                            combinations={p: d.as_json() for p, d in self.declarations.items()})
            self.log.flush()
        except BaseException:
            srv, self._clerk_server = self._clerk_server, None
            if srv is not None:
                try:
                    srv.stop()
                except Exception:
                    pass
            if hasattr(self, "log"):
                self.log.close()
            self._lockf.close()
            raise
        self._servers: list[socketserver.BaseServer] = []
        self._stop = threading.Event()

    # ---- bundled clerk: the core's supervised server ----

    def _server_audit(self, event: str, **fields: object) -> None:
        self.log.append(event, **fields)

    def _server_url(self) -> str | None:
        srv = self._clerk_server
        return srv.url if srv is not None else None

    def _start_bundled(self, cfg: CoreConfig, manifest: dict) -> tuple[dict, dict | None, str | None]:
        """Launch the bundled clerk's server; return (built, live pin, override reason)."""
        from rubberbandbox.clerks.llamacpp import LlamaCppClerk

        clerk_cfg = cfg.clerk
        name = clerk_cfg.get("name") or _shipping_name(manifest)
        if not name:
            raise ConfigError("bundled clerk needs a name: no shipping entry in the manifest")
        ident = f"bundled:{name}"
        centry = manifest.get("clerks", {}).get(ident)
        servers = manifest.get("servers", {})
        candidates: list[tuple[str, dict]] = []
        if centry is not None:
            want_clerk = f"{ident}@{centry.get('version')}"
            for m in manifest.get("measured", []):
                if m.get("clerk") == want_clerk:
                    cpin = servers.get(m.get("server"))
                    if m.get("server") and isinstance(cpin, dict):
                        candidates.append((m["server"], cpin))
        bundle = load_bundle()
        gguf = clerk_cfg.get("gguf") or bundle["gguf"].get(ident, bundle["gguf"].get(name))
        if not gguf:
            raise ConfigError("bundled clerk needs its gguf weights")
        binary = clerk_cfg.get("server") or bundle.get("llama_server")
        live: dict | None = None
        override: str | None = None
        if candidates:
            chosen: tuple[str, dict] | None = None
            first_reason: str | None = "no server binary configured" if not binary else None
            if binary:
                for ref, cpin in candidates:
                    reason = verify_binary(binary, cpin)
                    if reason is None:
                        chosen = (ref, cpin)
                        break
                    if first_reason is None:  # the refusal reports the first candidate
                        first_reason = reason
            if chosen is None:
                assert first_reason is not None
                self.log.append("clerk.server.failed", reason=first_reason)
                self.log.flush()
                raise versions.UnblessedError(f"bundled clerk server refused: {first_reason}")
            ref, pin = chosen
            args = list(clerk_cfg.get("server_args") or pin.get("args") or [])
            server = Server(binary, gguf, args, os.path.join(cfg.state_dir, "clerk-server.log"),
                            pin=pin, audit=self._server_audit)
            try:
                server.start()
                live = server.live_pin()
                live["ref"] = ref
            except ServerError as exc:
                self.log.append("clerk.server.failed", reason=str(exc))
                server.stop()
            else:
                self._clerk_server = server
                self.log.append("clerk.server.start", pid=server.pid, port=server.port,
                                build=live["build"], commit=live["commit"], args=live["args"])
        else:
            args = list(clerk_cfg.get("server_args") or [])
            override = "clerk not measured with a server"
            if cfg.allow_unmeasured and binary:
                server = Server(binary, gguf, args, os.path.join(cfg.state_dir, "clerk-server.log"),
                                pin=None, audit=self._server_audit)
                try:
                    server.start()
                    live = server.live_pin()
                except ServerError as exc:
                    self.log.append("clerk.server.failed", reason=str(exc))
                    server.stop()
                else:
                    self._clerk_server = server
                    self.log.append("clerk.server.start", pid=server.pid, port=server.port,
                                    build=live["build"], commit=live["commit"], args=live["args"])
        built = {p: (LlamaCppClerk(PACKS[p].schema, PACKS[p].guide, url_provider=self._server_url),
                     ident, gguf) for p in cfg.packs}
        return built, live, override

    # ---- request handling ----

    def pack_set(self) -> dict:
        """The session's mounted packs as one statement; each extract still carries its own declaration."""
        return {"packs": sorted(self.declarations), "all_measured": all(d.blessed for d in self.declarations.values())}

    def handle(self, role: str, op: str, args: dict) -> object:
        if role == "agent":
            if op == "hello":
                return {"mode": self.mode, "packs": sorted(self.declarations), "pack_set": self.pack_set(),
                        "combinations": {p: d.as_json() for p, d in self.declarations.items()}}
            return self.door.extract(args.get("source"), args.get("pack"))
        if op == "grant":
            g = self.policy.mint(list(args.get("kinds", [])), list(args.get("dests", [])), float(args.get("ttl", 0)))
            return {"id": g.id, "kinds": sorted(g.kinds), "dests": sorted(g.destinations), "expires_at": g.expires_at}
        if op == "end":
            self.policy.end(str(args.get("id")))
            return {"ended": args.get("id")}
        if op == "stiffen":
            self.policy.stiffen(str(args.get("cluster")))
            return {"stiffened": args.get("cluster")}
        if op == "relax":
            self.policy.relax(str(args.get("cluster")))
            return {"relaxed": args.get("cluster")}
        if op == "grants":
            return [{"id": g.id, "kinds": sorted(g.kinds), "dests": sorted(g.destinations), "expires_at": g.expires_at}
                    for g in self.state.active_grants(self.log.clock())]
        self.log.flush()
        if op == "head":
            return {"seq": self.log.seq, "hash": self.log.head}
        anchors = [(int(s), str(h)) for s, h in args.get("anchors", [])]
        seq, head = self.log.verify(anchors)
        return {"ok": True, "seq": seq, "hash": head}

    def _handler(self, role: str, allowed: frozenset[int], ops: set[str]):
        core = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                pid, uid, _ = peer(self.request)
                if uid not in allowed:
                    core.log.append("socket.refused", role=role, uid=uid, pid=pid)
                    return
                while not core._stop.is_set():
                    line = self.rfile.readline(MAX_LINE + 1)
                    if not line:
                        return
                    if len(line) > MAX_LINE:
                        self._send({"ok": False, "error": "request too large"})
                        return
                    req = None
                    try:
                        req = json.loads(line)
                        op, args = req.get("op"), req.get("args", {})
                        if op not in ops or not isinstance(args, dict):
                            raise PermissionError(f"op not available on the {role} socket")
                        reply = {"ok": True, "result": core.handle(role, op, args)}
                    except StateError:
                        reply = {"ok": False, "error": "state unavailable"}
                    except (ValueError, KeyError, PermissionError, TypeError, AttributeError) as exc:
                        reply = {"ok": False, "error": str(exc)[:300] if role == "admin" else "bad request"}
                    if isinstance(req, dict) and "id" in req:
                        reply["id"] = req["id"]
                    self._send(reply)

            def _send(self, obj: dict) -> None:
                self.wfile.write(json.dumps(obj).encode() + b"\n")
                self.wfile.flush()

        return Handler

    # ---- sockets ----

    def _server(self, path: str, role: str, allowed: frozenset[int], ops: set[str], mode: int,
                inherited: socket.socket | None) -> socketserver.BaseServer:
        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        handler = self._handler(role, allowed, ops)
        if inherited is not None:
            srv = Server(path, handler, bind_and_activate=False)
            srv.socket.close()
            srv.socket = inherited
            return srv
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        if os.path.exists(path):  # stale socket: safe to remove, we hold the state lock
            os.unlink(path)
        srv = Server(path, handler)
        os.chmod(path, mode)  # peer credentials do the authentication; the mode only narrows
        return srv

    def serve(self) -> None:
        inherited = _activation_sockets()
        cfg = self.cfg
        self._servers = [
            self._server(cfg.socket, "agent", cfg.agent_uids, AGENT_OPS, 0o666, inherited.get("agent")),
            self._server(cfg.admin_socket, "admin", cfg.admin_uids, ADMIN_OPS, 0o600, inherited.get("admin")),
        ]
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in self._servers]
        if cfg.anchor_command:
            threads.append(threading.Thread(target=self._anchor_loop, daemon=True))
        for t in threads:
            t.start()
        self._stop.wait()

    def _anchor_loop(self) -> None:
        while not self._stop.wait(self.cfg.anchor_interval):
            self.export_anchor()

    def export_anchor(self) -> bool:
        """Hand the chain head to a command that stores it where this machine's root does not reach."""
        self.log.flush()
        seq, head = self.log.seq, self.log.head
        try:
            proc = subprocess.run(list(self.cfg.anchor_command), input=f"{seq} {head}\n".encode(),
                                  capture_output=True, timeout=60)
            ok = proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        self.log.append("anchor.export", seq=seq, hash=head, ok=ok)
        return ok

    def stop(self) -> None:
        self._stop.set()
        for s in self._servers:
            s.shutdown()
            s.server_close()
        if self._clerk_server is not None:
            self._clerk_server.stop()
            self._clerk_server = None
        self.log.append("core.stop")
        self.log.close()
        self._lockf.close()


def _activation_sockets() -> dict[str, socket.socket]:
    """systemd socket activation: fds from 3, named by FileDescriptorName= (agent, admin)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return {}
    n = int(os.environ.get("LISTEN_FDS", "0"))
    names = os.environ.get("LISTEN_FDNAMES", "").split(":")
    out = {}
    for i in range(n):
        if i < len(names) and names[i] in ("agent", "admin"):
            out[names[i]] = socket.socket(fileno=3 + i)
    return out


def _shipping_name(manifest: dict) -> str | None:
    """The bundled name of the manifest's shipping entry (without prefix or version)."""
    for m in manifest.get("measured", []):
        if m.get("role") == "shipping":
            clerk = m.get("clerk", "")
            base = clerk.rsplit("@", 1)[0] if "@" in clerk else clerk
            if base.startswith("bundled:"):
                return base[len("bundled:"):]
    return None


def init(cfg: CoreConfig) -> list[str]:
    """Create the state directory and the key file (if absent). Returns what was created."""
    from .state import init_key

    made = []
    os.umask(0o077)
    secure_dir(cfg.state_dir)
    if cfg.key.startswith("file:") and not os.path.exists(cfg.key[5:]):
        kdir = os.path.dirname(cfg.key[5:])
        secure_dir(kdir)
        init_key(cfg.key[5:])
        made.append(cfg.key[5:])
    load_key(cfg.key, cfg.state_dir)  # checks placement and permissions
    return made


def wait_for_socket(path: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(path)
                return True
        except OSError:
            time.sleep(0.05)
    return False
