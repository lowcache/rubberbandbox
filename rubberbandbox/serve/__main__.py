"""rbb init|core|arm --config PATH
rbb console --config PATH grant extract /abs/path [--ttl SECONDS] | end G<n> | stiffen /abs/path
                         | relax /abs/path | grants | head | verify [ANCHORS_FILE]"""

from __future__ import annotations

import json
import signal
import socket
import sys


def _console(cfg, argv: list[str]) -> int:
    op, rest = argv[0], argv[1:]
    if op == "grant":
        ttl = 3600.0
        if "--ttl" in rest:
            i = rest.index("--ttl")
            ttl = float(rest[i + 1])
            rest = rest[:i] + rest[i + 2:]
        args = {"kinds": [rest[0]], "dests": rest[1:], "ttl": ttl}
    elif op == "end":
        args = {"id": rest[0]}
    elif op in ("stiffen", "relax"):
        args = {"cluster": rest[0]}
    elif op == "verify":
        anchors = []
        if rest:
            with open(rest[0]) as f:
                anchors = [line.split()[:2] for line in f if line.strip()]
        args = {"anchors": anchors}
    elif op in ("grants", "head"):
        args = {}
    else:
        print(__doc__, file=sys.stderr)
        return 2
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        try:
            s.connect(cfg.admin_socket)
        except OSError as exc:
            print(f"core not reachable at {cfg.admin_socket}: {exc.strerror}", file=sys.stderr)
            return 1
        f = s.makefile("rwb")
        f.write(json.dumps({"op": op, "args": args}).encode() + b"\n")
        f.flush()
        reply = json.loads(f.readline() or b'{"ok": false, "error": "no reply (refused by peer credentials?)"}')
    print(json.dumps(reply.get("result") if reply.get("ok") else reply, indent=2))
    return 0 if reply.get("ok") else 1


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--config" or argv[0] not in ("init", "core", "arm", "console"):
        print(__doc__, file=sys.stderr)
        return 2
    cmd, path, rest = argv[0], argv[2], argv[3:]
    if cmd == "arm":
        from .arm import main as arm_main
        return arm_main(path)
    from .core import Core, init, load_config

    cfg = load_config(path)
    if cmd == "init":
        for p in init(cfg):
            print(f"created {p}")
        return 0
    if cmd == "console":
        return _console(cfg, rest) if rest else 2
    core = Core(cfg)
    signal.signal(signal.SIGTERM, lambda *_: core._stop.set())
    signal.signal(signal.SIGINT, lambda *_: core._stop.set())
    try:
        core.serve()
    finally:
        core.stop()
    return 0


def cli() -> None:
    raise SystemExit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli()
