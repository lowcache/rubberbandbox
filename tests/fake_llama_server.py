#!/usr/bin/env python3
"""Fake llama-server for the bundled serve tests (stdlib only).

Honors --version, -m, --host, --port, -c, -np, --chat-template-kwargs and
serves /health, /props and /v1/chat/completions (a fixed valid messaging
form). Env knobs for the failure tests:

- FAKE_VERSION_BUILD / FAKE_VERSION_COMMIT: lie in --version output only,
  unless FAKE_PROPS_BUILD / FAKE_PROPS_COMMIT say otherwise for /props.
- FAKE_PROPS_BUILD / FAKE_PROPS_COMMIT: lie in /props build_info only.
- FAKE_NCTX: serve this n_ctx in /props instead of the -c value.
  FAKE_NCTX_FILE: when the named file exists, its integer content wins instead.
- FAKE_SLOTS: serve this total_slots in /props instead of the -np value.
- FAKE_MODEL_PATH: serve this model_path in /props instead of the -m value.
- FAKE_CRASH_AFTER=N: serve N completions, then exit(1) on the next one.
- FAKE_NO_BIND: stay alive without binding (lets a test squat the port).
- FAKE_STARTUP_DELAY=S: sleep S seconds before binding.
  FAKE_DELAY_FILE=F: only delay when file F exists (lets the first launch be fast).
- FAKE_COUNT_DIR: count launches in DIR/n; die at startup when the count exceeds 1.
- FAKE_ENV_LOG=F: append the inherited env var names (FAKE_* excluded) to F on every run.
"""

import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRUTHFUL_BUILD_INFO = "b12110-cd959ba"


def _opt(argv, *flags):
    for i, arg in enumerate(argv[:-1]):
        if arg in flags:
            return argv[i + 1]
    return None


def _num(text, default):
    try:
        return int(text)
    except (TypeError, ValueError):
        return default


class Handler(BaseHTTPRequestHandler):
    server_version = "fake-llama-server"

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        cfg = self.server.cfg
        if self.path == "/health":
            self._send(200, b"ok", "text/plain")
        elif self.path == "/props":
            n_ctx = cfg["n_ctx"]
            if cfg["nctx_file"] is not None:
                try:
                    n_ctx = int(open(cfg["nctx_file"]).read().strip())
                except (OSError, ValueError):
                    pass
            elif cfg["fake_nctx"] is not None:
                n_ctx = cfg["fake_nctx"]
            self._send(200, json.dumps({
                "default_generation_settings": {"n_ctx": n_ctx},
                "total_slots": cfg["fake_slots"] if cfg["fake_slots"] is not None else cfg["n_slots"],
                "build_info": f"b{cfg['props_build']}-{cfg['props_commit']}",
                "model_path": cfg["fake_model"] if cfg["fake_model"] is not None else cfg["gguf"],
            }))
        else:
            self._send(404, b"nope", "text/plain")

    def do_POST(self):
        cfg = self.server.cfg
        if self.path != "/v1/chat/completions":
            self._send(404, b"nope", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        cfg["count"] += 1
        if cfg["crash_after"] and cfg["count"] > cfg["crash_after"]:
            os._exit(1)
        form = {"need": "price", "requested_action": "reply", "mentions": []}
        self._send(200, json.dumps({"choices": [
            {"message": {"role": "assistant", "content": json.dumps(form)}, "finish_reason": "stop"}]}))


def main(argv):
    if os.environ.get("FAKE_ENV_LOG"):
        with open(os.environ["FAKE_ENV_LOG"], "a") as f:
            f.write(json.dumps(sorted(k for k in os.environ if not k.startswith("FAKE_"))) + "\n")
    if "--version" in argv:
        build = os.environ.get("FAKE_VERSION_BUILD", "12110")
        commit = os.environ.get("FAKE_VERSION_COMMIT", "cd959ba")
        print(f"version: 0.9.0 (build {build}, commit {commit})", flush=True)
        return 0
    nctx = os.environ.get("FAKE_NCTX")
    slots = os.environ.get("FAKE_SLOTS")
    cfg = {
        "gguf": _opt(argv, "-m") or "",
        "n_ctx": _num(_opt(argv, "-c"), 16384),
        "n_slots": _num(_opt(argv, "-np"), 1),
        "fake_nctx": int(nctx) if nctx is not None else None,
        "nctx_file": os.environ.get("FAKE_NCTX_FILE"),
        "fake_slots": int(slots) if slots is not None else None,
        "fake_model": os.environ.get("FAKE_MODEL_PATH"),
        "props_build": os.environ.get("FAKE_PROPS_BUILD", "12110"),
        "props_commit": os.environ.get("FAKE_PROPS_COMMIT", "cd959ba"),
        "crash_after": int(os.environ.get("FAKE_CRASH_AFTER", "0") or 0),
        "count": 0,
    }
    count_dir = os.environ.get("FAKE_COUNT_DIR")
    if count_dir:
        os.makedirs(count_dir, exist_ok=True)
        marker = os.path.join(count_dir, "n")
        try:
            n = int(open(marker).read().strip() or 0)
        except (OSError, ValueError):
            n = 0
        open(marker, "w").write(str(n + 1))
        if n >= 1:
            os._exit(1)
    if os.environ.get("FAKE_NO_BIND"):
        time.sleep(3600)
        return 0
    delay = float(os.environ.get("FAKE_STARTUP_DELAY", "0") or 0)
    gate = os.environ.get("FAKE_DELAY_FILE")
    if delay and (gate is None or os.path.exists(gate)):
        time.sleep(delay)
    host = _opt(argv, "--host") or "127.0.0.1"
    port = int(_opt(argv, "--port") or "8088")
    server = ThreadingHTTPServer((host, port), Handler)
    server.cfg = cfg
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
