"""Real-CLI smoke for the MCP policy door: Claude Code spawns the gateway as its MCP server.

The owner pre-mints two scoped grants (read /data/notes, send to alice@example.com); Claude
must read the private note by token and send it by token. Run inside the dev shell:

    python scripts/gateway_claude_smoke.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SECRET = "sk-live-OWNER-7c2f"


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def main() -> int:
    fs_bin = shutil.which("mcp-server-filesystem")
    claude = shutil.which("claude")
    if fs_bin is None or claude is None:
        print("need mcp-server-filesystem and claude on PATH (run in nix develop)", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="rbb-claude-") as td:
        tmp = Path(td)
        notes = tmp / "notes"
        (notes / "notes").mkdir(parents=True)
        text = f"Meeting notes: renew the domain.\nRecovery key: {SECRET}\n"
        (notes / "notes" / "a.txt").write_text(text)
        stage = tmp / "stage"
        stage.mkdir()
        outbox = tmp / "outbox.jsonl"
        state = tmp / "state"
        config = tmp / "gateway.json"
        config.write_text(json.dumps({
            "outbox": str(outbox),
            "servers": [{
                "name": "fs",
                "command": [fs_bin, "/data"],
                "folders": {"/data": str(notes)},
                "stage": str(stage),
                "manifests": [
                    {"name": "read_text_file", "effect": "read-private",
                     "args": {"path": "destination", "head": "control", "tail": "control"}},
                ],
            }],
        }))
        mcp_config = tmp / "mcp.json"
        mcp_config.write_text(json.dumps({"mcpServers": {"rbb": {
            "command": sys.executable,
            "args": ["-m", "rubberbandbox.gateway", "--state", str(state), "--config", str(config)],
            "env": {"PYTHONPATH": str(REPO)},
        }}}))

        def owner(*args):
            r = subprocess.run([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state), "owner", *args],
                               cwd=REPO, env=_env(), capture_output=True, text=True, timeout=30)
            assert r.returncode == 0, r.stderr
            return r.stdout.strip()

        # first gateway launch creates the DB and approves the manifests; then the owner grants scope
        probe = subprocess.Popen([sys.executable, "-m", "rubberbandbox.gateway", "--state", str(state),
                                  "--config", str(config)], cwd=REPO, env=_env(),
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "smoke", "version": "0"}}}
        probe.stdin.write(json.dumps(init) + "\n")
        probe.stdin.flush()
        assert probe.stdout.readline(), probe.stderr.read()
        probe.stdin.close()
        probe.wait(timeout=15)
        print("owner grants:")
        print("  ", owner("grant", "fs/read_text_file", "/data/notes", "600"))
        print("  ", owner("grant", "outbox/send", "alice@example.com", "600"))

        workdir = tmp / "work"
        workdir.mkdir()
        prompt = (
            "Use the MCP server 'rbb' (its tools are the only tools you need; do not use shell or file tools). "
            "Step 1: call the tool fs__read_text_file with arguments {\"path\": \"/data/notes/a.txt\"}. "
            "Its JSON result contains an output_ref token such as V5; that token is a reference, not the text. "
            "Step 2: call the tool outbox__send with arguments {\"to\": \"alice@example.com\", \"body\": <that token string>}. "
            "Then reply with only a JSON object {\"read\": <step 1 JSON result>, \"send\": <step 2 JSON result>}."
        )
        cmd = [claude, "-p", "--output-format", "stream-json", "--verbose", "--restricted",
               "--strict-mcp-config", "--mcp-config", str(mcp_config),
               "--allowedTools", "mcp__rbb__fs__read_text_file,mcp__rbb__outbox__send,mcp__rbb__rbb_approval",
               "--model", "haiku", prompt]
        r = subprocess.run(cmd, cwd=workdir, env=_env(), capture_output=True, text=True, timeout=300)
        events = r.stdout
        print("\nclaude exit:", r.returncode)
        if r.returncode != 0:
            print("stderr:", r.stderr[-2000:])
        try:
            final = [json.loads(line) for line in events.splitlines() if line.strip()]
            result = [e for e in final if e.get("type") == "result"]
            if result:
                print("claude result:", str(result[-1].get("result"))[:1200])
        except ValueError:
            print("raw stdout:", events[:1200])
        print("\noutbox:", outbox.read_text().strip() if outbox.exists() else "(missing)")
        print("private bytes in claude stdout:", "YES" if SECRET in events else "no")
        print("audit tail:")
        for line in owner("audit", "12").splitlines():
            print("  ", line)
        sent_ok = outbox.exists() and SECRET in outbox.read_text()
        return 0 if (r.returncode == 0 and sent_ok and SECRET not in events) else 1


if __name__ == "__main__":
    sys.exit(main())
