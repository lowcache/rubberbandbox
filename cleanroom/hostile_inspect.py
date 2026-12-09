#!/usr/bin/env python3
"""Inspect the live llama-server under a hostile environment: one 'PASS|FAIL name detail' line per check."""
import os

HOSTILE = ("LLAMA_ARG_", "LD_PRELOAD")
EXPECTED = ["LD_PRELOAD", "LLAMA_ARG_CHAT_TEMPLATE_KWARGS", "LLAMA_ARG_CTX_SIZE", "LLAMA_ARG_HOST", "LLAMA_ARG_MODEL",
            "LLAMA_ARG_N_PARALLEL", "LLAMA_ARG_PORT", "LLAMA_ARG_THREADS"]  # every one hostile_env.sh sets


def proc(pid, name, mode="rb"):
    with open(f"/proc/{pid}/{name}", mode) as f:
        return f.read()


def env_keys(pid):
    return sorted({e.split(b"=", 1)[0].decode() for e in proc(pid, "environ").split(b"\0") if e})


servers = []
for p in filter(str.isdigit, os.listdir("/proc")):
    try:
        if b"llama-server" in proc(p, "cmdline") and proc(p, "stat", "r").rsplit(")", 1)[1].split()[0] != "Z":
            servers.append(p)
    except OSError:
        pass

out = []
if len(servers) != 1:
    out.append(("FAIL", "one_server", f"found {servers}"))
else:
    pid = servers[0]
    args = [a.decode() for a in proc(pid, "cmdline").split(b"\0") if a]
    parent = proc(pid, "stat", "r").rsplit(")", 1)[1].split()[1]
    pkeys = env_keys(parent)
    reached = [k for k in pkeys if k.startswith(HOSTILE)]
    out.append(("PASS" if reached == EXPECTED else "FAIL", "hostile_reached_core",
                f"core pid {parent} environment holds {reached} (the test is not vacuous)"))
    keys = env_keys(pid)
    out.append(("PASS" if keys == ["PATH"] else "FAIL", "server_env_path_only", f"llama-server {pid} environment keys {keys}"))
    joined = " ".join(args)
    want = ["-c 16384", "-np 1", '--chat-template-kwargs {"enable_thinking":false}']
    missing = [w for w in want if w not in joined]
    bad = [b for b in ("/tmp/evil.gguf", "8089", "0.0.0.0", '"enable_thinking":true', " 512") if b in joined]
    out.append(("PASS" if not missing and not bad else "FAIL", "server_args_pinned",
                f"missing {missing} hostile {bad} argv {args[1:]}"))
    listen = []
    for table in ("tcp", "tcp6"):
        try:
            rows = proc(pid, f"net/{table}", "r").splitlines()[1:]
        except OSError:
            continue
        for r in rows:
            f = r.split()
            if f[3] == "0A":  # LISTEN
                addr, port = f[1].rsplit(":", 1)
                listen.append((addr, int(port, 16)))
    loop = {"0100007F", "00000000000000000000000001000000"}
    wide = [l for l in listen if l[0] not in loop]
    out.append(("PASS" if listen and not wide and all(p != 8089 for _, p in listen) else "FAIL", "server_loopback_only",
                f"listening {listen}"))

for verdict, name, detail in out:
    print(verdict, name, detail.replace("\n", " "))
