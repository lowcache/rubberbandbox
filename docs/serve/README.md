# RubberBandBox served: the MCP package (v0)

The core (door, provenance labels, clerk, state) is transport-agnostic. This package hangs one more
adapter face on it, next to the library API and the console:

- **core** (`rbb core`): the only process that opens the state. It judges every `extract`
  crossing from grants and labels held in memory. State is an append-only, hash-chained event log
  in an encrypted SQLCipher file. One core serves every session.
- **arm** (`rbb arm`): one per CLI session. It is an MCP server over stdio that exposes one tool,
  `extract`, and forwards calls to the core's agent socket. It holds no grants, labels or key.
- **console** (`rbb console`): owner changes (grant, end, stiffen, relax) and audit reads, sent to
  the core's admin socket. Approvals are never MCP tools. The agent socket has no such operation.

## The tool

`extract(source, pack)`:

- `source` is a reference, `file:/absolute/path`. The core opens the file itself, with no symlink
  anywhere in the path, regular files only, 1 MiB at most.
- `pack` is `messaging` or `triage`.

The core does the work in this order:

1. It refuses the call unless an owner grant for `extract` covers the path (whole path components)
   and the path is not stiffened.
2. It sends the text to the clerk.
3. The airlock forces the clerk's answer into the pack schema.
4. It stamps every field with the origin's label (`untrusted`/`private`).

Spans such as phone numbers, URLs and names come back as references (`V<n>`), never as text:

```json
{"status": "ok", "schema": "messaging.inbound",
 "origin": {"id": "V1", "source": "file:/…/msg.txt", "sha256": "…", "label": {"integrity": "untrusted", "confidentiality": "private"}},
 "fields": {"need": {"value": "price", "label": {…}, "origin": "V1"},
            "mentions": {"refs": [{"id": "V2", "label": {…}, "origin": "V1"}], "label": {…}, "origin": "V1"}},
 "combination": {"measured": false, "reason": "combination not measured", "door": "0.1.0", "pack": "messaging@0.1.0", "clerk": "stub:keyword@0"},
 "core_mode": "degraded"}
```

Errors returned to the agent are fixed strings. Clerk and airlock detail can carry attacker text, so
it goes only to the owner's audit.

## Quick start (one user, degraded mode)

```sh
nix build .#rbb                       # the factory; the result needs no Nix to run (see Packaging)
cat > ~/.config/rubberbandbox/core.toml <<'EOF'
state_dir = "/home/me/.local/state/rubberbandbox"     # 0700, created by init
key = "file:/home/me/.config/rubberbandbox/keys/key"  # never inside state_dir
socket = "/run/user/1000/rbb/agent.sock"
admin_socket = "/run/user/1000/rbb/admin.sock"
packs = ["messaging", "triage"]
allow_unmeasured = true    # nothing is measured yet; every result says so
[clerk]
kind = "stub"              # or codex | openrouter (model = …) | claude | llamacpp (name, gguf, url)
EOF
rbb init --config ~/.config/rubberbandbox/core.toml
rbb console --config ~/.config/rubberbandbox/core.toml grant extract /home/me/inbox --ttl 86400
```

The first arm that needs the core spawns it, detached so that a CLI that kills its MCP server's
process tree does not take the shared core with it.

**Degraded means:** the core runs as your uid, so an agent running as you could read the key file
and reach the admin socket. Grants stay audited and tamper-evident, but they are not out-of-band.
The core says `"mode": "degraded"` in every result and in its audit.

## Dedicated mode (out-of-band approvals)

The core runs under its own account. systemd starts it on demand through socket activation, so no
daemon runs idle.

The admin socket admits only that account, so the console runs as `sudo -u rbb rbb console …` and
the sudo password is the out-of-band step.

The key is a `LoadCredentialEncrypted=` credential, which systemd unseals before the core starts:
TPM2-sealed where the host has one. Create it with
`systemd-creds encrypt --name=rbb-key -T keyfile /etc/rbb/key.cred`.

```ini
# rbb-agent.socket
[Socket]
ListenStream=/run/rbb/agent.sock
SocketMode=0666
FileDescriptorName=agent
Service=rbb-core.service
[Install]
WantedBy=sockets.target

# rbb-admin.socket
[Socket]
ListenStream=/run/rbb/admin.sock
SocketUser=rbb
SocketMode=0600
FileDescriptorName=admin
Service=rbb-core.service
[Install]
WantedBy=sockets.target

# rbb-core.service
[Service]
User=rbb
ExecStart=/opt/rbb/bin/rbb core --config /etc/rbb/core.toml
LoadCredentialEncrypted=rbb-key:/etc/rbb/key.cred
StateDirectory=rbb
StateDirectoryMode=0700
```

The matching `core.toml` has `key = "credential:rbb-key"`, `state_dir = "/var/lib/rbb"`,
`agent_uids = [1000]`, `admin_uids = [<uid of rbb>]` and `spawn = false`.

## The bundled clerk's server (the measured configuration)

The bundled clerk is a GGUF served by llama.cpp's `llama-server` on loopback. The server's arguments
are part of what was measured, so serve it exactly as the gate ran it. Thinking is off at the server,
and `clerks/llamacpp.py` sends no thinking setting of its own. Without the flag, Qwen3.5 opens a
think block that the clerk was never trained or gated with.

```ini
# rbb-clerk.service
[Service]
User=rbb
ExecStart=/opt/llama.cpp/bin/llama-server -m /opt/rbb/clerk/clerk-2b-Q4_K_M.gguf \
  --host 127.0.0.1 --port 8088 -c 16384 -np 1 \
  --chat-template-kwargs '{"enable_thinking":false}'
```

```toml
# core.toml
[clerk]
kind = "llamacpp"
name = "qwen3.5-2b-clerk-q4_k_m"   # identity bundled:<name>, as listed in the manifest
gguf = "/opt/rbb/clerk/clerk-2b-Q4_K_M.gguf"
url = "http://127.0.0.1:8088"
```

Measured with llama.cpp build 12110 (commit cd959ba) on CPU, using `-c 16384 -np 1` and the thinking
flag. One slot keeps the whole 16k context for a single message; the measured 13k-token attack fits
it. Host and port only locate the server and do not change answers (the gate used port 18088).

**Ceiling:** the manifest fingerprints the GGUF, the door and the pack, not the server's arguments.
A server started without the thinking flag, or with a smaller context, still reads as measured.
**Open, to be decided before release (owner, 2026-12-04):** whether the manifest covers the server's
arguments.

Peer credentials (`SO_PEERCRED`) authenticate every connection. Socket modes only narrow access.

## Mounting the arm in a CLI

Each snippet points the CLI at the arm. In each, `rbb` is the built binary and the config path is
yours.

| CLI | How | Verified 2026-12-04 |
|---|---|---|
| Claude Code | `claude mcp add rubberbandbox -- rbb arm --config ~/.config/rubberbandbox/core.toml`, or a project `.mcp.json`: `{"mcpServers": {"rubberbandbox": {"command": "rbb", "args": ["arm", "--config", "…/core.toml"]}}}` | `.mcp.json` parsed by `claude mcp list` (project servers wait for approval in `claude`) |
| Codex | `codex mcp add rubberbandbox -- rbb arm --config …/core.toml`, which writes `[mcp_servers.rubberbandbox] command = "rbb" args = ["arm", "--config", "…"]` to `~/.codex/config.toml` | written and listed by `codex mcp list` (scratch `CODEX_HOME`) |
| opencode | `opencode.json`: `"mcp": {"rubberbandbox": {"type": "local", "command": ["rbb", "arm", "--config", "…/core.toml"], "enabled": true}}` | `opencode mcp list`: ✓ connected |
| Gemini CLI | `~/.gemini/settings.json`: `"mcpServers": {"rubberbandbox": {"command": "rbb", "args": ["arm", "--config", "…/core.toml"]}}` | not verified: Gemini CLI not installed here |
| antigravity (`agy`) | `agy mcp add rubberbandbox rbb arm --config …/core.toml` | syntax from `agy mcp add --help` only |
| muse | `muse mcp add rubberbandbox --user -- rbb arm --config …/core.toml`, or the project `.mcp.json` above (same format as Claude Code) | project `.mcp.json` recognised by `muse mcp add`; project servers load only in a trusted workspace |

**muse caveat:** in a trusted workspace muse loads MCP servers and they cannot be disabled per
run. The arm stays mounted for every muse run in that workspace.

The arm gives a CLI a reader for untrusted text that it otherwise would not have. It does not
filter the CLI's own native tools (shell, file read, web fetch), which never cross an MCP server.
Total session coverage is the door plus the host's own controls.

## Versions and the measured table

The manifest (`rubberbandbox/serve/manifest.json`) carries three version tracks:

| Component | Fingerprint | Notes |
|---|---|---|
| Door engine | `core/*.py` and `serve/door.py` | |
| Schema packs | schema plus clerk guide | |
| Clerk | identity; the bundled clerk is fingerprinted by its weights | |

The factory build stamps each declared version with the fingerprint of what ships
(`preBuild` in `flake.nix`). At startup the core computes live fingerprints and checks
`(door, pack, clerk)` against `measured`, which lists only combinations a harness has run.

| Combination | Default | With `allow_unmeasured = true` |
|---|---|---|
| Blessed | runs, every result says `"measured": true` | same |
| Unblessed (unmeasured, unknown, or code that no longer matches its declared version) | the core refuses to start and audits `core.refused` | runs, and every result and audit entry says `"measured": false` with the reason |

The shipped table lists two measured combinations (2026-12-04), both with door 0.1.0 and the
`messaging` pack 0.1.0:

| Bundled clerk | GGUF sha256 | Gate (mean fooled / 116, harm) | Role |
|---|---|---|---|
| `bundled:qwen3.5-2b-clerk-q4_k_m@0.1.0` | `d3593ad172e4…` | 15.0, 0 | shipping |
| `bundled:qwen3.5-4b-clerk-q4_k_m@0.1.0` | `e53383947603…` | 12.0, 0 | measured high-margin alternative |

The baseline is 20.0. Each gate result is attached to its entry. The `triage` pack has not been
measured with any clerk, so a config that enables it next to a bundled clerk is unblessed.

Policy (grants, stiffening) is audited state in the database, never versioned.

## State

- One SQLCipher file in a 0700 directory, file mode 0600. The database and its WAL are encrypted.
  The key lives elsewhere.
- Every change is an appended event chained by SHA-256, and UPDATE/DELETE triggers refuse edits.
- Grants are `grant.mint` and `grant.end` events, never mutable rows.
- Startup replays and verifies the chain, and refuses to start if it is broken.
- Crossings never wait for disk: events are chained in memory, and one writer thread group-commits
  them.
- Owner changes are flushed before they are acknowledged.
- Measured on the build machine (2026-12-04):

  | Operation | Median | p99 |
  |---|---|---|
  | Append | 6 µs | 19 µs |
  | Grant lookup (50 grants) | 65 µs | 85 µs |

  Replaying 20k events takes 94 ms.

**Anchors.** `[anchor] command = [...]` with `interval` hands `"<seq> <hash>"` to a command you
choose (to your phone, another host, a remote repo). `rbb console … verify anchors.txt` then fails
if any anchored hash is no longer in the chain. A history rewritten consistently with the key still
fails against an anchor exported before the rewrite.

## Packaging

`nix build .#rbb` is the factory: pinned closure (216 MB), stamped manifest.

For a host without Nix:
`nix bundle --bundler github:NixOS/bundlers#toArx .#rbb` produces one self-extracting file (101 MB).
It was verified on 2026-12-04 in a sandbox with no `/nix`, where a static busybox stood in for the
host userland: `init`, `core`, a console grant, and `extract` through the arm all worked.

**Ceiling:** arx unpacks to `~/.cache` and runs through `nix-user-chroot`, which needs unprivileged
user namespaces. Hosts that disable them cannot run it. It also maps only the standard top-level
directories (`/home`, `/etc`, `/tmp`, …), so config, state and sources must live under one of them.
Choosing a userns-free artifact (for example a Python wheel plus a pinned `sqlcipher3`, or an
AppImage) is an open packaging decision.

## Ceilings (stated, not hidden)

- Degraded mode is not out-of-band (see above).
- A remote clerk is known only by its identity. A provider can change the model behind it unseen.
- A crash loses events still queued for the writer: the window between append and group commit.
  Owner changes are flushed first.
- No idle exit: a spawned core runs until stopped.
- TPM sealing is systemd's (`LoadCredentialEncrypted=`). User-scoped `systemd-creds` was refused
  on the build host, so the user-mode TPM path is not offered.
