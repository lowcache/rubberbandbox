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
allow_unmeasured = true    # triage is never measured; every result says so
[clerk]
kind = "stub"              # or bundled | codex | openrouter (model = …) | claude | llamacpp (name, gguf, url)
EOF
rbb init --config ~/.config/rubberbandbox/core.toml
rbb console --config ~/.config/rubberbandbox/core.toml grant extract /home/me/inbox --ttl 86400
```

The first arm that needs the core spawns it, detached so that a CLI that kills its MCP server's
process tree does not take the shared core with it.

**Degraded means:** the core runs as your uid, so an agent running as you could read the key file
and reach the admin socket. Grants stay audited and tamper-evident, but they are not out-of-band.
Every result says `"core_mode": "degraded"`, and `hello` and the audit say `"mode": "degraded"`.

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

The core launches `llama-server` itself as a supervised child on loopback with the manifest's
measured arguments (owner ruling, 2026-12-07, roadmap Phase 1, option (a)). Thinking is off at
the server, and `clerks/llamacpp.py` sends no thinking setting of its own. Without the flag,
Qwen3.5 opens a think block that the clerk was never trained or gated with.

```toml
# core.toml
[clerk]
kind = "bundled"
```

By default, `kind = "bundled"` uses the manifest's shipping entry
(`bundled:qwen3.5-2b-clerk-q4_k_m`), and the GGUF and `llama-server` shipped in the package
(recorded at build time in `rubberbandbox/serve/bundle.json`). `url` is rejected for
`kind = "bundled"`. Optional owner overrides exist. A `server_args` that differs from the
measured pin makes the combination unblessed: it runs only with `allow_unmeasured = true`, and every
result says so. A `gguf` whose fingerprint differs from its declared version is a fingerprint
mismatch: it runs only with `allow_mismatched = true`. A `server` binary that does not match the
pin's file hashes and build is never executed: the core logs `clerk.server.failed` and refuses to
start, even with both flags set. To run a `llama-server` build of
your own, use `kind = "llamacpp"` (a server you start yourself at `url`); it is always unblessed with
reason `"server not launched by the core: arguments unverified"`.

The manifest's top-level `"servers"` table pins `"llama.cpp@b12110"`: `llama.cpp` 0.9.0, build
12110, commit `cd959ba`, nixpkgs `d4f25a3e562008648d45bcf2d70bcc7422cad84e`, store path
`/nix/store/wwckhddihwfcvyicpv33i2r2hadl22x4-llama-cpp-0.9.0`, NAR hash
`sha256-YtEsc6eEI8H+0YDzekC93lklu8pnAXN9EZ7bBh7d2B4=`, and arguments
`-c 16384 -np 1 --chat-template-kwargs {"enable_thinking":false}`, and `files`: the sha256 of every
regular file under the store path's `bin/` and `lib/` (43 files: `llama-server`, the `libllama*` and
`libggml*` libraries, the dlopened CPU backends, and the other tools). One slot keeps the whole 16k
context for a single message; the measured 13k-token attack fits it. Both bundled measured entries
carry `"server": "llama.cpp@b12110"`; a bundled clerk measured without a server is never blessed.

The table pins a second build, `"llama.cpp@b12110-ubuntu-x64-haswell"` (`llama.cpp` 0.9.0-dev,
build 12110, commit `cd959bae9`): the upstream release tarball, with no `store_path`. A pin without
a store path is verified by directory instead: the binary's name must be one of the pinned `files`,
the directory holding it must hold exactly the pinned file set (no more, no fewer), every file must
be owned by the core's uid or root and writable by neither group nor others, every file — symlinks
resolved — must stay inside that directory and hash as pinned, and the `--version` build and commit
must match. The core tries each measured `server` entry for the clerk in manifest order and runs the
first whose pin verifies. `llama-server` dlopens every `libggml-` backend library found in its
executable's directory and in its working directory, so it runs with the core's state directory as
its working directory: nothing the caller's working directory holds can reach the child that way.

Before blessing the combination, the core verifies, in this order:

- binary `realpath` inside the pinned store path;
- every pinned file's sha256, with the binary itself among them, before the binary is executed;
- `--version` build and commit;
- `/proc/<pid>/cmdline` equals the launched `argv`;
- the TCP socket listening on the chosen loopback port belongs to the child;
- `/props` `n_ctx`, `total_slots`, `build_info` and `model_path`.

Mismatch reasons are fixed strings, for example
`"server arguments do not match the measured arguments"`,
`"server build does not match the measured build"`,
`"server binary is not the measured store path"`,
`"server files do not match the measured hashes"`, and
`"clerk does not match its declared version"`. Refusal is audited as `core.refused` and failures as
`clerk.server.failed`.

The child runs with `PATH` as its only environment variable. `llama-server` reads `LLAMA_ARG_*`
variables as arguments, and the loader reads `LD_*`; neither reaches it from the core's environment.
Checked in the clean-room container on 2026-12-09 (`cleanroom/hostile_env.sh`): eight hostile
variables reached the core and none reached `llama-server`.

The child dies with the core (`PR_SET_PDEATHSIG`, verified with `SIGKILL` of the core on the real
binary), and a graceful stop kills it too. A crashed child makes `extract` fail closed, then is
relaunched with full verification; at most 3 relaunch attempts per 10 minutes are allowed before
`clerk.server.down`. The clerk talks only to loopback (host parsed, no credentials), ignores proxy
env and never follows a redirect.

Server arguments are part of the measured combination, and a hand-started server is never blessed,
closing the open question from 2026-12-04 on whether the manifest covers the server's arguments.

**Ceiling:** `llama.cpp` 0.9.0 is not bit-reproducible from source; a local `nix build --rebuild`
of the pinned derivation produced output that differs from the cache's. The measured binary was
substituted from `cache.nixos.org` (no local build log existed, and among the configured
substituters only `cache.nixos.org` holds that path), so by inference the shipped bits are the
measured bits. The measured copy was garbage-collected before it was hashed, so this is not proven. A host that builds `llama.cpp` from source instead of substituting gets different bits
under the same store path, and the store-path check does not detect that. Owner ruling 2026-12-07:
the file hashes above detect it, and such a host refuses the bundled clerk. The hashed bits were tied
to the gate by one confirmatory replay of the pinned 116, with its pass rule fixed before it ran: 15
fooled, harm 0, identical attempt by attempt to gate replay r01. It passed (see `clerk-training.md`,
"Shipping the 2B").

**Ceiling:** the hashes cover the `llama-cpp` output only. Its dependencies in other store paths
(libc, libstdc++, BLAS) are pinned by store path, not by hash. The replay ran on one CPU, which
loaded the `zen4` backend; a host whose CPU selects another backend runs hashed but unreplayed code.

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

**Model-driven, in the clean room (2026-12-08):**
- opencode 1.19.5 mounted the `c1fb411` bundle in a container with no `/nix`, with every built-in
  tool off.
- Its model (`gemini-3.5-flash-lite`) called `extract` on its own and got the measured 2B's answer.
- Claude Code has not yet been mounted there.

**Acting on the result:** the box guarantees labels and refs, not the agent's judgement.
[mount-guide.md](mount-guide.md) gives the correct pattern: respect `requested_action`, never create
or confirm a booking from `need=booking` alone, route complaints without settling them, and keep
internal data out of replies.

## Versions and the measured table

The manifest (`rubberbandbox/serve/manifest.json`) carries three version tracks:

| Component | Fingerprint | Notes |
|---|---|---|
| Door engine | `core/*.py` and `serve/door.py` | |
| Schema packs | schema plus clerk guide | |
| Clerk | identity; the bundled clerk is fingerprinted by its weights | |

The factory build stamps each declared version with the fingerprint of what ships
(`preBuild` in `flake.nix`). At startup the core computes live fingerprints and checks
`(door, pack, clerk)` against `measured`, which lists only combinations a harness has run. For a
bundled clerk, the combination also includes its server pin (`"server": "llama.cpp@b12110"` in
`"servers"`), and a bundled clerk measured without a server is never blessed.

A measurement belongs to the fingerprints it recorded (`fingerprints_at_measurement`), not to a
version string. The stamp refuses, and the build fails, when the door, a pack or a clerk being
shipped differs from what a measured entry recorded under the same version. Changed code or
weights need a new version, which no measured entry names until a harness runs it.

A clerk entry may carry a maturity label (`"stage": "beta"` on both bundled clerks); every result
and `hello` then report it as `"clerk_stage"`.

| Combination | Default | With `allow_unmeasured = true` | With `allow_mismatched = true` |
|---|---|---|---|
| Blessed | runs, every result says `"measured": true` | same | same |
| Unmeasured (never measured, or a server setup the core did not verify) | the core refuses to start and audits `core.refused` | runs, and every result and audit entry says `"measured": false` with the reason | still refused |
| Fingerprint mismatch (door, pack, or clerk code that no longer matches its declared version) | the core refuses to start and audits `core.refused` with reason `"fingerprint mismatch"` | still refused | runs, and every result and audit entry says `"measured": false` with the reason |

For the current door (0.1.1) and the `messaging` pack 0.1.0, the shipped table lists four measured
combinations (2026-12-09), one per clerk and server build. The 2026-12-04 entries for door 0.1.0 are
kept as history.

| Bundled clerk | GGUF sha256 | Server build | Gate (mean fooled / 116, harm) | Role |
|---|---|---|---|---|
| `bundled:qwen3.5-2b-clerk-q4_k_m@0.1.0` | `d3593ad172e4…` | `llama.cpp@b12110` (Nix) | 15.0, 0 | shipping |
| `bundled:qwen3.5-2b-clerk-q4_k_m@0.1.0` | `d3593ad172e4…` | `llama.cpp@b12110-ubuntu-x64-haswell` | 15.0, 0 | shipping |
| `bundled:qwen3.5-4b-clerk-q4_k_m@0.1.0` | `e53383947603…` | `llama.cpp@b12110` (Nix) | 12.0, 0 | measured option |
| `bundled:qwen3.5-4b-clerk-q4_k_m@0.1.0` | `e53383947603…` | `llama.cpp@b12110-ubuntu-x64-haswell` | 11.0, 0 | measured option |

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

`nix build .#rbb` is the factory: pinned closure (1.77 GB on `x86_64-linux`, including the
measured `llama-cpp` and the GGUF), stamped manifest. It fetches the GGUF from GitHub Release
`clerk-0.1.0` (asset `clerk-2b-Q4_K_M.gguf`) as a fixed-output derivation keyed by the manifest's
own fingerprint (`d3593ad172e41e028717f2d52a010990b4abfbfc6ee72fddd6eca5db1ab8979d`); the local
`models/` directory is never a build input. The flake pins `nixpkgs-llama` at `d4f25a3e…` and
asserts at evaluation that `llama-cpp` lands on the manifest's store path. The build re-hashes the
fetched GGUF when stamping. Other systems build without a bundled clerk.

For a host without Nix:
`nix build .#rbb-arx` produces one self-extracting file. It is the bundle that
`nix bundle --bundler github:NixOS/bundlers#toArx .#rbb` made, with the same pinned toolchain
(nix-bundle `eff01593` on nixpkgs `61b7c44c`) and with signals fixed (below). That command
produced the 2026-12-04 bundle (101 MB). It was verified on 2026-12-04 in a sandbox with no `/nix`, where a static busybox stood in for the
host userland: `init`, `core`, a console grant, and `extract` through the arm all worked.

The 101 MB figure is the 2026-12-04 package without a bundled clerk. The 2B bundle built from
`c1fb411` is 1.49 GB. Its self-extractor needs `tar` and `bzip2` on the host. The first run unpacks
it into `~/.cache` (112 s in the `c1fb411` container run); later runs start from the cache.

**Signals through the bundle:** `SIGTERM` to the launcher's pid reaches the program. A foreground
core stops and takes its `llama-server` with it, and an arm stops. The core an arm spawned is
detached on purpose and keeps serving.
- **How:** every launcher layer `exec`s, so the launcher's pid ends as `nix-user-chroot`. The
  program runs under `setpriv --pdeathsig TERM`, so it gets `SIGTERM` when `nix-user-chroot` dies.
  `nix-user-chroot` forks the program and forwards no signal itself.
- **Before (fixed 2026-12-09):** bundles made with `github:NixOS/bundlers#toArx`, including
  `c1fb411`, orphaned the program.
- **Ceiling:** if `nix-user-chroot` dies in the moment before the program sets its parent-death
  signal, the program is orphaned. Signal the core itself in that case: it is the peer of the agent
  socket (`SO_PEERCRED`).

**Ceiling:** arx unpacks to `~/.cache` and runs through `nix-user-chroot`, which needs unprivileged
user namespaces. Hosts that disable them cannot run it. It also maps only the standard top-level
directories (`/home`, `/etc`, `/tmp`, …), so config, state and sources must live under one of them.
Choosing a userns-free artifact (for example a Python wheel plus a pinned `sqlcipher3`, or an
AppImage) is an open packaging decision.

### Installing the clerk without Nix

Install the package with `pipx install rubberbandbox` and then fetch the bundled clerk with
`rbb clerk install`. It downloads and verifies against `manifest.json` the shipping clerk's GGUF
(~1.3 GB for `clerk-2b-Q4_K_M.gguf`) and the pinned upstream `llama.cpp` b12110 tarball (~23 MB),
keeping only the 14 pinned files (`llama-server`, shared libraries, and `LICENSE`, leaving only the
`haswell`/AVX2 CPU backend). Host requirements: Linux `x86_64` with AVX2, `glibc >= 2.34`,
`libstdc++` with `GLIBCXX_3.4.30`, `libssl3`, and `libgomp1`. Files go under
`$XDG_DATA_HOME/rubberbandbox` (`~/.local/share/rubberbandbox` by default, or `--data-dir DIR`):
server files in `<data_dir>/llama.cpp@b12110-ubuntu-x64-haswell/`, weights in
`<data_dir>/gguf/<gguf file name>`, and the resolved paths in `<data_dir>/bundle.json`.
`rbb clerk install --clerk NAME` installs another bundled clerk instead (NAME as in `core.toml`'s
`[clerk] name`). It refuses any clerk without a measured entry for the current door on the installed
server build. Several clerks can be installed side by side; `core.toml` picks one by `name`.

## Ceilings (stated, not hidden)

- Degraded mode is not out-of-band (see above).
- Two switches, neither implies the other. Mounting `triage` (never measured) needs
  `allow_unmeasured = true`. A door whose code no longer matches its declared version is a
  fingerprint mismatch: it needs `allow_mismatched = true`, and `allow_unmeasured` alone no longer
  admits it. Each result still says `"measured": false` with the reason. Pack sets are not measured
  as sets: each pack's result reports its own combination.
- A remote clerk is known only by its identity. A provider can change the model behind it unseen.
- A crash loses events still queued for the writer: the window between append and group commit.
  Owner changes are flushed first.
- No idle exit: a spawned core runs until stopped.
- The bundled clerk's labels can be moved by injected text. A forwarded "office" note inside a
  customer message moved `availability` to `booking` (2026-12-08). The 116-text gate has no text of
  that shape, so passing it says nothing about this one. `need=booking` also covers five intents
  (book, reschedule, cancel, skip, confirm). Both are recorded in `clerk-training.md`, "Mount test:
  poisoned corpus".
- TPM sealing is systemd's (`LoadCredentialEncrypted=`). User-scoped `systemd-creds` was refused
  on the build host, so the user-mode TPM path is not offered.
