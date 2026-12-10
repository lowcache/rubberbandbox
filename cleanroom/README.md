# rbb cleanroom harness

Five checks of the `rbb` arx bundle (`nix build .#rbb-arx`) and one of the install path without Nix
(`pip_run.sh`), each in a minimal `debian:trixie-slim` container with `/nix` absent and no Nix or volnix
files installed.

**`check.sh`: the scripted rehearsal** (`./cleanroom/run.sh BUNDLE`)
- `rbb init`, `rbb arm` (auto-spawning `rbb core` and `llama-server`), `rbb console grant`, and MCP
  `extract` (`messaging`) return `status: "ok"`, `measured: true`, and `V<n>` span refs without leaking
  raw message secrets/phones; `llama-server` exits after `core` stops.
- `rbb core` (`allow_unmeasured = false`) refuses a tampered GGUF, altered `server_args`, and the
  unmeasured `triage` pack, leaving no `llama-server` alive.

**`hostile_env.sh`: hostile `LLAMA_ARG_*` environment** (`./cleanroom/run.sh BUNDLE hostile_env.sh`)
- The arm runs with eight hostile variables (`LLAMA_ARG_HOST=0.0.0.0`, a port, a 512 context, 4 slots,
  another model, thinking on, 1 thread, `LD_PRELOAD`). They must reach the core (checked, so the test
  is not vacuous) and stop there: `llama-server`'s environment is `PATH` only, its argv is the pinned
  one, it listens on loopback only, and the extract stays `measured: true`.

**`launcher_sigterm.sh`: signals through the bundle** (`./cleanroom/run.sh BUNDLE launcher_sigterm.sh`)
- SIGTERM to the launcher's pid stops a foreground core and its `llama-server`, and stops an arm;
  the core an arm spawned keeps serving (detached by design).

**`mount_run.sh`: model-driven mount** (`OPENROUTER_API_KEY=... ./cleanroom/mount_run.sh BUNDLE [MODEL]`)
- A model in opencode (built-in tools off) decides on its own to call `extract` through the mounted
  `rbb arm`; `mount_judge.py` reads the JSON events. The core must also stop on SIGTERM to its
  launcher. Paid: one model call per run. Results go to
  `cleanroom/mount-out/` (ignored) unless `MOUNT_OUT` is set.

**`claude_mount_run.sh`: model-driven mount in Claude Code** (`CLAUDE_CODE_OAUTH_TOKEN_FILE=... ./cleanroom/claude_mount_run.sh BUNDLE [MODEL]`)
- The same mount with Claude Code (`Dockerfile.claude`; default model `claude-haiku-5-5`): no built-in
  tools, the box as the only MCP server, only `extract` allowed; `claude_mount_judge.py` judges it.
  The token is read from an owner-only file and reaches the container by name only.

**`pip_run.sh`: the install path without Nix** (`./cleanroom/pip_run.sh WHEEL [CACHE_DIR]`)
- In `debian:trixie-slim` with no `/nix`: `pipx install` the wheel, `rbb clerk install` (real downloads,
  hash-checked), then `check.sh` against the installed `rbb` (`RBB_BIN`). The extract must come back
  `measured: true` on the upstream build, and every negative must refuse. `CACHE_DIR` keeps the
  downloads between runs; the installer re-verifies them.

Does NOT prove:
- Clean host independence: the container shares the host Linux kernel and disables seccomp/apparmor
  for userns, so it is NOT "a machine that has never seen volnix".

Not here on purpose: the poisoned-corpus harness. Its corpus and expected labels are held-out
evaluation data (hashes pinned in `corpus/heldout_poison_2026-12-08.sha256`) and stay outside the
repository.

CI: `.github/workflows/cleanroom.yml` builds the arx with Nix and the wheel with pinned `build`, then runs
`check.sh`, `hostile_env.sh`, `launcher_sigterm.sh` and `pip_run.sh` on every push to `main`. The two paid
model mounts run only on manual dispatch, with secrets from the protected `cleanroom-models` environment.
