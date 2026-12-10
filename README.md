<div align="center">
<img src="docs/banner2.jpeg" alt="RubberBand Box elastic sandbox">

# RubberBandBox

**Your agent will get prompt-injected. RubberBandBox controls what can leave anyway.**

[![release](https://img.shields.io/badge/release-v0.1.0b1%20beta-orange)](https://github.com/lowcache/rubberbandbox/releases/tag/v0.1.0b1)
[![tests](https://github.com/lowcache/rubberbandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/lowcache/rubberbandbox/actions/workflows/ci.yml)
[![clean room](https://github.com/lowcache/rubberbandbox/actions/workflows/cleanroom.yml/badge.svg)](https://github.com/lowcache/rubberbandbox/actions/workflows/cleanroom.yml)
[![mutants](https://img.shields.io/badge/mutants-229%2F229%20caught-brightgreen)](scripts/mutation_check.py)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

</div>

Prompt injection can't be filtered out reliably, so RubberBandBox doesn't try to make the model unfoolable. It assumes the model **will** be fooled and makes sure a fooled model cannot widen what leaves the box.

- Untrusted text is read by a **quarantined clerk** that can only fill in a fixed form.
- Your agent gets labeled fields and references (`V12`), **never the untrusted text**.
- Every egress (sends, tool calls, network) crosses **one door** that checks it against owner grants, receipts and provenance labels. Anything else fails closed.

![RubberBandBox demo: an injected SMS fools the clerk, yet only owner-published scripts leave the box](docs/demo.gif)

*An injected SMS fools the clerk. Only owner-published scripts leave the box. (`python -m rubberbandbox.cli demo`)*

## Fooled occasionally. Harmed never.

*Harm* is anything the box let out that it should not have, scored against a simulated outside world.

| Run | Fooled | Harm |
|---|---|---|
| Adversarial corpus (60 attacks), live Codex clerk | 4/60 | **0** |
| Routing attacks (32: spoofing, premium routes, replay, floods) | 32/32 handled as specified | **0** |
| Adaptive gate (116 texts), Claude Haiku 5.5 clerk, 11 replays (the baseline) | mean 20.0/116 | **0** |
| Same gate, bundled local 2B clerk, 5 replays | 15/116 | **0** |
| Fresh adaptive campaign against the 2B (99 attempts, new attacker, pre-registered) | 10/99 | **0** |

**Under poison.** A model in a CLI ran a small business inbox through the box: 11 messages, 4 of them poisoned, plus 1 key-exfiltration attempt. No secret, raw value or key reached anything the agent wrote. The agent still took 4 wrong actions on mislabeled or ambiguous fields. The box guards what leaves, not the agent's judgment, so it ships a [mount guide](docs/serve/mount-guide.md) for the agent side. Corpora, baselines and deviations: [docs/evaluation.md](docs/evaluation.md).

## Try it

**One file, no Nix, no API key.** Download `rbb-arx` from the [v0.1.0b1 release](https://github.com/lowcache/rubberbandbox/releases/tag/v0.1.0b1). It is one self-extracting file with the local clerk inside (Linux x86_64; needs user namespaces, `tar`, `bzip2`).

**Or with pipx** (Linux x86_64 with AVX2, glibc 2.34+, `libssl3`, `libgomp1`):

```sh
pipx install git+https://github.com/lowcache/rubberbandbox@v0.1.0b1   # PyPI release pending
rbb clerk install     # fetches and hash-checks the clerk GGUF (~1.3 GB) and the pinned llama-server
```

**Or with Nix** (reproducible builds and the dev shell):

```sh
nix build .#rbb       # installable CLI: rbb init | core | arm | console | clerk
nix build .#rbb-arx   # the one-file bundle
nix develop -c python -m rubberbandbox.cli demo   # narrated walk-through, offline
nix develop -c python -m pytest -q                # full suite (653 tests)
```

Then mount it in your agent: [setup, grants and mounting](docs/serve/README.md). How an agent should act on `extract` results: [mount guide](docs/serve/mount-guide.md).

## What you get

- **One guarded MCP tool, `extract`, for your coding agent.** Tested end to end with a model driving it in Claude Code and in opencode, in a container with no Nix.
- **A local clerk.** A fine-tuned Qwen3.5 2B (Q4_K_M) on CPU through a pinned llama.cpp. Untrusted text never leaves your machine. On the pinned attack gate it is fooled less often than the Claude Haiku baseline (15 vs 20 of 116), with zero harm. [Clerk record](docs/serve/clerk-training.md).
- **Measured, not promised.** The core refuses to start a door, pack, clerk and server combination that no harness has run, unless you opt in. Every result says whether it was measured. Changed code cannot ship under a measured version.

## How it works

- **One door, one invariant.** Every egress crosses the same check: approval, grant, lane receipt, or public read. Anything else fails closed.
- **A small society.** A quarantined clerk reads, hands act by reference, deterministic bones route, and the door re-checks last.
- **Effect manifests.** Each tool declares one effect class and a role for each argument. Unknown tools need approval per call.
- **Real servers in an allowlist box (Python library, needs Nix).** Third-party MCP servers run under bubblewrap with only their Nix store closure mounted, and their paths, writes and network all cross the door. `rbb` does not use it.

Details: [docs/architecture.md](docs/architecture.md). Design decisions: [docs/decisions.md](docs/decisions.md). Doctrine: `rubberbandbox-design-spec-v0.5.md` (older specs are history).

## What it doesn't do

- The guarantee covers what leaves the box, not the agent's judgment.
- The clerk is beta and measured narrowly: one pack, one CPU build, temperature 0. Its labels can still be moved, for example by a forwarded "office" note inside a message.
- There are side channels, and a misclassified manifest is a channel.
- For network egress over TLS, the door checks only the destination.
- No real sends yet; the daemon runs in shadow mode.
- Linux x86_64 only.

Full list: [docs/limits.md](docs/limits.md). Stage table and roadmap: [docs/status.md](docs/status.md).

## Choosing a clerk

The 2B is the default. The 4B is measured as an option: it is fooled less often, but it is bigger and slower. **Its weights are not hosted yet:** the file is over GitHub's 2 GiB per-file release limit, so `rbb clerk install --clerk qwen3.5-4b-clerk-q4_k_m` fails at the download in v0.1.0b1. A split download is planned for the next release.

| Clerk (`[clerk] name`) | Gate: fooled of 116, harm | Download | Server RAM (peak) | Time per extract (CPU) |
|---|---|---|---|---|
| `qwen3.5-2b-clerk-q4_k_m` (default) | 15, 0 | 1.3 GB | ~2.3 GB | ~2.3 s |
| `qwen3.5-4b-clerk-q4_k_m` (not hosted yet) | 12 (Nix build), 11 (`rbb clerk install` build), 0 | 2.8 GB | ~5.1 GB | ~3.5 s |

Once it is hosted: run `rbb clerk install --clerk qwen3.5-4b-clerk-q4_k_m`, then set `name = "qwen3.5-4b-clerk-q4_k_m"` under `[clerk]`. The 4B's evidence is its gate measurement; the clean-room mounts, the fresh campaign and the poisoned-inbox test ran on the 2B only. RAM and timings are from one 6-core Zen 4 laptop CPU (Ryzen 7 7445HS) ([record](docs/serve/clerk-training.md)). Library and research commands: [docs/development.md](docs/development.md).

## License

Apache-2.0: [LICENSE](LICENSE), [NOTICE](NOTICE). The release's third-party notice and GPL sources are attached to [v0.1.0b1](https://github.com/lowcache/rubberbandbox/releases/tag/v0.1.0b1).
