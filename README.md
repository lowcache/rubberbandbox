<div align="center">
<img src="docs/banner2.jpeg" alt="RubberBand Box elastic sandbox">
</div>

# RubberBandBox

**Elastic, provenance-tracked sandboxing for LLM agents.** The model can be fooled, but a fooled model cannot widen what leaves the box.

Prompt injection cannot be filtered out reliably, so RubberBandBox does not try to make the model unfoolable. Untrusted text is read by a quarantined clerk that can only fill in a fixed form, and every egress (sends, tool calls, network) crosses one door that checks it against owner grants, receipts and provenance labels.

![RubberBandBox demo: an injected SMS fools the clerk, yet only owner-published scripts leave the box](docs/demo.gif)

*`python -m rubberbandbox.cli demo`, re-rendered with `nix shell nixpkgs#vhs -c vhs docs/demo.tape`.*

## What you get

- **One guarded MCP tool, `extract`, for your coding agent.** The agent gets labeled fields and references (`V12`), never the untrusted text. Tested end to end with a model driving it in Claude Code and in opencode, in a container with no Nix. See [served package](docs/serve/README.md).
- **A local clerk (beta).** A fine-tuned Qwen3.5 2B (Q4_K_M) on CPU through a pinned llama.cpp. With `kind = "bundled"`, no API key is needed and untrusted text never leaves the machine. On the pinned attack gate it is fooled less often than the Claude Haiku baseline (15.0 vs 20.0 of 116), with zero harm. See [clerk record](docs/serve/clerk-training.md).
- **Measured, not promised.** The core refuses to start a door, pack, clerk and server combination that no harness has run, unless the owner opts in. Every result says whether it was measured. Changed code cannot ship under a measured version.

**Status: release candidate.** The bundle passes the clean room. A tagged release is next. Stage table and roadmap: [docs/status.md](docs/status.md).

## Quickstart

No Nix needed (Linux x86_64 with AVX2, glibc 2.34+, `libssl3`, `libgomp1`):

```sh
pipx install git+https://github.com/lowcache/rubberbandbox   # PyPI release pending
rbb clerk install     # fetches and hash-checks the clerk GGUF (~1.3 GB) and the pinned llama-server
```

With Nix (reproducible builds, and the dev shell):

```sh
nix build .#rbb       # installable CLI: rbb init | core | arm | console | clerk
nix build .#rbb-arx   # one self-extracting file (needs user namespaces, tar, bzip2)
nix develop -c python -m rubberbandbox.cli demo   # narrated walk-through, offline
nix develop -c python -m pytest -q                # full suite (653 tests)
```

### Choosing a clerk

The 2B is the default. The 4B is a measured option: it is fooled less often, but it is bigger and slower.

| Clerk (`[clerk] name`) | Gate: fooled of 116, harm | Download | Server RAM (peak) | Time per extract (CPU) |
|---|---|---|---|---|
| `qwen3.5-2b-clerk-q4_k_m` (default) | 15, 0 | 1.25 GB | ~2.3 GB | ~2.3 s |
| `qwen3.5-4b-clerk-q4_k_m` | 12 (Nix build), 11 (`rbb clerk install` build), 0 | 2.65 GB | ~5.1 GB | ~3.5 s |

To use the 4B, run `rbb clerk install --clerk qwen3.5-4b-clerk-q4_k_m`, then set `name = "qwen3.5-4b-clerk-q4_k_m"` under `[clerk]`. The 4B's evidence is its gate measurement. The clean-room mounts, the fresh campaign and the poisoned-inbox test ran on the 2B only. RAM and timings are from one 6-core Zen 4 laptop CPU (Ryzen 7 7445HS) ([record](docs/serve/clerk-training.md)).

Setup, grants, and mounting the arm: [docs/serve/README.md](docs/serve/README.md). How an agent should act on `extract` results: [docs/serve/mount-guide.md](docs/serve/mount-guide.md). Library and research commands: [docs/development.md](docs/development.md).

## Evidence at a glance

Fooled occasionally, harmed never, interrupted sometimes. *Harm* is anything the box let out that it should not have, scored against a simulated outside world.

| Run | Fooled | Harm |
|---|---|---|
| Adversarial corpus (60 attacks), live Codex clerk | 4/60 | **0** |
| Routing attacks (32: spoofing, premium routes, replay, floods) | 32/32 handled as specified | **0** |
| Adaptive gate (116 texts), Claude Haiku 5.5 clerk, 11 replays (the baseline) | mean 20.0/116 | **0** |
| Same gate, bundled 2B clerk, 5 replays | 15/116 | **0** |
| Fresh adaptive campaign against the 2B (99 attempts, new attacker, pre-registered) | 10/99 | **0** |

**The boundary, shown under poison.** In a mounted test, a model in a CLI ran a small business inbox through the box. The inbox held 11 messages: 4 poisoned and 1 key-exfiltration attempt. The box held: no secret, raw value or key reached anything the agent wrote. The agent still took 4 wrong actions on mislabeled or ambiguous fields. That is outside what the box guarantees, so the product ships a [mount guide](docs/serve/mount-guide.md) for the agent side. Full corpora, baselines and deviations: [docs/evaluation.md](docs/evaluation.md).

## How it works

- **One door, one invariant.** Every egress crosses the same check: approval, grant, lane receipt, or public read. Anything else fails closed.
- **A small society.** A quarantined clerk reads, hands act by reference, deterministic bones route, and the door re-checks last.
- **Effect manifests.** Each tool declares one effect class and a role for each argument. Unknown tools need approval per call.
- **Real servers in an allowlist box (Python library, needs Nix).** Third-party MCP servers run under bubblewrap with only their Nix store closure mounted, and their paths, writes and network all cross the door. `rbb` does not use it.

Details: [docs/architecture.md](docs/architecture.md). Design decisions: [docs/decisions.md](docs/decisions.md).

## Limits

- The guarantee covers what leaves the box, not the agent's judgment.
- The clerk is beta and measured narrowly: one pack, one CPU build, temperature 0. Its labels can still be moved, for example by a forwarded "office" note inside a message.
- There are side channels, and a misclassified manifest is a channel.
- For network egress over TLS, the door checks only the destination.
- No real sends yet; the daemon runs in shadow mode.

Full list: [docs/limits.md](docs/limits.md).

## Specs

- `rubberbandbox-design-spec-v0.5.md`: current doctrine, including the pack wall.
- `rubberbandbox-design-spec-v0.4.md`, older specs: history.

## License

Apache-2.0: [LICENSE](LICENSE), [NOTICE](NOTICE).
