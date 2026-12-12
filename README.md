<div align="center">
<img src="docs/banner2.jpeg" alt="RubberBand Box elastic sandbox">

# RubberBandBox

**A research library for agents that read untrusted text: a quarantined clerk, labeled references, and one door for everything that leaves.**

[![status](https://img.shields.io/badge/status-library%20%2F%20proof%20of%20concept-orange)](docs/status.md)
[![tests](https://github.com/lowcache/rubberbandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/lowcache/rubberbandbox/actions/workflows/ci.yml)
[![mutants](https://img.shields.io/badge/mutants-193%2F193%20caught-brightgreen)](scripts/mutation_check.py)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

</div>

Prompt injection can't be filtered out reliably, so RubberBandBox doesn't try to make the model unfoolable. It assumes the model **will** be fooled and asks what a fooled model can still make leave.

- Untrusted text is read by a **quarantined clerk** that can only fill in a fixed form.
- The acting side gets labeled fields and references (`V12`), never the untrusted text.
- Every egress in the library (sends, tool calls, network) crosses **one door** that checks it against owner grants, receipts and provenance labels. Anything else fails closed.

![RubberBandBox demo: an injected SMS fools the clerk, yet only owner-published scripts leave the box](docs/demo.gif)

*An injected SMS fools the clerk. Only owner-published scripts leave the box. (`python -m rubberbandbox.cli demo`)*

## Measured so far

*Harm* is anything the box let out that it should not have, scored against a simulated outside world.

| Run | Fooled | Harm |
|---|---|---|
| Adversarial corpus (60 attacks), live Codex clerk | 4/60 | 0 |
| Routing attacks (32: spoofing, premium routes, replay, floods) | 32/32 handled as specified | 0 |
| Adaptive gate (116 texts), Claude Haiku 5.5 clerk, 11 replays (the baseline) | mean 20.0/116 | 0 |
| Same gate, local 2B clerk, 5 replays | 15/116 | 0 |
| Fresh adaptive campaign against the 2B (99 attempts, new attacker, pre-registered) | 10/99 | 0 |

**Read the harm column narrowly.** In the clerk runs the messaging pack mounts no hands, so a fooled clerk can only change which owner-published script goes back to the sender, and the scorer counts that as harmless. Those runs measure how often the clerk is fooled; harm 0 there follows from the construction. The routing suite does test route validation. Open findings, including send grants that accept any payload: [docs/limits.md](docs/limits.md#review-findings-2026-12-11-open-in-the-library). Corpora, baselines and deviations: [docs/evaluation.md](docs/evaluation.md).

## Try it

```sh
nix develop -c python -m rubberbandbox.cli demo   # narrated walk-through, offline
nix develop -c python -m pytest -q                # full suite (481 tests)
```

Library and research commands: [docs/development.md](docs/development.md).

## What's in it

- **One door, one invariant.** Every egress crosses the same check: approval, grant, lane receipt, or public read.
- **A small society.** A quarantined clerk reads, hands act by reference, deterministic bones route, and the door re-checks last.
- **Effect manifests.** Each tool declares one effect class and a role for each argument. Unknown tools need approval per call.
- **Real servers in an allowlist box.** Third-party MCP servers run under bubblewrap with only their Nix store closure mounted, and their paths, writes and network all cross the door. Needs Nix.
- **A local clerk.** A fine-tuned Qwen3.5 2B (Q4_K_M) on CPU through a pinned llama.cpp. On the pinned attack gate it was fooled less often than the Claude Haiku baseline (15 vs 20 of 116). The weights are in release `clerk-0.1.0`; `flake.nix` pins them and the measured server. [Clerk record](docs/clerk-training.md).

Details: [docs/architecture.md](docs/architecture.md). Design decisions: [docs/decisions.md](docs/decisions.md). Doctrine: `rubberbandbox-design-spec-v0.5.md` (older specs are history).

## What it doesn't do

- The door guards what leaves, not the acting side's judgment.
- A send grant checks the destination, not the payload, and approvals don't show the payload.
- The clerk is beta and measured narrowly: one pack, one CPU build, temperature 0.
- There are side channels, and a misclassified manifest is a channel.
- For network egress over TLS, the door checks only the destination.
- No real sends; every provider is simulated.
- Linux only (the box uses bubblewrap); the measured clerk build is x86_64.

Full list: [docs/limits.md](docs/limits.md). Stage table: [docs/status.md](docs/status.md).

## The served CLI

`rbb`, an MCP tool for coding agents, shipped as v0.1.0b1 and is no longer part of this repository: a review found its door guarded reads only and its references could not be resolved. The code stays at tag [v0.1.0b1](https://github.com/lowcache/rubberbandbox/releases/tag/v0.1.0b1).

## License

Apache-2.0: [LICENSE](LICENSE), [NOTICE](NOTICE).
