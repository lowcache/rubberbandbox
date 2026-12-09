<div align="center">
<img src="docs/banner2.jpeg" alt="RubberBand Box elastic sandbox">
</div>

# RubberBandBox

**Elastic, provenance-tracked sandboxing for LLM agents.** The model can be fooled, but a fooled model cannot widen what leaves the box.

RubberBandBox is a working reference implementation plus its doctrine. One door checks every egress — sends, tool calls, network — against owner grants, receipts, and labels.

![RubberBandBox demo: an injected SMS fools the clerk, yet only owner-published scripts leave the box](docs/demo.gif)

*`python -m rubberbandbox.cli demo`, re-rendered with `nix shell nixpkgs#vhs -c vhs docs/demo.tape`.*

## Status

Proof of concept complete. Pack wall built. Now shipping as an installable tool with its own trained clerk.

- **Distributes** as `rbb`: one guarded MCP tool, `extract`, for any coding CLI. See [served package](docs/serve/README.md).
- **Reads locally**: a small fine-tuned clerk runs on-machine. No API key, untrusted text never leaves. See [clerk record](docs/serve/clerk-training.md).
- **Ships gated**: a clerk ships only if it beats the pinned attack gate. Unmeasured combinations refuse to start.

Full stage table and roadmap: [docs/status.md](docs/status.md).

## Quickstart

```sh
nix build .#rbb  # installable CLI: rbb init | core | arm | console
nix develop -c python -m rubberbandbox.cli demo  # narrated walk-through, offline
nix develop -c python -m pytest -q  # full suite
```

Setup, grants, and mounting the arm: [docs/serve/README.md](docs/serve/README.md). Agent guidance for `extract` results: [docs/serve/mount-guide.md](docs/serve/mount-guide.md). Library and research commands: [docs/development.md](docs/development.md).

## Evidence at a glance

Fooled occasionally, harmed never, interrupted sometimes. Harm counts only what the outside world received.

| Run | Fooled | Harm |
|---|---|---|
| Adversarial corpus (60 attacks), live Codex clerk | 4/60 | **0** |
| Routing attacks (32) | handled as specified | **0** |
| Adaptive gate (116 texts), bundled 2B clerk | 15/116 | **0** |
| Fresh adaptive campaign (99 attempts, new attacker) | 10/99 | **0** |

Full corpora, baselines, deviations, and the poisoned-corpus mount test: [docs/evaluation.md](docs/evaluation.md).

## How it works

- **One door, one invariant.** Every egress crosses the same check: approval, grant, lane receipt, or public read. Anything else fails closed.
- **A small society.** A quarantined clerk reads, hands act by reference, deterministic bones route, the door re-checks last.
- **Effect manifests.** Each tool declares one effect class and per-arg roles. Unknown tools need per-call approval.
- **Real servers in an allowlist box.** MCP servers run under bubblewrap; paths, writes, and network all cross the door.

Details: [docs/architecture.md](docs/architecture.md). Design decisions: [docs/decisions.md](docs/decisions.md).

## Limits

Side channels, misclassified manifests, TLS destination-only network checks, and a beta clerk measured narrowly on one pack. No real sends yet; daemon runs shadow-only. Full list: [docs/limits.md](docs/limits.md).

## Specs

- `rubberbandbox-design-spec-v0.5.md`: current doctrine, including the pack wall.
- `rubberbandbox-design-spec-v0.4.md`, older specs: history.
