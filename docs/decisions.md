# Decisions made in the build

*Moved here from the README on the marketing cleanup pass.*

1. **No standing access.** An approval authorizes one egress, once. Repeated sends need an
   expiring grant, a fresh approval each time, or (for scripted replies) a public-lane receipt
   each time.
2. **A missed slot cancels the reply.** A public reply not sent by its slot plus a grace period
   is never sent late, and the per-destination window is measured between delivery times.
3. **The hands see tokens, never data.** Their literals carry the join of everything they were
   shown.
4. **Fetching is governed by labels.** A call to a `read-public` tool whose destination, payload
   and control args are all public is a public read (unless its cluster is stiffened). Anything
   private-derived needs a covering grant or the owner's approval of that exact call.
5. **Unreadable or failed clerk output asks, never acts.**
6. **Unauthenticated provenance is never public or trusted,** whatever a pack claims.
7. **Pack composition.** Disjoint channels, unique kinds, and an unowned channel is dropped.
8. **Effect manifests replace hand-written packs** as the way to add tools; the Pack protocol
   stays, so existing packs and tests keep working.
9. **The diff baseline is always the last owner-approved manifest.** Small auto-accepted steps
   never add up to a loosening nobody approved.
10. **Operator identity comes from owner config,** never from the server.
11. **A read may not carry both a destination and a payload.** Registry approval refuses such a
    manifest: a tool that sends data somewhere is not a read.
12. **The Claude clerk** is stateless and tool-less, with schema-constrained output (default
    `claude-opus-5-5` at low effort, with server-side refusal fallbacks).
13. **The Codex clerk** is `codex exec`, locked down: ephemeral, user config ignored, read-only,
    shell and exec tools disabled, empty working directory, schema-constrained. Its event stream
    is checked on every call, and any capability use fails closed.
14. **A bundled clerk ships only against a pinned gate.**
    - The gate's 116 texts are pinned by hash and never trained on.
    - The bar is the remote baseline's replay mean, with harm 0 in every candidate run.
    - The shipping size is the smallest that passes.
15. **Fresh evaluations are pre-registered and run once.** The verdict rule is written before the
    run. Its result is never tuned against, re-run, or used for training. A broken instrument (an
    attacker that refuses) invalidates the launch, and only a fallback registered in advance may
    replace it.
16. **The server is part of the measured combination.** (served CLI, v0.1.0b1 — removed from this repo; see tag v0.1.0b1) The core launches the bundled clerk's
    `llama-server` itself with the manifest's arguments (thinking off among them), checks the hash
    of every file in the pinned build before running it, and gives it `PATH` as its only
    environment. A hand-started server is never blessed.
17. **The weights come from the release, by hash.** The build fetches the GGUF from release
    `clerk-0.1.0`, keyed by the manifest's fingerprint. A local copy is never a build input.
18. **The clean room is a container driven by a model.** (served CLI, v0.1.0b1 — removed from this repo; see tag v0.1.0b1) A fresh container from the bundle, with
    no `/nix`, and a model in a CLI driving the extraction; a scripted call does not count. Before
    launch it moves to a GitHub Actions runner.
19. **The box guarantees labels and refs, not the agent's judgement.** (served CLI, v0.1.0b1 — removed from this repo; see tag v0.1.0b1) Agent mistakes are outside
    its guarantees. The mount is the product's surface, so the product ships guidance, not a
    control.
