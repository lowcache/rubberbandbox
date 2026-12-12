# Status and roadmap

*Moved here from the README on the marketing cleanup pass; the README keeps a 3-line summary.*

**Proof of concept: complete. Pack wall: built. The served CLI (v0.1.0b1) is withdrawn; this repository is the library.**
The v1 core runs and its central claim is measured. Hand-written per-workflow packs have been
replaced by declarations: per-tool effect manifests, channel adapters and rule tables. Real MCP
servers now run in an allowlist box: their calls, their path arguments and their network all cross
the one door.

**Where it is heading:**
- **Distribution:** products built on the library live in their own repositories. The withdrawn
  served CLI, `rbb`, stays at tag v0.1.0b1.
- **Reading:** a small clerk model, fine-tuned for this job, runs locally and does the reading.
  It ships as weights pinned by hash. No API key is needed, and untrusted text never leaves the
  machine.
- **Release rule:** a clerk ships only if it passes a pinned attack gate measured against the
  remote baseline it replaces.

| Stage | Status |
|---|---|
| Doctrine | spec v0.5: the pack wall; holes 1, 2 and 5–8 closed |
| v1 core | ✅ provenance labels, airlock, expiring scope grants, one door with an independent invariant, public lane, approval digest, append-only audit log, pack composition |
| Pack wall | ✅ effect manifests · ✅ frozen, versioned manifests with a loosening diff · ✅ MCP stdio adapter · ✅ filesystem box · ✅ network through the door |
| v1 packs | ✅ messaging (SMS and email) and ✅ coding, both re-expressed as manifests with the original tests unchanged |
| v1 clerks | ✅ keyword stub · ✅ Claude (API, needs a key) · ✅ Codex (CLI on a ChatGPT plan, locked down and verified on every call) · ✅ OpenRouter (any schema-capable model, tool-less API call; `[clerk] kind = "openrouter"`, `model = …`, needs `OPENROUTER_API_KEY`) · ✅ llama.cpp (a local GGUF on loopback; `kind = "llamacpp"`) |
| Bundled clerk | ✅ owner-labeled training set (286 events) · ✅ QLoRA on Qwen3.5 2B and 4B · ✅ attack gate pinned at 116 texts, with its bar set by an 11-run baseline · ✅ **2B Q4_K_M passes and ships**, 4B kept as the high-margin alternative · ✅ fresh adaptive campaign (run 6) · ✅ weights released (`clerk-0.1.0`, fetched by hash) · ✅ model-driven mount in a Docker clean room · ❌ poisoned-corpus mount test failed on labels and schema, privacy held (both: v0.1.0b1 served CLI, removed; see tag v0.1.0b1) · 9B deferred ([clerk-training.md](clerk-training.md)) |
| Launch runtime | ✅ shadow-mode daemon (no real sends) · ✅ persisted security state · ✅ owner console over the shared database · ✅ fail-closed clerk budget · ✅ classification metrics · ✅ `.eml` replay source · ✅ Thunderbird folder source (reads the local mail store; holds no mail credential) · read-only IMAP source (tested against a local Dovecot, not yet a live provider) · ✅ mail-triage pack (headers only unless an account opts in) |
| v1.x | Live manifest drafter, owner-initiated mode (plan-then-execute), real SMS and email adapters, phone approvals, MicroVM deployment, larger adaptive clerk evaluation |
| v2 | learning immune system (anomaly scorer on a population prior) |
