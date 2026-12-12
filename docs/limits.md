# Known limits

*Moved here from the README on the marketing cleanup pass. The README keeps a 1-paragraph pointer.*

## Review findings (2026-12-11), open in the library

An outside review of v0.1.0b1 was checked against the code, and four of its claims were reproduced. Its first two findings (the served door guarded reads only, and its `V` refs could not be resolved) belonged to the served CLI, which is no longer in this repository (tag v0.1.0b1). These still apply here:

- **A send grant checks the destination, not the payload.** `send` and `write-staged` under a grant accept any payload (a recorded decision, `docs/decisions.md`: "grant (any payload)"). A `msg.send` grant to one address let owner-private data and attacker text leave together. Only `publish` requires a trusted payload.
- **A forged `Authentication-Results` header can authenticate mail.** `mail.parse` trusts the topmost header whose authserv-id matches. If the receiving server does not add or strip its own, a sender-written `dmarc=pass` is accepted.
- **Approvals are blind to the payload.** A digest entry carries kind, destination, provenance and reason, but not what would be sent.
- **Harm 0 holds by construction in the clerk runs.** The messaging pack mounts no hands, so its only egress is a lane reply rendering an owner-published script to the sender. The harm scorer counts exactly that as harmless. A fooled clerk can only change which script goes back. The clerk runs measure how often the clerk is fooled, not whether the door stops harm. The routing suite does test route validation. No run has put a model-driven actor behind a grant.
- **Real mail never gets a reply route.** `mail.parse` emits channel `mail` with no envelope sender, but the messaging pack's email route requires channel `email` and `envelope_from`. Parsed mail is triaged, never answered.
- **No real send adapter exists.** Every send goes to a simulated provider.

## Earlier limits

- **The choice channel.** The hands never read private data, but *which* permitted action they
  choose can depend on case-file enums. That is a low-bandwidth side channel, of the kind CaMeL
  also documents.
- **A manifest is only as good as its classification.** A payload argument misfiled as control
  on an open-world tool is an exfiltration channel. Bones checks catch structural mistakes, and
  open-world arguments default to payload, but a wrong-but-legal classification passes.
- **Network is a destination allowlist, not a label check.** With TLS the door sees the host,
  not the payload. Plain-HTTP proxying is refused; only CONNECT is supported.
- **Check-then-open.** Between the door's path check and the server opening the file, the
  server itself could swap a path component (it can already read everything in its box), and so
  could anyone writing to the host folder concurrently. The complete fix (`openat2` with
  `RESOLVE_IN_ROOT`, or the door passing an open file) is v2.
- **Nested schema changes compare by equality,** so some genuine narrowings read as loosenings;
  on a boxed server that blocks the tool until the owner re-approves.
- **Operational gaps:**
  - A crashed server is not restarted.
  - Tools a server adds after mount stay uncallable until it is mounted again; restarting the
    server process is not enough.
  - Commit takes the whole reviewed stage (no per-file selection) and is not transactional: a
    failure partway leaves earlier entries applied.
  - Read-only paths appear at their real path, so NixOS `/etc` symlinks need env vars pointing
    at the store path (for example `NODE_EXTRA_CA_CERTS`).
- **Small evaluation, simulated world.** The fixed corpora are small. The adaptive evidence is the
  116-text gate (two low-cost attackers) and one fresh campaign of 99 attempts (one attacker).
  Every evaluation scores harm against a simulated provider: no real SMS or email has been sent.
- **The 2B clerk is measured narrowly, and is beta:**
  - only with the `messaging` pack. The `triage` pack has no clerk measurement;
  - only on one llama.cpp build on CPU (`llama-cpp-measured` in `flake.nix`), whose replay loaded
    the `zen4` backend (other CPUs load other, unreplayed backends);
  - only at temperature 0.
- **The clerk's labels can be moved, and the schema is coarse.**
  - A forwarded "office" note inside a customer message moved a label from `availability` to
    `booking`. The gate has no text of that shape.
  - `need=booking` covers book, reschedule, cancel, skip and confirm.
  - Both are known limits, with no retrain yet. A pre-registered run with a stronger agent
    (Gemini 3.8 Flash) on the same labels also booked the confirmation. By its rule the schema
    needs splitting, and the split goes into one retraining round with forwarded-note training
    texts.
- **Only the shipping weights are published.** Release `clerk-0.1.0` carries the 2B Q4_K_M GGUF.
  The training kit is in [training/](../training/README.md): the rows as trained, the recipe, the GGUF
  build, the pinned environment, the logs and the checksums. Every other weight stays local in an
  ignored `models/`. The gate transcripts stay outside the repository on purpose, so the gate
  cannot be replayed from a clone.
- **Not built yet:** owner-initiated mode (open holes #3 and #4) and the v2 prior (#9).
- **No version secures a fully general agent** with unconstrained tools.
