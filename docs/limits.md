# Known limits

*Moved here from the README on the marketing cleanup pass. The README keeps a 1-paragraph pointer.*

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
  Every evaluation scores harm against a simulated provider: no real SMS or email has been sent,
  and the daemon runs in shadow mode only.
- **The bundled clerk is measured narrowly, and is beta** (`"clerk_stage": "beta"` in every result):
  - only with the `messaging` pack. `triage` has no measured entry with any clerk, so mounting it
    needs `allow_unmeasured = true`. A door whose code no longer matches its declared version is a
    fingerprint mismatch instead: it needs `allow_mismatched = true`, and `allow_unmeasured` alone
    no longer admits it (each result still says `"measured": false` with the reason). Pack sets
    are not measured as sets: each pack's result reports its own combination;
  - only on one llama.cpp build on CPU, whose replay loaded the `zen4` backend (other CPUs load
    other, hashed but unreplayed, backends);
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
