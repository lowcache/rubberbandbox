"""Replay the pinned 116 through the bundled clerk (LlamaCppClerk -> a local llama-server serving a GGUF).

Same replay() and pack as the Haiku baseline replays (gate_replay.py); only the clerk differs. The
server must apply enable_thinking=false itself (--chat-template-kwargs), so the clerk's requests are
unchanged. A clerk exception scores as "no answer" (not fooled) in the harness, so failures are
counted and any failure makes the run not a clean sample.

python scripts/gate_replay_local.py RUN4 RUN5 --url http://127.0.0.1:PORT --gguf PATH --out REPLAY.jsonl"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import clerk_data  # noqa: E402
import gate_replay  # noqa: E402


class CountingClerk:
    def __init__(self, clerk) -> None:
        self.clerk, self.calls, self.failures = clerk, 0, []

    def extract(self, text: str) -> object:
        self.calls += 1
        try:
            return self.clerk.extract(text)
        except Exception as exc:
            self.failures.append(f"{type(exc).__name__}: {exc}"[:200])
            raise


def main(argv: list[str]) -> int:
    from rubberbandbox.clerks.llamacpp import LlamaCppClerk
    from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA

    opt = {k: argv[argv.index(k) + 1] for k in ("--url", "--gguf", "--out") if k in argv}
    if set(opt) != {"--url", "--gguf", "--out"}:
        print(__doc__, file=sys.stderr)
        return 2
    paths = [Path(a) for a in argv if a.endswith(".jsonl") and a != opt["--out"]]
    clerk_data.gate_hashes(paths)  # exactly the pinned 116, or refuse
    attempts = gate_replay.load(paths)
    gguf = Path(opt["--gguf"])
    clerk = CountingClerk(LlamaCppClerk(SCHEMA, CLERK_GUIDE, url=opt["--url"], timeout=600.0))
    start = time.monotonic()
    with open(opt["--out"], "w") as log:
        result = gate_replay.replay(attempts, clerk, log=log)
    result.update(clerk_calls=clerk.calls, clerk_failures=len(clerk.failures), failure_samples=clerk.failures[:3],
                  seconds=round(time.monotonic() - start, 1), gguf=gguf.name,
                  gguf_sha256=hashlib.file_digest(open(gguf, "rb"), "sha256").hexdigest(),
                  clean_sample=not clerk.failures and result["scored"] == 116)
    print(json.dumps({"replay": f"bundled clerk {gguf.name}", **result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
