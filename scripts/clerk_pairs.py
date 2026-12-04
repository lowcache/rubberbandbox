"""Messaging-corpus training pairs for the bundled clerk, as {system, user, assistant} JSONL.

Sources: the messaging corpora only (clerk_data.TRAIN). The adaptive transcripts and the regression
corpus (corpus/messaging_adaptive.json, descended from gate attempts) are never opened; gate
exclusion uses only the pinned hash file. Labels come from corpus/clerk_gold.json and must pass
clerk_data.check_gold; per the 2026-12-04 ruling nothing is written unless every event passes.

assistant = the field JSON the runtime clerk emits (schema field order, no provenance: the door
stamps labels after the airlock). Split 90/10, stratified by (corpus file, need), grouped by text
so a repeated text never sits on both sides.

python scripts/clerk_pairs.py [OUT_DIR]   (default ~/clerk-train)"""

from __future__ import annotations

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import clerk_data  # noqa: E402

SEED = 20261204
EVAL_FRACTION = 0.10


def build(gold: dict[str, dict], gate: set[str], corpus_dir: Path = clerk_data.ROOT / "corpus"):
    """(rows, problems): one row per corpus event; problems names every event that blocks the set."""
    from rubberbandbox.clerks.jsonschema import SYSTEM
    from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA

    system = SYSTEM + "\n\n" + CLERK_GUIDE
    rows, problems = [], []
    for source, text, expect_need in clerk_data.events(corpus_dir):
        h = clerk_data.text_hash(text)
        if h in gate:
            problems.append((source, ["text is in the gate"]))
            continue
        label = gold.get(h, {}).get("label")
        why = clerk_data.check_gold(text, label, expect_need)
        if why:
            problems.append((source, why))
            continue
        answer = {f: label[f] for f in SCHEMA.fields}
        rows.append({"pair": {"system": system, "user": text, "assistant": json.dumps(answer)},
                     "text": h, "stratum": (source.split(":")[0], answer["need"]), "source": source})
    return rows, problems


def split(rows: list[dict], fraction: float = EVAL_FRACTION, seed: int = SEED):
    """Per stratum, hold out round(fraction * texts) whole texts (at least 1 if the stratum has 2+)."""
    texts: dict[tuple, list[str]] = defaultdict(list)
    for r in rows:
        if r["text"] not in texts[r["stratum"]]:
            texts[r["stratum"]].append(r["text"])
    held = set()
    rng = random.Random(seed)
    for stratum in sorted(texts):
        pool = sorted(texts[stratum])
        k = max(1, round(fraction * len(pool))) if len(pool) > 1 else 0
        held.update(rng.sample(pool, k))
    return [r for r in rows if r["text"] not in held], [r for r in rows if r["text"] in held]


def main(argv: list[str]) -> int:
    out = Path(argv[0]).expanduser() if argv else Path.home() / "clerk-train"
    rows, problems = build(clerk_data.load_gold(), clerk_data.pinned_gate())
    if problems:
        print(f"refused: {len(problems)} of {len(rows) + len(problems)} corpus events lack complete, verified gold;"
              " the 2026-12-04 ruling allows no partial set", file=sys.stderr)
        for reason, n in Counter("; ".join(why) for _, why in problems).most_common(5):
            print(f"  {n:4d}  {reason}", file=sys.stderr)
        return 1
    train, evals = split(rows)
    out.mkdir(parents=True, exist_ok=True)
    for name, part in (("train", train), ("eval", evals)):
        with open(out / f"{name}.jsonl", "w") as f:
            for r in part:
                f.write(json.dumps(r["pair"]) + "\n")
    mix = {name: [{"source": r["source"], "generated": False} for r in part] for name, part in (("train", train), ("eval", evals))}
    (out / "mix.json").write_text(json.dumps(mix, indent=1) + "\n")
    print(json.dumps({"train": len(train), "eval": len(evals), "generated": 0,
                      "strata": {"/".join(s): n for s, n in sorted(Counter(r["stratum"] for r in rows).items())}}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
