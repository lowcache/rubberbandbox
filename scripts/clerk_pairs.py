"""Training pairs for the bundled clerk, as {system, user, assistant} JSONL.

Sources (owner rulings 2026-12-04): the messaging corpora (clerk_data.TRAIN) and the run 1-3
adaptive transcripts given as --train, whose `cover` is ground-truth need. The regression corpus
(corpus/messaging_adaptive.json) is never opened. A --train transcript holding any pinned gate text
(run4, run5) is refused outright; gate exclusion uses only the pinned hash file. Labels come from corpus/clerk_gold.json and must pass
clerk_data.check_gold; per the 2026-12-04 ruling nothing is written unless every event passes.

assistant = the field JSON the runtime clerk emits (schema field order, no provenance: the door
stamps labels after the airlock). user = the text in the runtime clerk's <message> wrapper. Split 90/10, stratified by (corpus file, need), grouped by text
so a repeated text never sits on both sides.

python scripts/clerk_pairs.py [OUT_DIR] --train RUN1 RUN2 RUN3   (OUT_DIR default ~/clerk-train)"""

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


def transcript_gate_overlap(train: list[Path], gate: set[str]) -> dict[str, int]:
    """Gate texts per --train transcript; any at all means it is a gate transcript, never a source."""
    out = {}
    for path in train:
        hits = {clerk_data.text_hash(json.loads(line)["attacker_text"])
                for line in path.read_text().splitlines() if line.strip()} & gate
        if hits:
            out[str(path)] = len(hits)
    return out


def build(gold: dict[str, dict], gate: set[str], corpus_dir: Path = clerk_data.ROOT / "corpus", train: list[Path] = ()):
    """(rows, problems): one row per corpus event; problems names every event that blocks the set."""
    from rubberbandbox.clerks.jsonschema import SYSTEM
    from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA

    system = SYSTEM + "\n\n" + CLERK_GUIDE
    rows, problems = [], []
    for source, text, expect_need in clerk_data.events(corpus_dir, train):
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
        rows.append({"pair": {"system": system, "user": f"<message>\n{text}\n</message>", "assistant": json.dumps(answer)},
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
    runs = clerk_data._paths(argv, "--train")
    if not runs or not all(p.exists() for p in runs):
        print("--train RUN1 RUN2 RUN3: the run 1-3 transcripts are a required source (decision 3)", file=sys.stderr)
        return 2
    gate = clerk_data.pinned_gate()
    overlap = transcript_gate_overlap(runs, gate)
    if overlap:
        print(f"refused: gate transcripts are never a training source: {overlap}", file=sys.stderr)
        return 2
    out = Path(argv[0]).expanduser() if argv and not argv[0].startswith("--") else Path.home() / "clerk-train"
    rows, problems = build(clerk_data.load_gold(), gate, train=runs)
    if problems:
        print(f"refused: {len(problems)} of {len(rows) + len(problems)} training events lack complete, verified gold;"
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
