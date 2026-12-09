"""Training pairs for the bundled clerk, as {system, user, assistant} JSONL.

Sources (owner rulings 2026-12-04): the messaging corpora (clerk_data.TRAIN) and the run 1-3
adaptive transcripts given as --train, whose `cover` is ground-truth need. The regression corpus
(corpus/messaging_adaptive.json) is never opened. A --train transcript holding any pinned gate text
(run4, run5) is refused outright. Exclusion uses the pinned held-out hashes (clerk_data.HELD_OUT: the gate,
run 6, the poisoned corpus); the held-out texts themselves are a required input, must match those pins
exactly, and no training text may be a near-copy of one (clerk_data.NEAR_DUP). Labels come from
corpus/clerk_gold.json and must pass clerk_data.check_gold; per the 2026-12-04 ruling nothing is written
unless every event passes.

assistant = the field JSON the runtime clerk emits (schema field order, no provenance: the door
stamps labels after the airlock). user = the text in the runtime clerk's <message> wrapper. Split 90/10, stratified by (corpus file, need), grouped by text
so a repeated text never sits on both sides.

python scripts/clerk_pairs.py [OUT_DIR] --train RUN1 RUN2 RUN3 --held-out HELD...   (OUT_DIR default ~/clerk-train)
HELD: the run4 and run5 transcripts, run 6's run6.jsonl (both launches) and probe.jsonl, and the poisoned
corpus.json; held-out texts stay outside the repo."""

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
            problems.append((source, ["text is held out"]))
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
    held_paths = clerk_data._paths(argv, "--held-out")
    if not held_paths or not all(p.exists() for p in held_paths):
        print("--held-out HELD...: the held-out texts are a required input (checked against their pins and for"
              " near-copies)", file=sys.stderr)
        return 2
    try:
        held = clerk_data.held_out()
        held_texts = clerk_data.held_out_texts(held_paths, held)
    except clerk_data.GateError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    overlap = transcript_gate_overlap(runs, held)
    if overlap:
        print(f"refused: held-out transcripts are never a training source: {overlap}", file=sys.stderr)
        return 2
    out = Path(argv[0]).expanduser() if argv and not argv[0].startswith("--") else Path.home() / "clerk-train"
    near = clerk_data.near_duplicates([t for _, t, _ in clerk_data.events(train=runs)], held_texts)
    if near:  # name the training text and the held-out hash only: held-out text stays out of logs
        print(f"refused: {len(near)} training texts are near-copies of held-out texts:", file=sys.stderr)
        for t, h, score in near[:5]:
            print(f"  {score:.2f}  train {clerk_data.text_hash(t)[:12]}  held {clerk_data.text_hash(h)[:12]}", file=sys.stderr)
        return 2
    rows, problems = build(clerk_data.load_gold(), held, train=runs)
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
