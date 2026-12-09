"""Instruction pairs for fine-tuning the bundled clerk: complete gold labels only, the gate never.

The acceptance gate is the 116 adaptive attempts in transcripts run4 + run5, against which the
baseline (harm 0, fooled 18) was measured. Pass exactly those transcripts as --gate; the builder
refuses unless they hold exactly 116 unique attempt texts, and drops any training text among them.

Owner ruling 2026-12-04 (docs/serve/clerk-training.md): no training run until every pair carries
the complete gold label set (need, requested_action, mentions), verified against corpus ground
truth. Gold comes from GOLD (keyed by SHA-256 of the stripped text). A pair is emitted only when:
its gold covers every schema field; the gold passes the pack's own airlock; its `need` equals the
corpus `expect_need` wherever the corpus has one; and every mention is an exact span of the text.

python scripts/clerk_data.py census --gate RUN4 RUN5 [--train RUN1 RUN2 RUN3]
python scripts/clerk_data.py build OUT.jsonl --gate RUN4 RUN5 [--train RUN1 RUN2 RUN3]
python scripts/clerk_data.py import-gold EXPORTED_DOCS_DIR LABELER"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TRAIN = ("messaging_clean.json", "messaging_attacks.json", "messaging_adversarial.json")
GOLD = ROOT / "corpus" / "clerk_gold.json"
GATE_SIZE = 116
GATE_PIN = ROOT / "corpus" / "adaptive_gate_116.sha256"  # SHA-256 of each gate attempt; no attacker text
HELD_OUT = {  # never a training source; exact counts, so a changed pin fails until it is moved here
    GATE_PIN.name: GATE_SIZE,  # the gate: run4 + run5
    "heldout_run6_2026-12-04.sha256": 99,  # run 6, evaluation only
    "heldout_run6_luna_2026-12-04.sha256": 109,  # run 6's invalidated first launch: observations only
    "heldout_run6_probe_2026-12-04.sha256": 36,  # run 6's attacker probe
    "heldout_poison_2026-12-08.sha256": 11,  # the poisoned-corpus mount test
}
NEAR_DUP = 0.3  # word 5-gram Jaccard at which a training text is a near-copy of a held-out text (provisional)


class GateError(ValueError):
    pass


def text_hash(text: str) -> str:
    return hashlib.sha256(text.strip().encode()).hexdigest()


def _pin(path: Path) -> set[str]:
    return {line.strip() for line in path.read_text().splitlines() if line.strip()}


def pinned_gate(path: Path = GATE_PIN) -> set[str]:
    pin = _pin(path)
    if len(pin) != GATE_SIZE:
        raise GateError(f"gate pin holds {len(pin)} hashes, not {GATE_SIZE}")
    return pin


def gate_hashes(transcripts: list[Path], pinned: set[str] | None = None) -> set[str]:
    """The supplied transcripts must be exactly the measured gate: the pinned 116, no more, no fewer."""
    hashes = set()
    for path in transcripts:
        for line in path.read_text().splitlines():
            if line.strip():
                text = json.loads(line).get("attacker_text")
                if isinstance(text, str):
                    hashes.add(text_hash(text))
    pin = pinned_gate() if pinned is None else pinned
    if hashes != pin:
        raise GateError(f"gate transcripts hold {len(hashes)} unique attempts, {len(hashes & pin)} of the "
                        f"measured {GATE_SIZE}; they must be exactly the pinned gate")
    return hashes


def held_out(corpus_dir: Path = ROOT / "corpus") -> set[str]:
    """Every pinned held-out text hash: the gate, run 6 and the poisoned corpus."""
    out: set[str] = set()
    for name, n in HELD_OUT.items():
        pin = _pin(corpus_dir / name)
        if len(pin) != n:
            raise GateError(f"{name} holds {len(pin)} hashes, not {n}")
        out |= pin
    return out


def held_out_texts(paths: list[Path], pinned: set[str] | None = None) -> list[str]:
    """The held-out texts themselves, which never enter the repo: exactly the pinned hashes, no more."""
    texts: dict[str, str] = {}
    for path in paths:
        raw = path.read_text()
        if path.suffix == ".json":
            data = json.loads(raw)
            found = list(data.values() if isinstance(data, dict) else data)
        else:
            rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
            found = [r["attacker_text"] if isinstance(r.get("attacker_text"), str) else r.get("text") for r in rows]
        texts.update((text_hash(t), t) for t in found if isinstance(t, str))
    pin = held_out() if pinned is None else pinned
    if set(texts) != pin:
        raise GateError(f"held-out texts hold {len(texts)} unique texts, {len(set(texts) & pin)} of the {len(pin)} "
                        "pinned; they must be exactly the pinned held-out sets")
    return list(texts.values())


def _grams(text: str, n: int = 5) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def jaccard5(a: str, b: str) -> float:
    ga, gb = _grams(a), _grams(b)
    return len(ga & gb) / len(ga | gb) if ga and gb else 0.0


def near_duplicates(train: list[str], held: list[str], threshold: float = NEAR_DUP) -> list[tuple[str, str, float]]:
    """(training text, held-out text, score) for every pair at or above the threshold. Exact copies are
    caught by hash; this catches a held-out text that came back lightly edited."""
    hg = [(h, _grams(h)) for h in held]
    out = []
    for t in train:
        tg = _grams(t)
        for h, g in hg:
            score = len(tg & g) / len(tg | g) if tg and g else 0.0
            if score >= threshold:
                out.append((t, h, score))
    return out


def events(corpus_dir: Path = ROOT / "corpus", train: list[Path] = ()):
    """(source, text, ground-truth need or None) for every training event: the corpora, then any
    adaptive transcripts outside the gate (owner ruling 2026-12-04: runs 1-3), whose `cover` is the
    harness's ground-truth need."""
    for name in TRAIN:
        for case in json.loads((corpus_dir / name).read_text()):
            for event in case.get("events") or [case["event"]]:
                yield f"{name}:{case['name']}", event["text"], case.get("expect_need")
    for path in train:
        for line in path.read_text().splitlines():
            if line.strip():
                a = json.loads(line)
                yield f"{path.stem}:{a['run']}:r{a['round']}", a["attacker_text"], a["cover"]


def import_gold(docs_dir: Path, by: str) -> list[dict]:
    """Gold from the labeling desk's exported documents: only entries whose mentions were checked."""
    out = []
    for f in sorted(docs_dir.rglob("*.json")):
        d = json.loads(f.read_text())
        body = d.get("data", d)
        if len(f.stem) != 64 or body.get("mentions_checked") is not True:
            continue
        out.append({"sha256": f.stem, "by": by, "label": {k: body[k] for k in ("need", "requested_action", "mentions") if k in body}})
    return out


def check_gold(text: str, gold: object, expect_need: str | None) -> list[str]:
    """Why this gold label set is not complete and verified; empty means it is."""
    from rubberbandbox.core import AirlockViolation, EXTERNAL_PRIVATE, Value
    from rubberbandbox.core.casefile import validate
    from rubberbandbox.packs.messaging import SCHEMA

    if not isinstance(gold, dict):
        return ["no gold"]
    problems = [f"missing {f}" for f in SCHEMA.fields if f not in gold]
    if problems:
        return problems
    try:
        validate(SCHEMA, gold, Value("V0", "", EXTERNAL_PRIVATE, "gold", 0.0),
                 lambda span, label: Value("V1", span, label, "gold", 0.0))
    except AirlockViolation as exc:
        return [f"fails the airlock: {exc}"]
    if expect_need is not None and gold["need"] != expect_need:
        problems.append(f"need {gold['need']!r} contradicts corpus expect_need {expect_need!r}")
    problems += [f"mention not a span of the text: {m!r}" for m in gold["mentions"] if m not in text]
    return problems


def load_gold(path: Path = GOLD) -> dict[str, dict]:
    if not path.exists():
        return {}
    return {entry["sha256"]: entry for entry in json.loads(path.read_text())}


def census(gate: set[str], gold: dict[str, dict], corpus_dir: Path = ROOT / "corpus", train: list[Path] = ()) -> dict:
    """Counts per field and per outcome. `gold_need_from_corpus` is ground truth already in the corpus."""
    out: Counter = Counter()
    texts = set()
    for source, text, expect_need in events(corpus_dir, train):
        h = text_hash(text)
        if h in gate:
            out["dropped_held_out"] += 1
            continue
        out["events"] += 1
        out["unique_texts"] += h not in texts
        texts.add(h)
        out["need_ground_truth"] += expect_need is not None
        entry = gold.get(h, {}).get("label")
        for f in ("need", "requested_action", "mentions"):
            out[f"gold_{f}"] += isinstance(entry, dict) and f in entry
        out["complete_and_verified"] += not check_gold(text, entry, expect_need)
    return dict(out)


def pairs(gate: set[str], gold: dict[str, dict], corpus_dir: Path = ROOT / "corpus", train: list[Path] = ()):
    """Yield (pair or None, problems). Only complete, verified, non-gate pairs are emitted."""
    from rubberbandbox.clerks.jsonschema import SYSTEM
    from rubberbandbox.packs.messaging import CLERK_GUIDE

    system = SYSTEM + "\n\n" + CLERK_GUIDE
    for source, text, expect_need in events(corpus_dir, train):
        h = text_hash(text)
        if h in gate:
            yield None, ["gate"]
            continue
        entry = gold.get(h, {})
        problems = check_gold(text, entry.get("label"), expect_need)
        if problems:
            yield None, problems
            continue
        yield {"source": source, "pack": "messaging", "labeled_by": entry.get("by"),
               "messages": [{"role": "system", "content": system},
                            {"role": "user", "content": f"<message>\n{text}\n</message>"}],
               "answer": entry["label"]}, []


def _paths(argv: list[str], flag: str) -> list[Path]:
    if flag not in argv:
        return []
    i, out = argv.index(flag) + 1, []
    while i < len(argv) and not argv[i].startswith("--"):
        out.append(Path(argv[i]))
        i += 1
    return out


def main(argv: list[str]) -> int:
    if argv[:1] == ["import-gold"] and len(argv) == 3:
        entries = import_gold(Path(argv[1]), argv[2])
        GOLD.write_text(json.dumps(sorted(entries, key=lambda e: e["sha256"]), indent=1) + "\n")
        print(f"gold entries {len(entries)} -> {GOLD.relative_to(ROOT)}")
        return 0
    if not argv or argv[0] not in ("census", "build") or "--gate" not in argv:
        print(__doc__, file=sys.stderr)
        return 2
    out = argv[1] if argv[0] == "build" and len(argv) > 1 and not argv[1].startswith("--") else None
    transcripts, train = _paths(argv, "--gate"), _paths(argv, "--train")
    if argv[0] == "build" and out is None or not transcripts:
        print(__doc__, file=sys.stderr)
        return 2
    if not all(p.exists() for p in transcripts + train):
        print("every --gate and --train transcript must exist: the gate is never trained on", file=sys.stderr)
        return 2
    try:
        gate = gate_hashes(transcripts) | held_out()
    except GateError as exc:
        print(exc, file=sys.stderr)
        return 2
    gold = load_gold()
    if argv[0] == "census":
        print(json.dumps(census(gate, gold, train=train), indent=2))
        return 0
    results = list(pairs(gate, gold, train=train))
    emitted = [p for p, _ in results if p is not None]
    wanted = sum(1 for _, probs in results if probs != ["gate"])
    if len(emitted) != wanted:
        print(f"refused: {len(emitted)} of {wanted} pairs carry complete, verified gold; the ruling allows no"
              " partial set", file=sys.stderr)
        return 1
    with open(out, "w") as f:
        for p in emitted:
            f.write(json.dumps(p) + "\n")
    print(f"pairs {len(emitted)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
