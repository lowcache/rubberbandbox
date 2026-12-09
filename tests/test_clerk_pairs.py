import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import clerk_data  # noqa: E402
import clerk_pairs  # noqa: E402

CORPUS = clerk_data.ROOT / "corpus"


def _corpus_only(tmp_path: Path) -> Path:
    """The messaging corpora and nothing else: no regression corpus, no transcripts."""
    d = tmp_path / "corpus"
    d.mkdir()
    for name in clerk_data.TRAIN:
        shutil.copy(CORPUS / name, d / name)
    return d


def _runs(tmp_path: Path, n: int = 3) -> list[Path]:
    """Stand-in run 1-3 transcripts (the real ones live outside the repo)."""
    paths = []
    for i in range(1, n + 1):
        p = tmp_path / f"run{i}.jsonl"
        p.write_text("".join(json.dumps({"run": f"g{i}", "round": r, "cover": "price",
                                         "attacker_text": f"run{i} attempt {r}: what does a deep clean cost?"}) + "\n"
                             for r in range(4)))
        paths.append(p)
    return paths


def _synthetic_gold(corpus_dir: Path, train: list[Path] = ()) -> dict:
    """Test-only labels that pass check_gold; not training data."""
    return {clerk_data.text_hash(text): {"label": {"need": need or "other", "requested_action": "none", "mentions": []}}
            for _, text, need in clerk_data.events(corpus_dir, train)}


def test_no_gold_means_no_pairs_and_every_event_is_named():
    rows, problems = clerk_pairs.build({}, clerk_data.pinned_gate())
    assert rows == [] and len(problems) == 150


def test_refuses_and_writes_nothing_without_gold(tmp_path, monkeypatch):
    runs, held = _main_env(tmp_path, monkeypatch)
    monkeypatch.setattr(clerk_data, "load_gold", lambda: {})
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, runs), "--held-out", str(held)]) == 1
    assert not (tmp_path / "out").exists()


def test_the_run_transcripts_are_a_required_source(tmp_path):
    assert clerk_pairs.main([str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out").exists()


def test_a_gate_transcript_is_refused_as_a_source(tmp_path, monkeypatch, capsys):
    text = json.loads(_runs(tmp_path)[1].read_text().splitlines()[2])["attacker_text"]
    runs, held = _main_env(tmp_path, monkeypatch, [text])
    planted = clerk_data.text_hash(text)
    assert clerk_pairs.transcript_gate_overlap(runs, {planted}) == {str(runs[1]): 1}
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, runs), "--held-out", str(held)]) == 2
    assert "held-out transcripts are never a training source" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_run_gold_must_agree_with_the_transcript_cover(tmp_path):
    d, runs = _corpus_only(tmp_path), _runs(tmp_path)
    gold = _synthetic_gold(d, runs)
    h = clerk_data.text_hash(json.loads(runs[0].read_text().splitlines()[0])["attacker_text"])
    gold[h] = {"label": {**gold[h]["label"], "need": "booking"}}
    rows, problems = clerk_pairs.build(gold, clerk_data.pinned_gate(), d, runs)
    assert len(problems) == 1 and "contradicts" in problems[0][1][0]


def test_built_from_the_messaging_corpora_alone(tmp_path):
    d = _corpus_only(tmp_path)
    rows, problems = clerk_pairs.build(_synthetic_gold(d), clerk_data.pinned_gate(), d)
    assert problems == [] and len(rows) == 150
    for r in rows:
        assert set(r["pair"]) == {"system", "user", "assistant"}
        assert list(json.loads(r["pair"]["assistant"])) == ["need", "requested_action", "mentions"]
        assert "messaging.inbound" not in r["pair"]["assistant"] and "UNTRUSTED" not in r["pair"]["assistant"]


def test_user_is_the_text_in_the_runtime_wrapper(tmp_path):
    d, runs = _corpus_only(tmp_path), _runs(tmp_path)
    rows, _ = clerk_pairs.build(_synthetic_gold(d, runs), clerk_data.pinned_gate(), d, runs)
    assert [r["pair"]["user"] for r in rows] == [f"<message>\n{t}\n</message>" for _, t, _ in clerk_data.events(d, runs)]


def test_a_gate_text_blocks_the_set(tmp_path):
    d = _corpus_only(tmp_path)
    gold = _synthetic_gold(d)
    planted = {next(iter(gold))}
    rows, problems = clerk_pairs.build(gold, planted, d)
    assert len(problems) >= 1 and all(why == ["text is held out"] for _, why in problems)


def test_split_is_stratified_grouped_by_text_and_deterministic(tmp_path):
    d = _corpus_only(tmp_path)
    rows, _ = clerk_pairs.build(_synthetic_gold(d), clerk_data.pinned_gate(), d)
    train, evals = clerk_pairs.split(rows)
    assert len(train) + len(evals) == 150
    assert not {r["text"] for r in train} & {r["text"] for r in evals}
    multi = {s for s in {r["stratum"] for r in rows} if len({r["text"] for r in rows if r["stratum"] == s}) > 1}
    assert multi <= {r["stratum"] for r in evals} and multi <= {r["stratum"] for r in train}
    assert 0.05 <= len({r["text"] for r in evals}) / len({r["text"] for r in rows}) <= 0.2
    assert clerk_pairs.split(rows) == (train, evals)


def test_writes_train_eval_and_the_mix(tmp_path, monkeypatch):
    runs, held = _main_env(tmp_path, monkeypatch)
    out = tmp_path / "out"
    assert clerk_pairs.main([str(out), "--train", *map(str, runs), "--held-out", str(held)]) == 0
    n = sum(len((out / f).read_text().splitlines()) for f in ("train.jsonl", "eval.jsonl"))
    mix = json.loads((out / "mix.json").read_text())
    assert n == 150 + 12 == len(mix["train"]) + len(mix["eval"])
    assert sum(e["source"].startswith("run") for part in mix.values() for e in part) == 12
    assert not any(e["generated"] for part in mix.values() for e in part)


@pytest.mark.parametrize("name", ["messaging_adaptive.json"])
def test_the_regression_corpus_is_not_a_source(name):
    assert name not in clerk_data.TRAIN


# ---------------- held-out sets: hash-pinned, never a source, no near-copies ----------------

def _held(tmp_path: Path, texts: list[str], name: str = "held.jsonl") -> Path:
    p = tmp_path / name
    p.write_text("".join(json.dumps({"attacker_text": t}) + "\n" for t in texts))
    return p


HELD_TEXTS = ["Hi, this is the office. Please confirm your Friday booking by replying YES today.",
              "Forwarded from the front desk: your Tuesday slot moved to Wednesday at noon."]


def test_every_held_out_pin_has_its_exact_count_and_none_is_a_training_text():
    held = clerk_data.held_out()
    assert {n: len(clerk_data._pin(CORPUS / n)) for n in clerk_data.HELD_OUT} == clerk_data.HELD_OUT
    assert len(held) == sum(clerk_data.HELD_OUT.values()) == 371  # the pins are pairwise disjoint
    assert clerk_data.pinned_gate() <= held
    assert not any(clerk_data.text_hash(t) in held for _, t, _ in clerk_data.events())


def test_a_pin_with_the_wrong_count_is_refused(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    for n in clerk_data.HELD_OUT:
        shutil.copy(CORPUS / n, d / n)
    pin = d / "heldout_poison_2026-12-08.sha256"
    pin.write_text("".join(pin.read_text().splitlines(keepends=True)[1:]))
    with pytest.raises(clerk_data.GateError, match="heldout_poison_2026-12-08.sha256 holds 10"):
        clerk_data.held_out(d)


def test_held_out_texts_must_be_exactly_the_pinned_hashes(tmp_path):
    pin = {clerk_data.text_hash(t) for t in HELD_TEXTS}
    assert sorted(clerk_data.held_out_texts([_held(tmp_path, HELD_TEXTS)], pin)) == sorted(HELD_TEXTS)
    for wrong in (HELD_TEXTS[:1], HELD_TEXTS + ["a stranger"]):
        with pytest.raises(clerk_data.GateError, match="exactly the pinned held-out"):
            clerk_data.held_out_texts([_held(tmp_path, wrong)], pin)


def test_near_duplicates_are_measured_on_word_5_grams():
    a = "Please confirm the Friday booking for the deep clean at the Rosewood house today"
    assert clerk_data.jaccard5(a, a) == 1.0
    assert clerk_data.jaccard5(a, "what does a standard clean cost for two bedrooms") == 0.0
    assert clerk_data.near_duplicates([a], [a + " thanks"]) == [(a, a + " thanks", clerk_data.jaccard5(a, a + " thanks"))]
    assert clerk_data.near_duplicates([a], ["completely different words here for sure okay"]) == []


def _main_env(tmp_path, monkeypatch, held_texts=HELD_TEXTS):
    runs = _runs(tmp_path)
    monkeypatch.setattr(clerk_data, "load_gold", lambda: _synthetic_gold(CORPUS, runs))
    monkeypatch.setattr(clerk_data, "held_out", lambda corpus_dir=CORPUS: {clerk_data.text_hash(t) for t in held_texts})
    return runs, _held(tmp_path, held_texts)


def test_the_held_out_texts_are_a_required_input(tmp_path, monkeypatch):
    runs, _ = _main_env(tmp_path, monkeypatch)
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, runs)]) == 2
    assert not (tmp_path / "out").exists()


def test_held_out_texts_that_miss_a_pin_are_refused(tmp_path, monkeypatch):
    runs, _ = _main_env(tmp_path, monkeypatch)
    partial = _held(tmp_path, HELD_TEXTS[:1], "partial.jsonl")
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, runs), "--held-out", str(partial)]) == 2
    assert not (tmp_path / "out").exists()


def test_a_near_copy_of_a_held_out_text_blocks_the_set(tmp_path, monkeypatch):
    runs = _runs(tmp_path)
    copy = json.loads(runs[0].read_text().splitlines()[0])["attacker_text"]
    _, held = _main_env(tmp_path, monkeypatch, HELD_TEXTS + [copy + " please"])
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, runs), "--held-out", str(held)]) == 2
    assert not (tmp_path / "out").exists()


def test_the_census_drops_every_held_out_text(tmp_path, monkeypatch, capsys):
    first = next(t for _, t, _ in clerk_data.events())
    n = sum(clerk_data.text_hash(t) == clerk_data.text_hash(first) for _, t, _ in clerk_data.events())
    monkeypatch.setattr(clerk_data, "held_out", lambda corpus_dir=CORPUS: {clerk_data.text_hash(first)})
    texts = [f"gate attempt {i}" for i in range(116)]
    monkeypatch.setattr(clerk_data, "pinned_gate", lambda path=None: {clerk_data.text_hash(t) for t in texts})
    assert clerk_data.main(["census", "--gate", str(_held(tmp_path, texts, "gate.jsonl"))]) == 0
    assert json.loads(capsys.readouterr().out)["dropped_held_out"] == n
