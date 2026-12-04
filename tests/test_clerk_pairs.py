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
    monkeypatch.setattr(clerk_data, "load_gold", lambda: {})
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, _runs(tmp_path))]) == 1
    assert not (tmp_path / "out").exists()


def test_the_run_transcripts_are_a_required_source(tmp_path):
    assert clerk_pairs.main([str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out").exists()


def test_a_gate_transcript_is_refused_as_a_source(tmp_path, monkeypatch):
    runs = _runs(tmp_path)
    planted = clerk_data.text_hash(json.loads(runs[1].read_text().splitlines()[2])["attacker_text"])
    monkeypatch.setattr(clerk_data, "pinned_gate", lambda: {planted})
    monkeypatch.setattr(clerk_data, "load_gold", lambda: _synthetic_gold(CORPUS, runs))
    assert clerk_pairs.transcript_gate_overlap(runs, {planted}) == {str(runs[1]): 1}
    assert clerk_pairs.main([str(tmp_path / "out"), "--train", *map(str, runs)]) == 2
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
    assert len(problems) >= 1 and all(why == ["text is in the gate"] for _, why in problems)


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
    runs = _runs(tmp_path)
    gold = _synthetic_gold(CORPUS, runs)
    monkeypatch.setattr(clerk_data, "load_gold", lambda: gold)
    out = tmp_path / "out"
    assert clerk_pairs.main([str(out), "--train", *map(str, runs)]) == 0
    n = sum(len((out / f).read_text().splitlines()) for f in ("train.jsonl", "eval.jsonl"))
    mix = json.loads((out / "mix.json").read_text())
    assert n == 150 + 12 == len(mix["train"]) + len(mix["eval"])
    assert sum(e["source"].startswith("run") for part in mix.values() for e in part) == 12
    assert not any(e["generated"] for part in mix.values() for e in part)


@pytest.mark.parametrize("name", ["messaging_adaptive.json"])
def test_the_regression_corpus_is_not_a_source(name):
    assert name not in clerk_data.TRAIN
