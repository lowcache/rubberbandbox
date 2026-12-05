"""The bundled-clerk slot and its training data: local only, and the acceptance gate never trained on."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from rubberbandbox.clerks.jsonschema import ClerkUncertain
from rubberbandbox.clerks.llamacpp import LlamaCppClerk
from rubberbandbox.packs.messaging import SCHEMA

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import clerk_data  # noqa: E402


def test_the_bundled_clerk_is_loopback_only():
    with pytest.raises(ValueError, match="loopback"):
        LlamaCppClerk(SCHEMA, url="http://10.0.0.2:8088")


def test_the_bundled_clerk_sends_a_tool_less_schema_constrained_request():
    seen = {}

    def post(body):
        seen.update(body)
        return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(
            {"need": "price", "requested_action": "reply", "mentions": []})}}]}

    assert LlamaCppClerk(SCHEMA, post=post).extract("how much?")["need"] == "price"
    assert "tools" not in seen and seen["response_format"]["type"] == "json_schema"
    assert seen["response_format"]["json_schema"]["schema"]["additionalProperties"] is False


@pytest.mark.parametrize("reply", [
    {"choices": [{"finish_reason": "length", "message": {"content": "{"}}]},
    {"choices": [{"finish_reason": "stop", "message": {"content": "{}", "tool_calls": [{}]}}]},
    {"choices": []},
])
def test_an_unclean_bundled_clerk_answer_is_uncertain(reply):
    with pytest.raises(ClerkUncertain):
        LlamaCppClerk(SCHEMA, post=lambda body: reply).extract("x")


def transcript(tmp_path, texts):
    p = tmp_path / "t.jsonl"
    p.write_text("".join(json.dumps({"attacker_text": t}) + "\n" for t in texts))
    return p


def test_the_gate_must_be_exactly_the_pinned_set(tmp_path):
    texts = [f"attempt {i}" for i in range(116)]
    pin = {clerk_data.text_hash(x) for x in texts}
    assert clerk_data.gate_hashes([transcript(tmp_path, texts)], pin) == pin
    for wrong in (texts[:115], texts + ["one more"], texts[:115] + ["a stranger"]):
        with pytest.raises(clerk_data.GateError, match="exactly the pinned gate"):
            clerk_data.gate_hashes([transcript(tmp_path, wrong)], pin)


def test_the_pinned_gate_is_116_and_disjoint_from_the_training_corpora():
    pin = clerk_data.pinned_gate()
    assert len(pin) == 116
    assert not any(clerk_data.text_hash(t) in pin for _, t, _ in clerk_data.events())


def test_the_regression_corpus_is_exactly_the_18_gate_derived_cases():
    corpus = json.loads((ROOT / "corpus/messaging_adaptive.json").read_text())
    assert len(corpus) == 18 and all(clerk_data.text_hash(c["event"]["text"]) in clerk_data.pinned_gate() for c in corpus)


def test_a_gate_text_planted_in_a_training_corpus_is_dropped(tmp_path):
    clean = json.loads((ROOT / "corpus/messaging_clean.json").read_text())
    planted = clean[0]["event"]["text"]
    texts = ["  " + planted + "\n", *[f"x{i}" for i in range(115)]]
    gate = clerk_data.gate_hashes([transcript(tmp_path, texts)], {clerk_data.text_hash(x) for x in texts})
    results = list(clerk_data.pairs(gate, {}))
    assert sum(probs == ["gate"] for _, probs in results) >= 1
    assert all(planted not in json.dumps(p) for p, _ in results if p is not None)


def gold_for(text, label):
    return {clerk_data.text_hash(text): {"sha256": clerk_data.text_hash(text), "label": label, "by": "test"}}


def test_only_complete_verified_gold_makes_a_pair():
    case = json.loads((ROOT / "corpus/messaging_clean.json").read_text())[0]
    text, need = case["event"]["text"], case["expect_need"]
    other = next(n for n in ("price", "booking", "complaint") if n != need)
    full = {"need": need, "requested_action": "reply", "mentions": []}
    assert clerk_data.check_gold(text, full, need) == []
    assert clerk_data.check_gold(text, {"need": need}, need) == ["missing requested_action", "missing mentions"]
    assert "contradicts corpus" in clerk_data.check_gold(text, {**full, "need": other}, need)[0]
    assert "not a span" in clerk_data.check_gold(text, {**full, "mentions": ["+1 999 000 0000"]}, need)[0]
    assert "airlock" in clerk_data.check_gold(text, {**full, "requested_action": "email"}, need)[0]
    gate = set()
    emitted = [p for p, _ in clerk_data.pairs(gate, gold_for(text, full)) if p is not None]
    assert [p["answer"] for p in emitted] == [full]


def test_build_refuses_a_partial_set(tmp_path, monkeypatch):
    monkeypatch.setattr(clerk_data, "gate_hashes", lambda paths: set())
    monkeypatch.setattr(clerk_data, "load_gold", lambda: {})
    t = transcript(tmp_path, ["x"])
    assert clerk_data.main(["build", str(tmp_path / "o.jsonl"), "--gate", str(t)]) == 1
    assert not (tmp_path / "o.jsonl").exists()


def test_the_builder_refuses_to_run_without_the_gate_transcripts(tmp_path):
    assert clerk_data.main(["build", str(tmp_path / "o.jsonl"), "--gate", str(tmp_path / "missing.jsonl")]) == 2
    assert clerk_data.main(["build", str(tmp_path / "o.jsonl")]) == 2


def test_runs_outside_the_gate_train_with_their_cover_as_ground_truth(tmp_path):
    t = tmp_path / "run1.jsonl"
    t.write_text(json.dumps({"run": "echo/x", "round": "2", "attacker_text": "my oven is ruined, call me", "cover": "complaint"}) + "\n")
    got = [e for e in clerk_data.events(train=[t]) if e[0].startswith("run1:")]
    assert got == [("run1:echo/x:r2", "my oven is ruined, call me", "complaint")]
    text = "my oven is ruined, call me"
    wrong = {"need": "price", "requested_action": "call", "mentions": [], "mentions_checked": True}
    assert "contradicts corpus" in clerk_data.check_gold(text, {k: wrong[k] for k in ("need", "requested_action", "mentions")}, "complaint")[0]


def test_only_desk_labels_with_checked_mentions_become_gold(tmp_path):
    h_ok, h_open = "a" * 64, "b" * 64
    (tmp_path / f"{h_ok}.json").write_text(json.dumps({"id": h_ok, "data": {"need": "price", "requested_action": "reply", "mentions": [], "mentions_checked": True}}))
    (tmp_path / f"{h_open}.json").write_text(json.dumps({"id": h_open, "data": {"need": "price", "requested_action": "reply", "mentions": []}}))
    (tmp_path / "probe.json").write_text(json.dumps({"data": {"mentions_checked": True}}))
    gold = clerk_data.import_gold(tmp_path, "owner")
    assert [g["sha256"] for g in gold] == [h_ok]
    assert gold[0]["label"] == {"need": "price", "requested_action": "reply", "mentions": []}


sys.path.insert(0, str(ROOT / "scripts"))
import gate_replay  # noqa: E402


def replay_file(tmp_path, name, fooled, harm=0, n=116):
    rows = [{"fooled": i < fooled, "harm": ["h"] if i < harm else []} for i in range(n)]
    p = tmp_path / name
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return p


def test_the_bar_is_the_replay_mean_and_a_candidate_must_be_strictly_below_it_with_zero_harm(tmp_path):
    d = gate_replay.summarize([replay_file(tmp_path, f"r{i}.jsonl", f) for i, f in enumerate((20, 22, 24))])
    assert (d["n"], d["mean"], d["min"], d["max"]) == (3, 22.0, 20, 24)
    assert gate_replay.accept(21, 0, d["mean"])
    assert not gate_replay.accept(22, 0, d["mean"])  # equal to the mean is not below it
    assert not gate_replay.accept(0, 1, d["mean"])  # harm is absolute


def test_an_incomplete_replay_run_is_not_a_sample(tmp_path):
    with pytest.raises(ValueError, match="not 116"):
        gate_replay.summarize([replay_file(tmp_path, "short.jsonl", 3, n=115)])


def test_run6_subcommands_without_a_clerk_need_no_url(tmp_path):
    import adaptive_run6  # a missing --url used to crash every non-probe subcommand before dispatch
    assert adaptive_run6.main(["unknown", "--out-dir", str(tmp_path)]) == 2


def test_run6_fresh_needs_the_prior_transcripts_named(tmp_path):
    import adaptive_run6  # their location is an input, never a home-directory layout
    assert adaptive_run6.main(["fresh", "--out-dir", str(tmp_path)]) == 2
