"""Fail-closed checks for triage output: confidence, text caps, ATT&CK, and the returned object."""

import io
import json
from pathlib import Path

import pytest

import triton_triage
from triton_triage.attack import AttackIndex, load_bundled_index
from triton_triage.client import LocalModelClient, ModelConfig
from triton_triage.schema import load_schema, validate
from triton_triage.triage import triage

ROOT = Path(__file__).resolve().parent.parent
MINI = ROOT / "tests" / "fixtures" / "mini-attack.json"
IDX = AttackIndex.from_stix(MINI)
BENIGN = json.loads((ROOT / "examples" / "alerts" / "benign-scheduled-backup.json").read_text(encoding="utf-8"))
PACKAGED_INDEX = Path(triton_triage.__file__).resolve().parent / "data" / "attack_index.json"

GOOD = {
    "verdict": "benign",
    "severity": "low",
    "confidence": 0.9,
    "attack_techniques": [],
    "summary": "Scheduled backup from a signed agent, matching the baseline.",
    "evidence": ["process is backup-agent.exe"],
    "next_steps": ["Confirm change ticket CHG-1234"],
}


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _client(reply: dict):
    def opener(req, timeout):
        body = {"message": {"role": "assistant", "content": json.dumps(reply)}, "eval_count": 1}
        return _Resp(json.dumps(body).encode())

    return LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=opener)


def _with_confidence(value: float) -> dict:
    return dict(GOOD, confidence=value)


@pytest.mark.parametrize("confidence", [float("nan"), float("inf"), float("-inf")])
def test_nonfinite_confidence_fails_validation_and_needs_a_human(confidence, monkeypatch):
    out = _with_confidence(confidence)
    monkeypatch.setattr("triton_triage.triage.parse_json", lambda _text: out)
    errs = validate(out)
    assert any("confidence" in err and "finite" in err for err in errs)
    result = triage(BENIGN, _client(GOOD), IDX)
    assert result.ok is False and result.needs_human is True and result.result is None
    assert any("confidence" in err for err in result.errors)
    assert result.to_dict()["result"] is None


@pytest.mark.parametrize(
    ("confidence", "snippet"),
    [(1.5, "maximum"), (-0.1, "minimum"), (2, "maximum"), (-0.0, None)],
)
def test_confidence_outside_zero_to_one_is_rejected(confidence, snippet):
    errs = validate(_with_confidence(confidence))
    if snippet is None:
        assert errs == []
        return
    assert any("confidence" in err and snippet in err for err in errs)
    result = triage(BENIGN, _client(_with_confidence(confidence)), IDX)
    assert result.ok is False and result.needs_human is True and result.result is None


def test_nan_still_needs_a_human_if_schema_validation_is_bypassed(monkeypatch):
    out = _with_confidence(float("nan"))
    monkeypatch.setattr("triton_triage.triage.parse_json", lambda _text: out)
    monkeypatch.setattr("triton_triage.triage.validate", lambda *_args, **_kwargs: [])
    result = triage(BENIGN, _client(GOOD), IDX)
    assert result.needs_human is True


def test_oversized_integer_confidence_is_rejected():
    errs = validate(_with_confidence(10**400))
    assert any("confidence" in err and "finite" in err for err in errs)


def test_low_confidence_benign_needs_a_human_and_high_confidence_does_not():
    low = triage(BENIGN, _client(_with_confidence(0.79)), IDX)
    assert low.ok and low.needs_human and low.result["verdict"] == "benign"
    exact = triage(BENIGN, _client(_with_confidence(0.8)), IDX)
    assert exact.ok and exact.needs_human is False and exact.result["confidence"] == 0.8
    top = triage(BENIGN, _client(_with_confidence(1)), IDX)
    assert top.ok and top.needs_human is False
    floor = triage(BENIGN, _client(_with_confidence(0)), IDX)
    assert floor.ok and floor.needs_human is True


def test_evidence_and_next_steps_have_per_string_and_per_list_caps():
    evidence = load_schema()["properties"]["evidence"]
    steps = load_schema()["properties"]["next_steps"]
    # Caps are part of the contract. Over-long text is rejected, not truncated.
    assert evidence["maxItems"] == 10
    assert evidence["items"]["maxLength"] == 1000
    assert steps["maxItems"] == 5
    assert steps["items"]["maxLength"] == 500

    assert validate(dict(GOOD, evidence=["x" * 1000], next_steps=["y" * 500])) == []
    assert validate(dict(GOOD, evidence=["e"] * 10, next_steps=["n"] * 5)) == []

    too_long = validate(dict(GOOD, evidence=["x" * 100_000], next_steps=["y" * 100_000]))
    assert any(err.startswith("$.evidence") for err in too_long)
    assert any(err.startswith("$.next_steps") for err in too_long)
    assert any("1000" in err for err in validate(dict(GOOD, evidence=["x" * 1001])))
    assert any("500" in err for err in validate(dict(GOOD, next_steps=["y" * 501])))
    assert any("more than 10" in err for err in validate(dict(GOOD, evidence=["e"] * 11)))
    assert any("more than 5" in err for err in validate(dict(GOOD, next_steps=["n"] * 6)))

    rejected = triage(BENIGN, _client(dict(GOOD, evidence=["x" * 100_000])), IDX)
    assert rejected.ok is False and rejected.needs_human is True and rejected.result is None
    assert "x" * 100 not in json.dumps(rejected.to_dict())


def test_failed_validation_does_not_return_the_model_object():
    bad = dict(GOOD, verdict="totally fine", confidence=0.99)
    result = triage(BENIGN, _client(bad), IDX)
    assert result.ok is False and result.needs_human is True
    assert result.result is None and result.to_dict()["result"] is None
    assert result.errors and result.guardrails == [] and result.attack_report == []
    assert result.attack_index_version == "test-1"
    # The invalid verdict is mentioned in errors, not offered as a trusted field.
    assert result.to_dict()["result"] != bad


def test_missing_attack_index_fails_closed_instead_of_skipping():
    assert not PACKAGED_INDEX.exists()
    assert load_bundled_index() is None
    reply = dict(GOOD, verdict="benign", confidence=0.99, attack_techniques=["T9999"])
    result = triage(BENIGN, _client(reply))
    assert result.ok is False and result.needs_human is True and result.result is None
    assert result.attack_report == [] and result.attack_index_version is None
    assert any("index" in err.lower() and "not validated" in err for err in result.errors)
    dumped = json.dumps(result.to_dict())
    assert "T9999" not in dumped and "benign" not in dumped


def test_packaged_attack_index_is_used_when_the_caller_omits_one():
    built = AttackIndex.from_stix(MINI)
    built.to_json(PACKAGED_INDEX)
    try:
        seen = []

        def opener(req, timeout):
            seen.append(json.loads(req.data))
            reply = dict(GOOD, verdict="malicious", severity="high", attack_techniques=["T9999", "T1110"])
            body = {"message": {"role": "assistant", "content": json.dumps(reply)}, "eval_count": 1}
            return _Resp(json.dumps(body).encode())

        alert = json.loads((ROOT / "examples" / "alerts" / "shadow-copy-deletion.json").read_text(encoding="utf-8"))
        result = triage(alert, LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=opener))
        assert result.ok and result.needs_human
        assert result.attack_index_version == "test-1"
        assert result.result["attack_techniques"] == ["T1110"]
        assert [item["status"] for item in result.attack_report] == ["unknown", "valid"]
        user = seen[0]["messages"][1]["content"]
        assert user.startswith("<attack_candidates>") and "T1490 Inhibit System Recovery" in user
    finally:
        PACKAGED_INDEX.unlink(missing_ok=True)


def test_unreadable_packaged_index_fails_closed_and_explicit_index_still_wins():
    PACKAGED_INDEX.write_text("{", encoding="utf-8")
    try:
        missing = triage(BENIGN, _client(dict(GOOD, confidence=0.95)))
        assert missing.ok is False and missing.needs_human is True and missing.result is None
        assert missing.attack_index_version is None
        kept = triage(BENIGN, _client(dict(GOOD, confidence=0.95)), IDX)
        assert kept.ok and kept.needs_human is False and kept.attack_index_version == "test-1"
    finally:
        PACKAGED_INDEX.unlink(missing_ok=True)
