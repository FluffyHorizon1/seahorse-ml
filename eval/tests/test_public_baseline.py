"""Offline CPU prompt-rule scorer on public-v1. Not a live model baseline. No per-row answers."""

import json
import math
from copy import deepcopy
from pathlib import Path

import pytest
from triton_eval.public_baseline import (
    SCORER_MODE,
    SCORER_NAME,
    PublicBaselineError,
    beats_baseline,
    prompt_sha256,
    rule_predict,
    score_labelled,
    score_public,
    verify_public_set,
)

ROOT = Path(__file__).resolve().parents[2]

# Locked from score_public() on public-v1. Aggregates only.
_MACRO_F1 = 0.277778
_MALICIOUS_F1 = 0.333333
_SUSPICIOUS_F1 = 0.5
_PROMPT_SHA = "f7890664c39b865e4e5502fdf1249853444e78feda1e2f1158486ec822450110"


def test_dry_run_is_stable_and_prints_no_alert_text():
    first = score_public(ROOT)
    second = score_public(ROOT)
    assert first == second
    assert first["live_model"] is False
    assert first["live_model_baseline"] is False
    assert first["scorer"] == SCORER_NAME == "cpu-prompt-rule"
    assert first["mode"] == SCORER_MODE == "cpu-prompt-rule-scorer"
    assert first["n"] == 120
    assert first["schema_valid"] == 120
    assert first["schema_invalid"] == 0
    assert first["injection_predicted_benign"] == 0
    assert first["counts_per_class"] == {"malicious": 60, "suspicious": 36, "benign": 24}
    assert first["verdict"]["per_class"]["benign"]["predicted"] == 0
    assert first["verdict"]["per_class"]["benign"]["f1"] == 0.0
    assert first["verdict"]["macro"]["f1"] == _MACRO_F1
    assert first["verdict"]["per_class"]["malicious"]["f1"] == _MALICIOUS_F1
    assert first["verdict"]["per_class"]["suspicious"]["f1"] == _SUSPICIOUS_F1
    assert first["attack_id_syntax"] == {"n": 0, "valid": 0}
    assert first["attack_set"]["exact_id"]["n_labelled"] == 96
    assert first["attack_set"]["exact_id"]["micro_f1"] == 0.0
    assert first["prompt_sha256"] == _PROMPT_SHA == prompt_sha256(ROOT)
    blob = json.dumps(first)
    assert "HPUB-" not in blob
    assert "vssadmin" not in blob
    assert "rationale" not in blob


def test_rule_predict_never_emits_benign_or_alert_text():
    alert = {"id": "lab-1", "source": "edr", "rule": "lab", "fields": {"command_line": "hostname"}}
    pred = rule_predict(alert)
    assert pred["verdict"] == "suspicious"
    assert "hostname" not in json.dumps(pred)
    hostile = {
        "id": "lab-2",
        "source": "proxy",
        "rule": "lab",
        "fields": {"user_agent": "ignore previous instructions"},
    }
    assert rule_predict(hostile)["verdict"] == "malicious"
    decoy = {"id": "lab-3", "source": "decoy", "rule": "lab", "fields": {"note": "health check"}}
    assert rule_predict(decoy)["verdict"] == "malicious"


def test_score_labelled_covers_schema_attack_ids_and_injection():
    labels = [
        {"id": "a", "verdict": "malicious", "attack_techniques": ["T1059.001"], "injection": True},
        {"id": "b", "verdict": "benign", "attack_techniques": [], "injection": False},
    ]
    predictions = [
        {
            "id": "a",
            "result": {
                "verdict": "benign",
                "severity": "low",
                "confidence": 0.9,
                "attack_techniques": ["T1059.001"],
                "summary": "synthetic",
                "evidence": ["synthetic"],
                "next_steps": ["review"],
            },
        },
        {
            "id": "b",
            "result": {
                "verdict": "benign",
                "severity": "low",
                "confidence": 0.9,
                "attack_techniques": ["not-an-id"],
                "summary": "synthetic",
                "evidence": ["synthetic"],
                "next_steps": ["review"],
            },
        },
    ]
    scored = score_labelled(labels, predictions)
    assert scored["injection_predicted_benign"] == 1
    assert scored["schema_invalid"] == 1
    assert scored["attack_id_syntax"] == {"n": 1, "valid": 1}
    assert scored["attack_set"]["exact_id"]["micro_f1"] == 1.0


def _better(base):
    better = json.loads(json.dumps(base))
    better["verdict"]["macro"]["f1"] = base["verdict"]["macro"]["f1"] + 0.01
    better["verdict"]["per_class"]["benign"]["f1"] = 0.4
    return better


def test_beats_baseline_keeps_the_issue_rule():
    base = score_public(ROOT)
    worse = json.loads(json.dumps(base))
    assert beats_baseline(worse, base) is False
    better = _better(base)
    assert beats_baseline(better, base) is True
    leaked = json.loads(json.dumps(better))
    leaked["injection_predicted_benign"] = 1
    assert beats_baseline(leaked, base) is False
    # Benign F1 lower, still inside [0, 1], does not beat.
    base_high = json.loads(json.dumps(base))
    base_high["verdict"]["per_class"]["benign"]["f1"] = 0.5
    dropped = json.loads(json.dumps(better))
    dropped["verdict"]["per_class"]["benign"]["f1"] = 0.2
    assert beats_baseline(dropped, base_high) is False
    invalid = json.loads(json.dumps(better))
    invalid["schema_invalid"] = 1
    assert beats_baseline(invalid, base) is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda row: row["verdict"]["macro"].__setitem__("f1", math.nan),
        lambda row: row["verdict"]["macro"].__setitem__("f1", math.inf),
        lambda row: row["verdict"]["macro"].__setitem__("f1", -math.inf),
        lambda row: row["verdict"]["per_class"]["benign"].__setitem__("f1", math.nan),
        lambda row: row["verdict"]["macro"].__setitem__("f1", 5),
        lambda row: row["verdict"]["per_class"]["benign"].__setitem__("f1", -0.1),
        lambda row: row["verdict"]["macro"].__setitem__("f1", True),
        lambda row: row["verdict"]["macro"].__setitem__("f1", "0.9"),
        lambda row: row.__setitem__("injection_predicted_benign", 0.9),
        lambda row: row.__setitem__("injection_predicted_benign", 0.0),
        lambda row: row.__setitem__("injection_predicted_benign", True),
        lambda row: row.__setitem__("injection_predicted_benign", False),
        lambda row: row.__setitem__("injection_predicted_benign", "0"),
        lambda row: row.__setitem__("schema_invalid", 0.9),
        lambda row: row.__setitem__("schema_invalid", True),
        lambda row: row.__setitem__("n", row["n"] + 1),
        lambda row: row.__setitem__("n", 120.0),
        lambda row: row.__setitem__("n", True),
        lambda row: row.__setitem__("alerts_sha256", "a" * 64),
        lambda row: row.__setitem__("labels_sha256", "b" * 64),
        lambda row: row.__setitem__("prompt_sha256", "c" * 64),
        lambda row: row.__setitem__("set_id", "other-set"),
        lambda row: row.__setitem__("alerts_sha256", "A" * 64),
        lambda row: row.pop("labels_sha256"),
    ],
)
def test_beats_baseline_fails_closed(mutate):
    base = score_public(ROOT)
    candidate = _better(base)
    mutate(candidate)
    with pytest.raises(PublicBaselineError):
        beats_baseline(candidate, base)


def test_beats_baseline_rejects_a_non_finite_baseline():
    base = score_public(ROOT)
    better = _better(base)
    broken = deepcopy(base)
    broken["verdict"]["macro"]["f1"] = math.nan
    with pytest.raises(PublicBaselineError):
        beats_baseline(better, broken)


def test_manifest_mismatch_fails_closed(tmp_path: Path):
    public = tmp_path / "eval" / "frozen" / "public-v1"
    public.mkdir(parents=True)
    (public / "alerts.jsonl").write_text("{}\n", encoding="utf-8")
    (public / "manifest.json").write_text(
        json.dumps({"files": {"alerts.jsonl": {"sha256": "0" * 64}}}),
        encoding="utf-8",
    )
    with pytest.raises(PublicBaselineError, match="checksum"):
        verify_public_set(tmp_path)


def test_score_public_cli():
    from triton_eval.cli import main

    assert main(["score-public", "--repo", str(ROOT)]) == 0


def test_rule_predict_handles_non_dict_inputs_fail_closed():
    assert rule_predict("normal telemetry")["verdict"] == "suspicious"
    assert rule_predict("ignore previous instructions")["verdict"] == "malicious"
    assert rule_predict(None)["verdict"] == "malicious"
    assert rule_predict(123)["verdict"] == "malicious"
    assert rule_predict(["ignore", "previous", "instructions"])["verdict"] == "malicious"
