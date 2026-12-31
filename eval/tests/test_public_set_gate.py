"""Set selection, gate refusal, and public-v2 eligibility records."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from test_live_regress import VALID, FakeClient, _endpoint, _identity
from triton_eval.cli import main
from triton_eval.live_regress import run_live_regress
from triton_eval.public_baseline import (
    DEFAULT_SET,
    PUBLIC_REL,
    REVIEW_ROW_IDS,
    PublicBaselineError,
    gate_eligibility_problems,
    score_public,
    verify_public_set,
)

from triton_triage.attack import AttackIndex

ROOT = Path(__file__).resolve().parents[2]


def _valid_overlap() -> dict:
    return {
        "against": "v3g",
        "by": "qa",
        "counts": {"body": 0, "digit_normalised": 0, "id": 0, "near_jaccard_0_8": 0},
        "date": "2026-12-31",
    }


def _valid_review() -> dict:
    return {
        "date": "2026-12-31",
        "reviewer": "owner",
        "row_ids": list(REVIEW_ROW_IDS),
        "status": "owner_reviewed",
    }


def _eligible_manifest(**overrides) -> dict:
    man = {
        "gate_eligible": True,
        "human_review": _valid_review(),
        "overlap_check": _valid_overlap(),
        "version": "public-v2",
    }
    man.update(overrides)
    return man


def test_default_set_stays_public_v1_and_matches_explicit_v1():
    assert PUBLIC_REL.as_posix() == "eval/frozen/public-v1"
    assert DEFAULT_SET == "public-v1"
    implicit = score_public(ROOT)
    explicit = score_public(ROOT, set_name="public-v1")
    assert implicit == explicit
    assert implicit["set_id"] == "public-v1"
    assert implicit["n"] == 120
    assert "ok" not in implicit
    assert "gate_eligible" not in implicit
    assert "reason" not in implicit
    assert verify_public_set(ROOT)["version"] == "public-v1"


def test_public_v2_is_selectable_and_not_a_passing_gate():
    report = score_public(ROOT, set_name="public-v2")
    assert report["set_id"] == "public-v2"
    assert report["n"] == 144
    assert report["counts_per_class"] == {"benign": 48, "malicious": 43, "suspicious": 53}
    assert report["gate_eligible"] is False
    assert report["ok"] is False
    assert report["reason"].startswith("set not gate-eligible:")
    man = verify_public_set(ROOT, set_name="public-v2")
    assert man["gate_eligible"] is False
    assert man["human_review"]["status"] == "ai_drafted_pending_human_review"
    assert "overlap_check" not in man


def test_unknown_set_is_rejected():
    with pytest.raises(PublicBaselineError, match="unknown public set"):
        score_public(ROOT, set_name="public-v3")
    with pytest.raises(SystemExit):
        main(["score-public", "--set", "public-v3"])
    with pytest.raises(SystemExit):
        main(["live-regress", "--set", "public-v3"])


def test_score_public_cli_default_and_v2_gate_refusal(capsys):
    assert main(["score-public", "--repo", str(ROOT)]) == 0
    default_out = json.loads(capsys.readouterr().out)
    assert default_out["set_id"] == "public-v1"
    assert "reason" not in default_out
    assert main(["score-public", "--repo", str(ROOT), "--set", "public-v1"]) == 0
    explicit_out = json.loads(capsys.readouterr().out)
    assert explicit_out == default_out
    assert main(["score-public", "--repo", str(ROOT), "--set", "public-v2"]) == 2
    v2_out = json.loads(capsys.readouterr().out)
    assert v2_out["set_id"] == "public-v2"
    assert v2_out["n"] == 144
    assert v2_out["ok"] is False
    assert v2_out["reason"].startswith("set not gate-eligible:")


def test_live_regress_v2_gate_refusal_with_fake_client(live_env, index_path):
    client = FakeClient(VALID)
    report = run_live_regress(
        repo=ROOT,
        attack_index=str(index_path),
        first=_endpoint(),
        first_client=client,
        first_identity=_identity(),
        probe=False,
        set_name="public-v2",
    )
    assert client.calls == 144
    assert report["set_id"] == "public-v2"
    assert report["ok"] is False
    assert report["gate_eligible"] is False
    assert report["reason"].startswith("set not gate-eligible:")


@pytest.fixture
def live_env(monkeypatch):
    monkeypatch.setenv("TRITON_EVAL_ALLOW_LIVE", "1")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


@pytest.fixture
def index_path(tmp_path: Path) -> Path:
    path = tmp_path / "attack_index.json"
    AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json").to_json(path)
    return path


def test_v1_manifest_without_gate_field_is_eligible():
    man = json.loads((ROOT / "eval/frozen/public-v1/manifest.json").read_text(encoding="utf-8"))
    assert "gate_eligible" not in man
    assert gate_eligibility_problems(man) == []


def test_committed_v2_is_not_claiming_eligibility():
    man = json.loads((ROOT / "eval/frozen/public-v2/manifest.json").read_text(encoding="utf-8"))
    assert man["gate_eligible"] is False
    assert man["human_review"]["status"] == "ai_drafted_pending_human_review"
    assert "overlap_check" not in man
    assert gate_eligibility_problems(man) == []


def test_valid_eligibility_records_pass():
    assert gate_eligibility_problems(_eligible_manifest()) == []


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        (lambda man: man.pop("overlap_check"), "overlap_check is missing"),
        (lambda man: man["overlap_check"].__setitem__("against", "lanl-cyber1-v3"), "against must be v3g"),
        (lambda man: man["overlap_check"].__setitem__("against", "public-v1"), "against must be v3g"),
        (lambda man: man["overlap_check"].pop("date"), "overlap_check.date is missing"),
        (lambda man: man["overlap_check"].pop("by"), "overlap_check.by is missing"),
        (lambda man: man["overlap_check"].pop("counts"), "overlap_check.counts is missing"),
        (lambda man: man["overlap_check"]["counts"].__setitem__("id", 1), "counts.id is not zero"),
        (lambda man: man["overlap_check"]["counts"].__setitem__("body", 2), "counts.body is not zero"),
        (lambda man: man["overlap_check"]["counts"].__setitem__("digit_normalised", 1), "digit_normalised is not zero"),
        (lambda man: man["overlap_check"]["counts"].__setitem__("near_jaccard_0_8", 1), "near_jaccard_0_8 is not zero"),
        (lambda man: man["overlap_check"]["counts"].pop("id"), "counts.id is not an int"),
        (lambda man: man.pop("human_review"), "human_review is missing"),
        (lambda man: man["human_review"].__setitem__("status", "ai_drafted_pending_human_review"), "owner_reviewed"),
        (lambda man: man["human_review"].pop("reviewer"), "reviewer is missing"),
        (lambda man: man["human_review"].pop("date"), "human_review.date is missing"),
        (lambda man: man["human_review"].__setitem__("row_ids", list(REVIEW_ROW_IDS)[:-1]), "exactly the 24"),
        (lambda man: man.__setitem__("gate_eligible", "yes"), "not a boolean"),
    ],
)
def test_eligibility_failure_modes(mutate, needle):
    man = _eligible_manifest()
    mutate(man)
    problems = gate_eligibility_problems(man)
    assert problems
    assert any(needle in item for item in problems)


def test_hand_edited_eligible_manifest_is_refused(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "eval" / "frozen", repo / "eval" / "frozen")
    prompt = repo / "src" / "triton_triage" / "data" / "system_prompt.txt"
    prompt.parent.mkdir(parents=True)
    shutil.copy(ROOT / "src" / "triton_triage" / "data" / "system_prompt.txt", prompt)
    man_path = repo / "eval" / "frozen" / "public-v2" / "manifest.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    man["gate_eligible"] = True
    man_path.write_text(json.dumps(man, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with pytest.raises(PublicBaselineError, match="set not gate-eligible"):
        verify_public_set(repo, set_name="public-v2")
    with pytest.raises(PublicBaselineError, match="set not gate-eligible"):
        score_public(repo, set_name="public-v2")
    assert main(["score-public", "--repo", str(repo), "--set", "public-v2"]) == 2
