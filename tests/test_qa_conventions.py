"""Proposed per-source gates and the QA fixture pins. Synthetic rows only."""

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

try:
    import numpy as np
except ImportError:  # numpy is on the guard-tests job, not the package extras
    np = None

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("qa_conventions", ROOT / "finetune" / "v3" / "qa_conventions.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["qa_conventions"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_policy_file_is_proposed_and_well_formed():
    qa = _load()
    assert qa.policy_problems(ROOT) == []
    policy = qa.load_policy(ROOT)
    assert policy["status"] == "PROPOSED"
    assert policy["approval"] == "PROPOSED, for Finnian's approval"
    assert policy["not_a_gate_decision"] is True
    assert policy["format_auc"]["pass_at_or_below"] == 0.65
    assert policy["format_auc"]["fail_at_or_above"] == 0.75
    assert policy["format_auc"]["content_review_at_or_above"] == 0.95
    assert policy["shortcut_macro_f1"]["lift_at_or_below"] == 0.02
    assert policy["shortcut_macro_f1"]["dummy_margin"] == 0.10
    assert policy["shortcut_macro_f1"]["not_computed_below_n_val"] == 10
    assert policy["shortcut_macro_f1"]["hard_fail_from_n_val"] == 200
    assert policy["shortcut_macro_f1"]["zero_val_warn_from_n_train"] == 50
    assert policy["scorer_source_slice"]["near_perfect_or_collapsed_numeric_cuts"] is None
    cited = policy["cited_format_auc"] + policy["cited_shortcut_val"]
    assert cited
    for item in cited:
        assert item["in_repo"] is False
        assert item["citation_only"] is True
    assert policy["cited_2026_12_03"]["in_repo"] is False
    assert policy["cited_2026_12_03"]["citation_only"] is True
    assert "triton-lanl-sim" not in json.dumps(policy)
    assert "lanl-cyber1" in json.dumps(policy)


def test_cited_format_auc_stays_inside_the_pass_band():
    qa = _load()
    policy = qa.load_policy(ROOT)
    for item in policy["cited_format_auc"]:
        assert item["in_repo"] is False
        assert qa.format_auc_result(policy, item["auc"], n_rendered=10, n_real=10) == "PASS"
    assert qa.format_auc_result(policy, 0.70, n_rendered=10, n_real=10) == "WARN"
    assert qa.format_auc_result(policy, 0.80, n_rendered=50, n_real=10) == "FAIL"
    assert qa.format_auc_result(policy, 0.80, n_rendered=20, n_real=10, ci_low=0.70) == "WARN"
    assert qa.format_auc_result(policy, 0.80, n_rendered=20, n_real=10, ci_low=0.76) == "FAIL"
    assert qa.format_auc_result(policy, 0.90, n_rendered=9, n_real=100) == "INFO"
    draft = policy["cited_2026_12_03"]
    assert qa.format_auc_result(policy, draft["format_auc_rendered_sources"], n_rendered=10, n_real=10) == "PASS"
    assert qa.content_review(policy, draft["content_auc_about"]) is True
    assert qa.content_review(policy, 0.94) is False


def test_cited_shortcut_scores_match_the_small_n_rule():
    qa = _load()
    policy = qa.load_policy(ROOT)
    by_source = {item["source"]: item for item in policy["cited_shortcut_val"]}
    lanl = by_source["lanl-cyber1"]
    attack = by_source["winsec-splunk-attack_data"]
    otrf = by_source["winsec-otrf-security-datasets"]
    assert qa.shortcut_from_models(policy, n_val=lanl["n_val"], **_scores(lanl)) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=attack["n_val"], **_scores(attack)) == "WARN"
    assert qa.shortcut_from_models(policy, n_val=attack["n_val"], ci_low=0.03, **_scores(attack)) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=attack["n_val"], ci_low=0.02, **_scores(attack)) == "WARN"
    assert qa.shortcut_result(policy, n_val=otrf["n_val"], n_train=0) == "INFO"
    assert qa.shortcut_result(policy, n_val=0, n_train=49) == "INFO"
    assert qa.shortcut_result(policy, n_val=0, n_train=policy["cited_2026_12_03"]["otrf_train_rows"]) == "WARN"
    old = policy["cited_2026_12_03"]["attack_data_val"]
    assert qa.shortcut_from_models(policy, n_val=old["n_val"], **_scores(old)) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=95, majority=0.10, stratified=0.10, lr=0.90, gbdt=0.10) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=200, majority=0.10, stratified=0.10, lr=0.13, gbdt=0.10) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=200, majority=0.10, stratified=0.10, lr=0.12, gbdt=0.10) == "PASS"
    assert qa.shortcut_result(policy, n_val=9, n_train=500, entity_f1=1.0, majority=0.0, stratified=0.0) == "INFO"


def test_source_slice_probe_is_separate_from_the_audit_rule():
    qa = _load()
    policy = qa.load_policy(ROOT)
    assert qa.source_slice_probe(policy, n=563, lift=0.402, macro_f1=0.749) == "FAIL"
    assert qa.source_slice_probe(policy, n=46, lift=0.733, macro_f1=0.968) == "WARN"
    assert qa.source_slice_probe(policy, n=39, lift=0.0, macro_f1=1.0) == "WARN"
    assert qa.source_slice_probe(policy, n=9, lift=0.5, macro_f1=1.0) == "INFO"
    assert qa.source_slice_probe(policy, n=200, lift=0.02, macro_f1=0.5) == "PASS"
    # Three-decimal rounding, not a 1e-12 epsilon: 0.0204 rounds to 0.020.
    assert qa.source_slice_probe(policy, n=200, lift=0.0204, macro_f1=0.5) == "PASS"
    assert qa.source_slice_probe(policy, n=200, lift=0.0205, macro_f1=0.5) == "FAIL"
    assert qa.source_slice_probe(policy, n=50, lift=0.0, macro_f1=0.9994) == "PASS"
    assert qa.source_slice_probe(policy, n=50, lift=0.0, macro_f1=0.9995) == "WARN"


def test_synthetic_record_hash_blocks_a_copy_and_lets_a_fresh_row_through():
    qa = _load()
    stand_in = {
        "id": "SYN-QA-1",
        "do_not_train": True,
        "text": "synthetic stand-in phrase for the pin test",
        "alert": {"source": "sigma", "rule": "r", "fields": {"line": "synthetic stand-in phrase"}},
    }
    fresh = {"id": "SYN-QA-2", "alert": {"source": "auth", "rule": "r", "fields": {"line": "ordinary authentication"}}}
    bag = qa.hash_set_from_rows([stand_in])
    assert qa.row_blocked(stand_in, bag)
    assert not qa.row_blocked(fresh, bag)
    copied = {"id": "SYN-QA-3", "alert": stand_in["alert"]}
    assert qa.row_blocked(copied, bag)
    same_text = {"id": "SYN-QA-4", "text": stand_in["text"]}
    assert qa.row_blocked(same_text, bag)


def _pin_row(path, status="active", verified="Triton QA, 2026-12-14", kind="fixture-jsonl", digest="ab", count="1"):
    cells = ["2026-12-14", path, "note", digest, "id", kind, count, "train/val", "qa", verified, status]
    return "| " + " | ".join(cells) + " |"


def _digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _one_pin(tmp_path, *, body: bytes | None, digest: str, count: str):
    qa = _load()
    repo = tmp_path / "repo"
    rel = "tests/fixtures/one.jsonl"
    (repo / "eval").mkdir(parents=True)
    if body is not None:
        path = repo / rel
        path.parent.mkdir(parents=True)
        path.write_bytes(body)
    header = "| Added | Path | Contents | sha256 | id | kind | n_keys | scope | added_by | verified_by | status |"
    rule = "|---|---|---|---|---|---|---|---|---|---|---|"
    registry = "\n".join([header, rule, _pin_row(rel, digest=digest, count=count), ""])
    (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").write_text(registry, encoding="utf-8")
    return qa.fixture_pin_problems(repo)


def test_nan_shortcut_or_probe_score_fails():
    qa = _load()
    policy = qa.load_policy(ROOT)
    nan = float("nan")
    assert qa.shortcut_result(policy, n_val=200, entity_f1=nan, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=0.1, majority=nan, stratified=0.1) == "FAIL"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=0.1, majority=0.1, stratified=nan) == "FAIL"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=0.1, majority=0.1, stratified=0.1, ci_low=nan) == "FAIL"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=nan, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=nan, macro_f1=0.5) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=nan) == "FAIL"
    assert qa.source_slice_probe(policy, n=50, lift=nan, macro_f1=0.5) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=nan) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=nan, gbdt=0.1) == "FAIL"
    assert qa.format_auc_result(policy, nan, n_rendered=20, n_real=10) == "FAIL"
    assert qa.format_auc_result(policy, 0.80, n_rendered=20, n_real=10, ci_low=nan) == "FAIL"
    assert qa.content_review(policy, nan) is True


def test_non_finite_and_out_of_range_scores_fail():
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (float("inf"), float("-inf"), 1.5, -0.1):
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=bad) == "FAIL"
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=bad, gbdt=0.1) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, ci_low=bad) == "FAIL"
    for bad_lift in (float("inf"), float("-inf"), 1.5, 3.0, -1.5):
        got = qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=0.1, ci_low=bad_lift)
        assert got == "FAIL"
    # A negative lift bound is inside [-1, 1]. It must not fail the range check.
    got = qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=0.1, ci_low=-0.1)
    assert got == "PASS"
    assert qa.content_review(policy, float("inf")) is True
    assert qa.content_review(policy, float("-inf")) is True
    huge = 10**400
    assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=huge) == "FAIL"
    assert qa.format_auc_result(policy, huge, n_rendered=20, n_real=10) == "FAIL"
    assert qa.content_review(policy, huge) is True


def test_lift_ci_may_be_negative_and_other_scores_stay_in_unit_interval():
    qa = _load()
    policy = qa.load_policy(ROOT)
    assert qa.shortcut_from_models(policy, n_val=50, majority=0.3, stratified=0.3, lr=0.32, gbdt=0.2, ci_low=-0.05) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=0.32, majority=0.3, stratified=0.3, ci_low=-0.05) == "PASS"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=-0.1, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=0.1, majority=1.5, stratified=0.1) == "FAIL"
    assert qa.source_slice_probe(policy, n=50, lift=0.0, macro_f1=1.5) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=-0.1) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=-0.05, macro_f1=0.5) == "PASS"
    assert qa.source_slice_probe(policy, n=200, lift=-1.5, macro_f1=0.5) == "FAIL"
    assert qa.content_review(policy, -0.1) is True
    assert qa.content_review(policy, -0.2) is True
    # QA repro: lift 0 and a negative CI at n=50 must not fail the range check.
    assert qa.shortcut_result(policy, n_val=50, entity_f1=0.2, majority=0.2, stratified=0.2, ci_low=-0.05) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=50, majority=0.2, stratified=0.2, lr=0.2, gbdt=0.2, ci_low=-0.05) == "PASS"
    for bad_entity in (-0.2, -0.1):
        assert qa.shortcut_result(policy, n_val=300, entity_f1=bad_entity, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.shortcut_result(policy, n_val=300, entity_f1=0.1, majority=1.5, stratified=0.1) == "FAIL"
    for bad_stratified in (-0.2, -0.1, 1.5):
        assert qa.shortcut_result(policy, n_val=300, entity_f1=0.1, majority=0.1, stratified=bad_stratified) == "FAIL"
    for bad_f1 in (-0.2, -0.1, 1.5):
        assert qa.source_slice_probe(policy, n=300, lift=0.0, macro_f1=bad_f1) == "FAIL"
    for ok_lift in (-1.0, -0.3, 0.0, -0.186):
        assert qa.source_slice_probe(policy, n=300, lift=ok_lift, macro_f1=0.5) == "PASS"
        got = qa.shortcut_from_models(policy, n_val=50, majority=0.2, stratified=0.2, lr=0.2, gbdt=0.2, ci_low=ok_lift)
        assert got == "PASS"
    for bad_lift in (1.5, 3.0):
        assert qa.source_slice_probe(policy, n=300, lift=bad_lift, macro_f1=0.5) == "FAIL"


def test_zero_and_one_pass_the_range_check():
    qa = _load()
    policy = qa.load_policy(ROOT)
    assert qa.shortcut_from_models(policy, n_val=50, majority=0, stratified=0, lr=0, gbdt=0) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=50, majority=1, stratified=1, lr=1, gbdt=1) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=0, majority=0, stratified=0) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=1, majority=1, stratified=1) == "PASS"
    assert qa.format_auc_result(policy, 0, n_rendered=20, n_real=10) == "PASS"
    # 1.0 is inside [0, 1]. The WARN is the small-source band, not the range check.
    assert qa.format_auc_result(policy, 1, n_rendered=20, n_real=10) == "WARN"
    assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, ci_low=0) == "PASS"
    assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, ci_low=1) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=50, majority=0.3, stratified=0.3, lr=0.32, gbdt=0.2, ci_low=-1) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=50, majority=0.3, stratified=0.3, lr=0.32, gbdt=0.2, ci_low=1) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=0.32, majority=0.3, stratified=0.3, ci_low=-1) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=0.32, majority=0.3, stratified=0.3, ci_low=1) == "PASS"


def test_bool_inputs_are_rejected():
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (True, False):
        assert qa.shortcut_from_models(policy, n_val=50, majority=0, stratified=0, lr=0, gbdt=bad) == "FAIL"
        assert qa.shortcut_result(policy, n_val=50, entity_f1=bad, majority=0, stratified=0) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, ci_low=bad) == "FAIL"
        assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=bad) == "FAIL"
        assert qa.content_review(policy, bad) is True


def test_numpy_bool_inputs_are_rejected():
    if np is None:
        pytest.importorskip("numpy")
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (np.bool_(True), np.bool_(False)):
        assert qa.shortcut_from_models(policy, n_val=50, majority=0, stratified=0, lr=0, gbdt=bad) == "FAIL"
        assert qa.shortcut_result(policy, n_val=50, entity_f1=bad, majority=0, stratified=0) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, ci_low=bad) == "FAIL"
        assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=bad) == "FAIL"
        assert qa.content_review(policy, bad) is True


def test_numpy_float32_non_finite_and_out_of_range_fail():
    if np is None:
        pytest.importorskip("numpy")
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (np.float32("inf"), np.float32("-inf"), np.float32(1.5), np.float32(-0.1)):
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=bad) == "FAIL"
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=bad, gbdt=0.1) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, ci_low=bad) == "FAIL"
    assert qa.content_review(policy, np.float32("inf")) is True
    assert qa.content_review(policy, np.float32("-inf")) is True


def test_numpy_float32_nan_fails_closed():
    if np is None:
        pytest.importorskip("numpy")
    qa = _load()
    policy = qa.load_policy(ROOT)
    nan = np.float32("nan")
    assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=nan) == "FAIL"
    assert qa.format_auc_result(policy, nan, n_rendered=20, n_real=10) == "FAIL"
    assert qa.format_auc_result(policy, 0.80, n_rendered=20, n_real=10, ci_low=nan) == "FAIL"
    assert qa.content_review(policy, nan) is True


def test_pin_check_rejects_a_sha256_that_is_not_64_hex(tmp_path):
    body = b'{"do_not_train": true}\n'
    problems = _one_pin(tmp_path, body=body, digest="zz", count="1")
    assert any(item.endswith("register sha256 is not 64 hex") for item in problems)


def test_pin_check_rejects_a_non_integer_n_keys(tmp_path):
    body = b'{"do_not_train": true}\n'
    problems = _one_pin(tmp_path, body=body, digest=_digest(body), count="many")
    assert any(item.endswith("n_keys is not an integer") for item in problems)


def test_pin_check_rejects_a_missing_file(tmp_path):
    problems = _one_pin(tmp_path, body=None, digest=_digest(b"absent\n"), count="1")
    assert any(item.endswith("missing file") for item in problems)


def test_pin_check_rejects_hash_drift(tmp_path):
    body = b'{"do_not_train": true}\n'
    problems = _one_pin(tmp_path, body=body, digest=_digest(b"other\n"), count="1")
    assert any(item.endswith("file sha256 does not match the register") for item in problems)


def test_pin_check_rejects_row_count_drift(tmp_path):
    body = b'{"do_not_train": true}\n'
    problems = _one_pin(tmp_path, body=body, digest=_digest(body), count="2")
    assert any("row count" in item and "!= register" in item for item in problems)


def test_pin_check_rejects_a_line_that_is_not_json(tmp_path):
    body = b"not json\n"
    problems = _one_pin(tmp_path, body=body, digest=_digest(body), count="1")
    assert any(item.endswith("a line is not json") for item in problems)


def test_pin_check_rejects_a_row_without_do_not_train(tmp_path):
    body = b'{"id": "lab"}\n'
    problems = _one_pin(tmp_path, body=body, digest=_digest(body), count="1")
    assert any(item.endswith("a row is missing do_not_train true") for item in problems)


def test_pin_check_reports_not_retired_active(tmp_path):
    qa = _load()
    repo = tmp_path / "repo"
    (repo / "eval").mkdir(parents=True)
    header = "| Added | Path | Contents | sha256 | id | kind | n_keys | scope | added_by | verified_by | status |"
    rule = "|---|---|---|---|---|---|---|---|---|---|---|"
    row = _pin_row("tests/fixtures/one.jsonl", "not retired, active")
    (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").write_text("\n".join([header, rule, row, ""]), encoding="utf-8")
    problems = qa.fixture_pin_problems(repo)
    assert "tests/fixtures/one.jsonl: status 'not retired, active' is not active or retired" in problems


def test_pin_check_requires_fixture_kind_on_required_rows(tmp_path):
    qa = _load()
    repo = tmp_path / "repo"
    (repo / "eval").mkdir(parents=True)
    header = "| Added | Path | Contents | sha256 | id | kind | n_keys | scope | added_by | verified_by | status |"
    rule = "|---|---|---|---|---|---|---|---|---|---|---|"
    row = _pin_row("tests/fixtures/pr39_guard_gaps.jsonl", "active", kind="Fixture-JSONL")
    (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").write_text("\n".join([header, rule, row, ""]), encoding="utf-8")
    problems = qa.fixture_pin_problems(repo)
    assert "tests/fixtures/pr39_guard_gaps.jsonl: kind is not fixture-jsonl" in problems


def test_pin_check_reports_short_rows_escaped_paths_and_retired_substrings(tmp_path):
    qa = _load()
    repo = tmp_path / "repo"
    (repo / "eval").mkdir(parents=True)
    registry = "\n".join(
        [
            "| Added | Path | Contents | sha256 | id | kind | n_keys | scope | added_by | verified_by | status |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
            "| 2026-12-02 | tests/fixtures/pr39_guard_gaps.jsonl | short row |",
            _pin_row("../outside.jsonl", "active"),
            _pin_row("tests/fixtures/not-retired.jsonl", "not-retired", verified="qa"),
            _pin_row("../skipped.jsonl", "retired", verified="qa"),
            _pin_row("../unretired.jsonl", "unretired"),
            "",
        ]
    )
    (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").write_text(registry, encoding="utf-8")
    problems = qa.fixture_pin_problems(repo)
    text = "\n".join(problems)
    assert "tests/fixtures/pr39_guard_gaps.jsonl: fixture row has too few cells" in text
    assert "../outside.jsonl: path is outside the repository" in text
    assert "../unretired.jsonl: path is outside the repository" in text
    assert "tests/fixtures/not-retired.jsonl: verified_by must name who verified and the date" in text
    assert "../skipped.jsonl" not in text
    assert " ab " not in text


def test_unset_cuts_error_says_they_must_stay_unset(tmp_path):
    qa = _load()
    policy = qa.load_policy(ROOT)
    policy["scorer_source_slice"]["near_perfect_or_collapsed_numeric_cuts"] = 1
    repo = tmp_path / "repo"
    (repo / "docs" / "audits").mkdir(parents=True)
    (repo / "docs" / "audits" / "per_source_gates.json").write_text(json.dumps(policy), encoding="utf-8")
    problems = qa.policy_problems(repo)
    assert any("must stay unset" in item for item in problems)
    assert all("are not set" not in item for item in problems)


def test_committed_guard_fixtures_match_the_register():
    qa = _load()
    assert qa.fixture_pin_problems(ROOT) == []
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    for rel in qa.REQUIRED_FIXTURES:
        assert rel in text
        assert "Triton QA, 2026-12-14" in text
        assert "do_not_train" in text


def test_conventions_doc_states_the_proposal_and_leaves_other_todos():
    doc = (ROOT / "docs" / "leakage-gate-and-eval-conventions.md").read_text(encoding="utf-8")
    assert "PROPOSED, for Finnian's approval" in doc
    assert "docs/audits/per_source_gates.json" in doc
    assert "no separate pass/fail threshold was found" not in doc
    assert "no cap or lift limit was found" not in doc
    assert "not yet listed in the committed" not in doc
    for token in ("0.502", "0.467", "0.584", "0.552", "0.097", "0.305", "0.228", "0.344", "0.322"):
        assert token in doc
    register = doc.split("## 10. TODO register", 1)[1]
    assert register.count("Left open") == 2
    assert "source-conditional" in register


def test_guard_and_scorer_do_not_import_the_proposal():
    for rel in ("finetune/v3/v3_guard.py", "eval/triton_eval/v3f.py", "src/triton_triage/triage.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "qa_conventions" not in text
        assert "per_source_gates" not in text


def _scores(item: dict) -> dict:
    return {name: item[name] for name in ("majority", "stratified", "lr", "gbdt")}


def test_register_check_script_reports_the_new_pins(tmp_path, monkeypatch):
    script = ROOT / "scripts" / "check_dataset_register.py"
    spec = importlib.util.spec_from_file_location("check_dataset_register", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main() == 0
    policy = json.loads((ROOT / "docs" / "audits" / "per_source_gates.json").read_text(encoding="utf-8"))
    policy["status"] = "decided"
    broken = tmp_path / "per_source_gates.json"
    broken.write_text(json.dumps(policy), encoding="utf-8")
    qa = _load()
    repo = tmp_path / "repo"
    (repo / "docs" / "audits").mkdir(parents=True)
    (repo / "docs" / "audits" / "per_source_gates.json").write_text(broken.read_text(encoding="utf-8"), encoding="utf-8")
    assert any("status" in item for item in qa.policy_problems(repo))
    monkeypatch.delitem(sys.modules, "qa_conventions", raising=False)
