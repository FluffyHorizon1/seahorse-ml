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
    assert "warn_below" not in policy["format_auc"]
    assert policy["format_auc"]["min_rows_per_class"] == 10
    assert policy["format_auc"]["hard_fail_n_per_class_at_or_above"] == 50
    assert policy["format_auc"]["content_review_at_or_above"] == 0.95
    assert policy["shortcut_macro_f1"]["lift_at_or_below"] == 0.02
    assert policy["shortcut_macro_f1"]["dummy_margin"] == 0.10
    assert policy["shortcut_macro_f1"]["min_rows_per_class"] == 10
    assert policy["shortcut_macro_f1"]["hard_fail_from_n_val"] == 200
    assert policy["shortcut_macro_f1"]["zero_val_warn_from_n_train"] == 50
    assert policy["interval"]["auc_method"] == "delong"
    assert policy["interval"]["lift_resamples"] == 2000
    assert policy["interval"]["lift_seed"] == 0
    assert policy["approval_requires_code_change"] is True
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
    assert qa.format_auc_result(policy, 0.80, n_rendered=50, n_real=50) == "FAIL"
    assert qa.format_auc_result(policy, 0.80, n_rendered=50, n_real=49) == "NOT EVALUABLE"
    assert qa.format_auc_result(policy, 0.80, n_rendered=49, n_real=50) == "NOT EVALUABLE"
    assert qa.format_auc_result(policy, 0.90, n_rendered=9, n_real=100) == "INFO"
    assert qa.format_auc_result(policy, 0.90, n_rendered=15, n_real=6) == "INFO"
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
    lanl_got = qa.shortcut_from_models(policy, n_val=lanl["n_val"], class_counts=_classes(lanl["n_val"]), **_scores(lanl))
    attack_got = qa.shortcut_from_models(policy, n_val=attack["n_val"], class_counts=_classes(attack["n_val"]), **_scores(attack))
    assert lanl_got == "PASS"
    assert attack_got == "WARN"
    assert qa.shortcut_result(policy, n_val=56, entity_f1=0.097, majority=0.097, stratified=0.305) == "NOT EVALUABLE"
    assert qa.shortcut_result(policy, n_val=otrf["n_val"], n_train=0) == "INFO"
    assert qa.shortcut_result(policy, n_val=0, n_train=49) == "INFO"
    assert qa.shortcut_result(policy, n_val=0, n_train=policy["cited_2026_12_03"]["otrf_train_rows"]) == "WARN"
    old = policy["cited_2026_12_03"]["attack_data_val"]
    old_got = qa.shortcut_from_models(policy, n_val=old["n_val"], class_counts=_classes(old["n_val"]), **_scores(old))
    assert old_got == "PASS"
    cap = qa.shortcut_from_models(policy, n_val=95, class_counts=_classes(95), majority=0.10, stratified=0.10, lr=0.90, gbdt=0.10)
    assert cap == "FAIL"
    counts_200 = _classes(200)
    over = qa.shortcut_from_models(policy, n_val=200, class_counts=counts_200, majority=0.10, stratified=0.10, lr=0.13, gbdt=0.10)
    under = qa.shortcut_from_models(
        policy, n_val=200, class_counts=counts_200, majority=0.10, stratified=0.10, lr=0.12, gbdt=0.10
    )
    assert over == "FAIL"
    assert under == "PASS"
    thin_total = qa.shortcut_result(
        policy, n_val=9, n_train=500, entity_f1=1.0, majority=0.0, stratified=0.0, class_counts=_classes(9)
    )
    assert thin_total == "INFO"
    thin = {"a": 5, "b": 25}
    assert qa.shortcut_result(policy, n_val=30, entity_f1=0.2, majority=0.2, stratified=0.2, class_counts=thin) == "INFO"


def test_source_slice_probe_is_separate_from_the_audit_rule():
    qa = _load()
    policy = qa.load_policy(ROOT)
    assert qa.source_slice_probe(policy, n=563, lift=0.402, macro_f1=0.749) == "FAIL"
    assert qa.source_slice_probe(policy, n=46, lift=0.733, macro_f1=0.968) == "WARN"
    assert qa.source_slice_probe(policy, n=39, lift=0.0, macro_f1=1.0) == "WARN"
    assert qa.source_slice_probe(policy, n=9, lift=0.5, macro_f1=1.0) == "INFO"
    assert qa.source_slice_probe(policy, n=200, lift=0.02, macro_f1=0.5) == "PASS"
    # Full precision with 1e-12. 0.0204 is above 0.02. Rendering still shows 3 dp.
    assert qa.source_slice_probe(policy, n=200, lift=0.0204, macro_f1=0.5) == "FAIL"
    assert qa.render_3dp(0.0204) == "0.020"
    assert qa.source_slice_probe(policy, n=50, lift=0.0, macro_f1=0.9994) == "PASS"
    assert qa.source_slice_probe(policy, n=50, lift=0.0, macro_f1=1.0) == "WARN"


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
    nan_counts = qa.shortcut_result(policy, n_val=200, entity_f1=0.1, majority=0.1, stratified=nan, class_counts=_classes(200))
    assert nan_counts == "FAIL"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=nan, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=nan, macro_f1=0.5) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=nan) == "FAIL"
    assert qa.source_slice_probe(policy, n=50, lift=nan, macro_f1=0.5) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=nan) == "FAIL"
    assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=nan, gbdt=0.1) == "FAIL"
    assert qa.format_auc_result(policy, nan, n_rendered=20, n_real=10) == "FAIL"
    assert qa.format_auc_result(policy, 0.80, n_rendered=20, n_real=10, scores=[float(nan), 0.1], y=[1, 0]) == "FAIL"
    assert qa.content_review(policy, nan) is True


def test_non_finite_and_out_of_range_scores_fail():
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (float("inf"), float("-inf"), 1.5, -0.1):
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=bad) == "FAIL"
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=bad, gbdt=0.1) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, scores=[bad, 0.2], y=[1, 0]) == "FAIL"
    got = qa.shortcut_from_models(policy, n_val=500, class_counts=_classes(500), majority=0.1, stratified=0.1, lr=0.1, gbdt=0.1)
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
    counts = _classes(50)
    point = qa.shortcut_from_models(policy, n_val=50, class_counts=counts, majority=0.3, stratified=0.3, lr=0.32, gbdt=0.2)
    assert point == "PASS"
    assert qa.shortcut_result(policy, n_val=50, class_counts=counts, entity_f1=0.32, majority=0.3, stratified=0.3) == "PASS"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=-0.1, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.shortcut_result(policy, n_val=200, entity_f1=0.1, majority=1.5, stratified=0.1) == "FAIL"
    assert qa.source_slice_probe(policy, n=50, lift=0.0, macro_f1=1.5) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=-0.1) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=-0.05, macro_f1=0.5) == "PASS"
    assert qa.source_slice_probe(policy, n=200, lift=-1.5, macro_f1=0.5) == "FAIL"
    assert qa.content_review(policy, -0.1) is True
    assert qa.content_review(policy, -0.2) is True
    # QA repro: lift 0 and a negative CI at n=50 must not fail the range check.
    assert qa.shortcut_result(policy, n_val=50, class_counts=_classes(50), entity_f1=0.2, majority=0.2, stratified=0.2) == "PASS"
    quiet = qa.shortcut_from_models(policy, n_val=50, class_counts=_classes(50), majority=0.2, stratified=0.2, lr=0.2, gbdt=0.2)
    assert quiet == "PASS"
    for bad_entity in (-0.2, -0.1):
        assert qa.shortcut_result(policy, n_val=300, entity_f1=bad_entity, majority=0.1, stratified=0.1) == "FAIL"
    assert qa.shortcut_result(policy, n_val=300, entity_f1=0.1, majority=1.5, stratified=0.1) == "FAIL"
    for bad_stratified in (-0.2, -0.1, 1.5):
        assert qa.shortcut_result(policy, n_val=300, entity_f1=0.1, majority=0.1, stratified=bad_stratified) == "FAIL"
    for bad_f1 in (-0.2, -0.1, 1.5):
        assert qa.source_slice_probe(policy, n=300, lift=0.0, macro_f1=bad_f1) == "FAIL"
    for ok_lift in (-1.0, -0.3, 0.0, -0.186):
        assert qa.source_slice_probe(policy, n=300, lift=ok_lift, macro_f1=0.5) == "PASS"
    for bad_lift in (1.5, 3.0):
        assert qa.source_slice_probe(policy, n=300, lift=bad_lift, macro_f1=0.5) == "FAIL"


def test_zero_and_one_pass_the_range_check():
    qa = _load()
    policy = qa.load_policy(ROOT)
    counts = _classes(50)
    assert qa.shortcut_from_models(policy, n_val=50, class_counts=counts, majority=0, stratified=0, lr=0, gbdt=0) == "PASS"
    assert qa.shortcut_from_models(policy, n_val=50, class_counts=counts, majority=1, stratified=1, lr=1, gbdt=1) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, class_counts=counts, entity_f1=0, majority=0, stratified=0) == "PASS"
    assert qa.shortcut_result(policy, n_val=50, class_counts=counts, entity_f1=1, majority=1, stratified=1) == "PASS"
    assert qa.format_auc_result(policy, 0, n_rendered=20, n_real=10) == "PASS"
    # 1.0 is inside [0, 1]. Both classes at 50 make it a size hard-fail, not a range fail.
    assert qa.format_auc_result(policy, 1, n_rendered=50, n_real=50) == "FAIL"
    assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10) == "PASS"


def test_bool_inputs_are_rejected():
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (True, False):
        assert qa.shortcut_from_models(policy, n_val=50, majority=0, stratified=0, lr=0, gbdt=bad) == "FAIL"
        assert qa.shortcut_result(policy, n_val=50, entity_f1=bad, majority=0, stratified=0) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, scores=[bad, 0.2], y=[1, 0]) == "FAIL"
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
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, scores=[bad, 0.2], y=[1, 0]) == "FAIL"
        assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=bad) == "FAIL"
        assert qa.content_review(policy, bad) is True


def test_numpy_1x_bool_underscore_is_rejected():
    """numpy 1.26.4 names the scalar ``bool_``. numpy 2.x names it ``bool``."""
    qa = _load()
    policy = qa.load_policy(ROOT)

    class bool_:
        def __float__(self):
            return 1.0

        def __bool__(self):
            return True

    bool_.__module__ = "numpy"
    bad = bool_()
    assert type(bad).__name__ == "bool_"
    assert qa._is_bool(bad) is True
    assert qa.shortcut_from_models(policy, n_val=50, majority=0, stratified=0, lr=0, gbdt=bad) == "FAIL"
    assert qa.shortcut_result(policy, n_val=50, entity_f1=bad, majority=0, stratified=0) == "FAIL"
    assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
    assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, scores=[bad, 0.2], y=[1, 0]) == "FAIL"
    assert qa.source_slice_probe(policy, n=200, lift=0.0, macro_f1=bad) == "FAIL"
    assert qa.content_review(policy, bad) is True
    if np is not None and np.__version__.startswith("1."):
        assert np.bool_.__name__ == "bool_"
        for real in (np.bool_(True), np.bool_(False)):
            assert qa._is_bool(real) is True
            assert qa.shortcut_result(policy, n_val=50, entity_f1=real, majority=0, stratified=0) == "FAIL"


def test_numpy_float32_non_finite_and_out_of_range_fail():
    if np is None:
        pytest.importorskip("numpy")
    qa = _load()
    policy = qa.load_policy(ROOT)
    for bad in (np.float32("inf"), np.float32("-inf"), np.float32(1.5), np.float32(-0.1)):
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=0.1, gbdt=bad) == "FAIL"
        assert qa.shortcut_from_models(policy, n_val=500, majority=0.1, stratified=0.1, lr=bad, gbdt=0.1) == "FAIL"
        assert qa.format_auc_result(policy, bad, n_rendered=20, n_real=10) == "FAIL"
        assert qa.format_auc_result(policy, 0.5, n_rendered=20, n_real=10, scores=[bad, 0.2], y=[1, 0]) == "FAIL"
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
    assert qa.format_auc_result(policy, 0.80, n_rendered=20, n_real=10, scores=[float(nan), 0.1], y=[1, 0]) == "FAIL"
    assert qa.content_review(policy, nan) is True


def test_delong_and_bootstrap_replace_a_passed_in_interval():
    qa = _load()
    policy = qa.load_policy(ROOT)
    perfect_y = [1] * 15 + [0] * 15
    perfect_scores = [1.0] * 15 + [0.0] * 15
    perfect = qa.delong_auc(perfect_y, perfect_scores)
    assert perfect.status == "ok" and perfect.low == 1.0
    assert qa.format_auc_result(policy, 0.5, n_rendered=15, n_real=15, y=perfect_y, scores=perfect_scores) == "FAIL"
    overlap_y = [1] * 20 + [0] * 20
    overlap_scores = [0.9] * 10 + [0.4] * 10 + [0.6] * 10 + [0.1] * 10
    overlap = qa.delong_auc(overlap_y, overlap_scores)
    assert overlap.status == "ok" and overlap.point is not None and overlap.low is not None
    got = qa.format_auc_result(policy, overlap.point, n_rendered=20, n_real=20, y=overlap_y, scores=overlap_scores)
    if overlap.low >= 0.75 - 1e-12:
        assert got == "FAIL"
    else:
        assert got == "WARN"
    assert qa.delong_auc([1], [0.5]).status == "NOT EVALUABLE"
    y = ["b"] * 20 + ["m"] * 20
    majority = ["b"] * 40
    perfect_pred = list(y)
    failed = qa.shortcut_from_models(
        policy,
        n_val=40,
        class_counts={"b": 20, "m": 20},
        majority=0.9,
        stratified=0.9,
        lr=1.0,
        gbdt=0.9,
        y_val=y,
        pred_lr=perfect_pred,
        pred_gbdt=majority,
        pred_majority=majority,
    )
    assert failed == "FAIL"
    same = qa.shortcut_result(
        policy,
        n_val=40,
        entity_f1=0.4,
        majority=0.4,
        stratified=0.4,
        y_val=y,
        pred_entity=majority,
        pred_majority=majority,
    )
    assert same == "PASS"
    one_class = qa.paired_lift_interval(["b"] * 30, ["b"] * 30, ["b"] * 30, n_resamples=20, seed=0)
    assert one_class.status == "NOT EVALUABLE"
    assert one_class.n_skipped == 20
    assert qa._too_many_skips(101, 2000, 0.05) is True
    assert qa._too_many_skips(100, 2000, 0.05) is False
    worse = ["m"] * 20 + ["b"] * 20
    negative = qa.paired_lift_interval(y, worse, majority, n_resamples=200, seed=0)
    assert negative.status == "ok" and negative.low is not None and negative.low < 0
    assert qa._outside_lift_interval(negative.low) is False
    held = qa.shortcut_result(
        policy,
        n_val=40,
        entity_f1=0.2,
        majority=0.4,
        stratified=0.4,
        y_val=y,
        pred_entity=worse,
        pred_majority=majority,
    )
    assert held == "PASS"


def test_shortcut_result_fails_on_out_of_range_ci_low(monkeypatch):
    qa = _load()
    policy = qa.load_policy(ROOT)
    y = ["b"] * 30 + ["m"] * 20
    majority = ["b"] * 50
    # One true positive: lift is above 0.02 and the +0.10 cap still holds.
    pred = ["b"] * 30 + ["m"] * 1 + ["b"] * 19
    entity = qa.macro_f1(y, pred)
    maj = qa.macro_f1(y, majority)
    assert entity - maj > 0.02
    assert entity <= maj + 0.10

    def _interval(low):
        def fake(*_args, **_kwargs):
            return qa.IntervalResult(status="ok", point=entity - maj, low=low, high=0.2, n_resamples=2000)

        return fake

    kwargs = dict(
        n_val=50,
        entity_f1=entity,
        majority=maj,
        stratified=maj,
        y_val=y,
        pred_entity=pred,
        pred_majority=majority,
    )
    monkeypatch.setattr(qa, "paired_lift_interval", _interval(-1.5))
    assert qa.shortcut_result(policy, **kwargs) == "FAIL"
    monkeypatch.setattr(qa, "paired_lift_interval", _interval(1.5))
    assert qa.shortcut_result(policy, **kwargs) == "FAIL"
    monkeypatch.setattr(qa, "paired_lift_interval", _interval(-0.1))
    assert qa.shortcut_result(policy, **kwargs) == "WARN"


def test_required_fixture_retired_or_deleted_fails_closed(tmp_path):
    qa = _load()
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")

    def install(body: str) -> list[str]:
        repo = tmp_path / "repo"
        (repo / "eval").mkdir(parents=True, exist_ok=True)
        (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").write_text(body, encoding="utf-8")
        for rel in qa.REQUIRED_FIXTURES:
            dest = repo / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((ROOT / rel).read_bytes())
        return qa.fixture_pin_problems(repo)

    retired_lines = []
    for line in text.splitlines():
        if "pr39_guard_gaps.jsonl" in line:
            line = line.replace("| active |", "| retired |")
        retired_lines.append(line)
    retired = install("\n".join(retired_lines) + "\n")
    assert any(item == "tests/fixtures/pr39_guard_gaps.jsonl: active fixture-jsonl row missing" for item in retired)
    deleted = "\n".join(line for line in text.splitlines() if "pr39_guard_gaps.jsonl" not in line) + "\n"
    missing = install(deleted)
    assert any(item == "tests/fixtures/pr39_guard_gaps.jsonl: active fixture-jsonl row missing" for item in missing)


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
    assert "netflow and endpoint only; auth aborts" in register
    assert "Pins enforced; copy refusal not installed (wiring is a separate, approval-gated change)" in doc
    assert "Recording approval needs a code change" in doc
    assert "DeLong" in doc
    assert "2000" in doc
    assert "percentile bootstrap" in doc
    assert "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87" in doc
    assert "5950536c6392deaf5332da997ce41c48f4ac4e05" in doc
    script = (ROOT / "scripts" / "check_dataset_register.py").read_text(encoding="utf-8")
    assert "fixture_pin_problems" in script
    assert "hash_set_from_rows" not in script
    assert "row_blocked" not in script


def test_guard_and_scorer_do_not_import_the_proposal():
    for rel in ("finetune/v3/v3_guard.py", "eval/triton_eval/v3f.py", "src/triton_triage/triage.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "qa_conventions" not in text
        assert "per_source_gates" not in text


def _classes(n: int) -> dict[str, int]:
    """Even split used only to meet the per-class floor in a unit test."""
    half = n // 2
    return {"a": half, "b": n - half}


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
