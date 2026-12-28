"""Proposed per-source gates and QA fixture pins.

This module does not change a leakage-audit result or a guard decision.
The thresholds are PROPOSED, for Finnian's approval, and are not a
gate-decision file. ``scripts/check_dataset_register.py`` calls the pin
and policy checks below.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
from collections import Counter
from pathlib import Path

POLICY_REL = "docs/audits/per_source_gates.json"
REGISTRY_REL = "eval/DO_NOT_TRAIN_REGISTRY.md"
FIXTURE_KIND = "fixture-jsonl"
REQUIRED_FIXTURES = (
    "tests/fixtures/pr39_guard_gaps.jsonl",
    "tests/fixtures/pr41_g09_new_failures.jsonl",
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_policy(repo: Path) -> dict:
    path = Path(repo) / POLICY_REL
    policy = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict):
        raise ValueError("policy")
    return policy


def policy_problems(repo: Path) -> list[str]:
    """Structural problems only. The numeric locks live in the unit tests."""
    path = Path(repo) / POLICY_REL
    if not path.is_file():
        return [f"{POLICY_REL}: missing"]
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return [f"{POLICY_REL}: not json"]
    bad: list[str] = []
    if not isinstance(policy, dict):
        return [f"{POLICY_REL}: not an object"]
    if policy.get("status") != "PROPOSED":
        bad.append(f"{POLICY_REL}: status is not PROPOSED")
    if policy.get("not_a_gate_decision") is not True:
        bad.append(f"{POLICY_REL}: not_a_gate_decision is not true")
    approval = policy.get("approval")
    if not isinstance(approval, str) or "Finnian" not in approval or "PROPOSED" not in approval:
        bad.append(f"{POLICY_REL}: approval line is missing")
    fmt = policy.get("format_auc")
    cut = policy.get("shortcut_macro_f1")
    probe = policy.get("scorer_source_slice")
    if not isinstance(fmt, dict) or not isinstance(cut, dict) or not isinstance(probe, dict):
        bad.append(f"{POLICY_REL}: a gate block is missing")
        return bad
    if "warn_below" in fmt:
        bad.append(f"{POLICY_REL}: warn_below is redundant")
    if policy.get("approval_requires_code_change") is not True:
        bad.append(f"{POLICY_REL}: recording approval needs a code change")
    _num(bad, fmt, "pass_at_or_below", "fail_at_or_above", "min_rows_per_class")
    _num(bad, fmt, "hard_fail_n_per_class_at_or_above", "content_review_at_or_above")
    _num(bad, cut, "lift_at_or_below", "dummy_margin", "min_rows_per_class")
    _num(bad, cut, "hard_fail_from_n_val", "zero_val_warn_from_n_train")
    _num(bad, probe, "lift_at_or_below", "hard_fail_from_n", "warn_from_n", "warn_on_macro_f1_of")
    band_names = ("pass_at_or_below", "fail_at_or_above")
    band_ok = all(isinstance(fmt.get(name), (int, float)) and not isinstance(fmt.get(name), bool) for name in band_names)
    ordered = band_ok and fmt["pass_at_or_below"] < fmt["fail_at_or_above"]
    if band_ok and not ordered:
        bad.append(f"{POLICY_REL}: format bands are not ordered")
    _interval_problems(policy, bad)
    # The field is null on purpose. A set value is the failure, so the message
    # must not say the cuts are missing.
    if probe.get("near_perfect_or_collapsed_numeric_cuts") is not None:
        bad.append(f"{POLICY_REL}: near-perfect and collapsed cuts must stay unset")
    _citation_problems(policy, bad)
    return bad


def _citation_problems(policy: dict, bad: list[str]) -> None:
    """Cited figures are not audit output. Each one is in_repo false and citation-only."""
    for name in ("cited_format_auc", "cited_shortcut_val"):
        rows = policy.get(name)
        if not isinstance(rows, list) or not rows:
            bad.append(f"{POLICY_REL}: {name} is missing")
            continue
        for item in rows:
            if not isinstance(item, dict) or item.get("in_repo") is not False or item.get("citation_only") is not True:
                bad.append(f"{POLICY_REL}: a cited figure is not citation-only")
                break
    draft = policy.get("cited_2026_12_03")
    if not isinstance(draft, dict) or draft.get("in_repo") is not False or draft.get("citation_only") is not True:
        bad.append(f"{POLICY_REL}: the 3 Dec citation is not citation-only")


def _interval_problems(policy: dict, bad: list[str]) -> None:
    interval = policy.get("interval")
    if not isinstance(interval, dict):
        bad.append(f"{POLICY_REL}: interval block is missing")
        return
    if interval.get("auc_method") != "delong":
        bad.append(f"{POLICY_REL}: AUC interval must be DeLong")
    if interval.get("lift_method") != "stratified-bootstrap":
        bad.append(f"{POLICY_REL}: lift interval must be a stratified bootstrap")
    _num(bad, interval, "lift_resamples", "lift_seed", "lift_max_skip_fraction", "compare_tolerance", "render_decimal_places")
    if interval.get("lift_resamples") != 2000 or interval.get("lift_seed") != 0:
        bad.append(f"{POLICY_REL}: lift bootstrap must use 2000 resamples and seed 0")
    if interval.get("render_decimal_places") != 3 or interval.get("compare_tolerance") != 1e-12:
        bad.append(f"{POLICY_REL}: compare at full precision with 1e-12 and render at 3 dp")


def _num(bad: list[str], block: dict, *names: str) -> None:
    for name in names:
        if isinstance(block.get(name), bool) or not isinstance(block.get(name), (int, float)):
            bad.append(f"{POLICY_REL}: {name} is not a number")


COMPARE_TOL = 1e-12
NOT_EVALUABLE = "NOT EVALUABLE"
# Standard normal 97.5% quantile. DeLong uses it; the bootstrap does not.
DELONG_Z_975 = 1.959963984540054


def render_3dp(value: float) -> str:
    """Display rounding only. Gate comparisons do not use this."""
    return f"{float(value):.3f}"


def _gt(value: float, limit: float) -> bool:
    """Greater than ``limit``, with a 1e-12 tolerance. Not a 3 dp round."""
    return float(value) > float(limit) + COMPARE_TOL


def _ge(value: float, limit: float) -> bool:
    return float(value) >= float(limit) - COMPARE_TOL


def _le(value: float, limit: float) -> bool:
    return float(value) <= float(limit) + COMPARE_TOL


class IntervalResult:
    """Plain class. A dataclass fails when this file is loaded without sys.modules."""

    def __init__(
        self,
        status: str,
        point: float | None = None,
        low: float | None = None,
        high: float | None = None,
        n_resamples: int = 0,
        n_skipped: int = 0,
    ) -> None:
        self.status = status
        self.point = point
        self.low = low
        self.high = high
        self.n_resamples = n_resamples
        self.n_skipped = n_skipped


def _too_many_skips(n_skipped: int, n_resamples: int, max_skip_fraction: float) -> bool:
    if n_resamples <= 0:
        return True
    return n_skipped / n_resamples > max_skip_fraction + COMPARE_TOL


def _percentile(sorted_vals: list[float], prob: float) -> float:
    """Type-7 percentile: position ``prob * (n - 1)`` with linear interpolation."""
    n = len(sorted_vals)
    if n == 1:
        return sorted_vals[0]
    pos = prob * (n - 1)
    lo = int(pos)
    hi = min(lo + 1, n - 1)
    weight = pos - lo
    return sorted_vals[lo] * (1.0 - weight) + sorted_vals[hi] * weight


def _psi(left: float, right: float) -> float:
    if left > right:
        return 1.0
    if left < right:
        return 0.0
    return 0.5


def delong_auc(y: list[int], scores: list[float]) -> IntervalResult:
    """Deterministic DeLong 95% interval for a binary AUC.

    ``y`` is 1 for the rendered class and 0 for the real class. A class with
    fewer than 2 rows has no sample variance, so the interval is not evaluable.
    Bounds are clipped to [0, 1] after the normal approximation.
    """
    if len(y) != len(scores) or _has_nan(*scores) or _outside_unit_interval(*scores):
        return IntervalResult(status="FAIL")
    pos = [score for label, score in zip(y, scores, strict=True) if label == 1]
    neg = [score for label, score in zip(y, scores, strict=True) if label == 0]
    if len(pos) + len(neg) != len(y) or len(pos) < 2 or len(neg) < 2:
        return IntervalResult(status=NOT_EVALUABLE, n_skipped=0, n_resamples=0)
    v10 = [sum(_psi(score, other) for other in neg) / len(neg) for score in pos]
    v01 = [sum(_psi(score, other) for score in pos) / len(pos) for other in neg]
    auc = sum(v10) / len(pos)
    s10 = sum((item - auc) ** 2 for item in v10) / (len(pos) - 1)
    s01 = sum((item - auc) ** 2 for item in v01) / (len(neg) - 1)
    variance = s10 / len(pos) + s01 / len(neg)
    if variance < 0 and variance > -1e-15:
        variance = 0.0
    se = math.sqrt(variance)
    low = max(0.0, auc - DELONG_Z_975 * se)
    high = min(1.0, auc + DELONG_Z_975 * se)
    return IntervalResult(status="ok", point=auc, low=low, high=high)


def macro_f1(y: list[str], pred: list[str]) -> float:
    """Macro-F1 over gold classes present in ``y``. Full precision."""
    labels = sorted(set(y))
    if not labels:
        raise ValueError("empty labels")
    scores = []
    for label in labels:
        tp = sum(1 for gold, guess in zip(y, pred, strict=True) if gold == label and guess == label)
        fp = sum(1 for gold, guess in zip(y, pred, strict=True) if gold != label and guess == label)
        fn = sum(1 for gold, guess in zip(y, pred, strict=True) if gold == label and guess != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        scores.append(0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall))
    return sum(scores) / len(scores)


def paired_lift_interval(
    y: list[str],
    pred_entity: list[str],
    pred_majority: list[str],
    *,
    n_resamples: int = 2000,
    seed: int = 0,
    max_skip_fraction: float = 0.05,
) -> IntervalResult:
    """Stratified percentile bootstrap of the paired lift on the same validation rows.

    Each gold class is redrawn with replacement to its own count, using
    ``random.Random(seed)``. The lift on a resample is entity macro-F1 minus
    majority macro-F1 on that same index set. The 95% interval is the
    percentile bootstrap: type-7 percentiles at 0.025 and 0.975 of the
    resampled lifts. A resample with no minority-class rows is skipped and
    counted. If the skipped share exceeds ``max_skip_fraction``, or fewer
    than two resamples remain, the interval is not evaluable. The minority
    class is the smallest gold class, ties broken by the label.
    """
    if not (len(y) == len(pred_entity) == len(pred_majority)) or n_resamples < 1:
        return IntervalResult(status=NOT_EVALUABLE, n_resamples=n_resamples)
    by_class: dict[str, list[int]] = {}
    for index, label in enumerate(y):
        by_class.setdefault(label, []).append(index)
    if len(by_class) < 2:
        return IntervalResult(status=NOT_EVALUABLE, n_resamples=n_resamples, n_skipped=n_resamples)
    minority = min(by_class, key=lambda label: (len(by_class[label]), label))
    rng = random.Random(seed)
    lifts: list[float] = []
    skipped = 0
    for _ in range(n_resamples):
        if not by_class[minority]:
            skipped += 1
            continue
        chosen: list[int] = []
        for label in sorted(by_class):
            pool = by_class[label]
            chosen.extend(pool[rng.randrange(len(pool))] for _ in range(len(pool)))
        if not any(y[index] == minority for index in chosen):
            skipped += 1
            continue
        y_star = [y[index] for index in chosen]
        entity_star = [pred_entity[index] for index in chosen]
        majority_star = [pred_majority[index] for index in chosen]
        lifts.append(macro_f1(y_star, entity_star) - macro_f1(y_star, majority_star))
    if _too_many_skips(skipped, n_resamples, max_skip_fraction) or len(lifts) < 2:
        return IntervalResult(status=NOT_EVALUABLE, n_resamples=n_resamples, n_skipped=skipped)
    lifts.sort()
    return IntervalResult(
        status="ok",
        point=macro_f1(y, pred_entity) - macro_f1(y, pred_majority),
        low=_percentile(lifts, 0.025),
        high=_percentile(lifts, 0.975),
        n_resamples=n_resamples,
        n_skipped=skipped,
    )


def _is_bool(value: object) -> bool:
    """Python ``bool`` and numpy ``bool_``.

    ``float(True)`` is 1.0, so reject first. numpy 1.26.4 names the scalar
    type ``bool_``. numpy 2.x names the same type ``bool``. Both names are
    rejected, including when the value is a numpy 1.x ``np.bool_``.
    """
    if isinstance(value, bool):
        return True
    cls = type(value)
    module = getattr(cls, "__module__", "")
    name = getattr(cls, "__name__", "")
    if (module == "numpy" or module.startswith("numpy.")) and name in {"bool", "bool_"}:
        return True
    try:
        import numpy as np
    except ImportError:
        return False
    return isinstance(value, np.bool_)


def _has_nan(*values: object) -> bool:
    """True when any provided score is non-finite or a bool. None is a missing score.

    Coerce with float() so a numpy float32 NaN or infinity is caught. An int
    above about 1e308 raises OverflowError; that value is non-finite too.
    """
    for value in values:
        if value is None:
            continue
        if _is_bool(value):
            return True
        try:
            number = float(value)  # type: ignore[arg-type]
        except OverflowError:
            return True
        except (TypeError, ValueError):
            continue
        if not math.isfinite(number):
            return True
    return False


def _outside_closed_interval(*values: object, low: float, high: float) -> bool:
    """True when a finite value is outside ``[low, high]``. None is absent."""
    for value in values:
        if value is None:
            continue
        if _is_bool(value):
            return True
        try:
            number = float(value)  # type: ignore[arg-type]
        except (OverflowError, TypeError, ValueError):
            continue
        if math.isfinite(number) and not low <= number <= high:
            return True
    return False


def _outside_unit_interval(*values: object) -> bool:
    """True when a finite probability, F1, or AUC is outside [0, 1]."""
    return _outside_closed_interval(*values, low=0.0, high=1.0)


def _outside_lift_interval(*values: object) -> bool:
    """True when a finite lift, or a lift CI bound, is outside [-1, 1]."""
    return _outside_closed_interval(*values, low=-1.0, high=1.0)


def format_auc_result(
    policy: dict,
    point: float,
    *,
    n_rendered: int,
    n_real: int,
    y: list[int] | None = None,
    scores: list[float] | None = None,
) -> str:
    """Per-source format-only AUC band.

    ``n_rendered`` and ``n_real`` are the two class counts, not a pooled total.
    The size hard-fail needs both classes at or above the same cutoff. A smaller
    class uses the DeLong lower bound computed here. There is no ``ci_low`` argument.
    """
    if _has_nan(point, *(scores or ())) or _outside_unit_interval(point, *(scores or ())):
        return "FAIL"
    fmt = policy["format_auc"]
    floor = int(fmt["min_rows_per_class"])
    if y is not None:
        n_rendered = sum(1 for label in y if label == 1)
        n_real = sum(1 for label in y if label == 0)
    if n_rendered < floor or n_real < floor:
        return "INFO"
    estimate = float(point)
    if scores is not None and y is not None:
        interval = delong_auc(y, scores)
        if interval.status == "FAIL":
            return "FAIL"
        if interval.status != "ok" or interval.point is None:
            return NOT_EVALUABLE
        estimate = interval.point
    else:
        interval = None
    if _le(estimate, float(fmt["pass_at_or_below"])):
        return "PASS"
    fail_at = float(fmt["fail_at_or_above"])
    if not _ge(estimate, fail_at):
        return "WARN"
    # Flagged for Finnian's decision: both classes use the same size cutoff.
    hard_n = int(fmt["hard_fail_n_per_class_at_or_above"])
    if n_rendered >= hard_n and n_real >= hard_n:
        return "FAIL"
    if interval is None:
        return NOT_EVALUABLE
    if interval.low is None or _outside_unit_interval(interval.low):
        return "FAIL"
    if _ge(interval.low, fail_at):
        return "FAIL"
    return "WARN"


def content_review(policy: dict, content_auc: float) -> bool:
    """True when a per-source content-view AUC is a review trigger, not a hard fail.

    A non-finite or out-of-range AUC is a review trigger. Leaving it False would skip the review.
    """
    if _has_nan(content_auc) or _outside_unit_interval(content_auc):
        return True
    return _ge(float(content_auc), float(policy["format_auc"]["content_review_at_or_above"]))


def _class_counts(y: list[str] | None, class_counts: dict[str, int] | None) -> dict[str, int] | None:
    if y is not None:
        return dict(Counter(y))
    if class_counts is None:
        return None
    return {str(label): int(count) for label, count in class_counts.items()}


def shortcut_result(
    policy: dict,
    *,
    n_val: int,
    n_train: int = 0,
    entity_f1: float | None = None,
    majority: float | None = None,
    stratified: float | None = None,
    class_counts: dict[str, int] | None = None,
    y_val: list[str] | None = None,
    pred_entity: list[str] | None = None,
    pred_majority: list[str] | None = None,
) -> str:
    """Per-source shortcut macro-F1 on validation rows of one rendered source.

    Comparisons use full precision and a 1e-12 tolerance. Three decimal places
    are for rendering only. The +0.10 cap is a FAIL with no interval once every
    gold class has at least 10 rows. The 0.02 lift is softened only while the
    total validation count is below 200. That difference is flagged for Finnian.
    The lift interval is the stratified bootstrap computed here, not a passed-in bound.
    """
    if _has_nan(entity_f1, majority, stratified):
        return "FAIL"
    if _outside_unit_interval(entity_f1, majority, stratified):
        return "FAIL"
    cut = policy["shortcut_macro_f1"]
    if n_val == 0 and y_val is None and not class_counts:
        if n_train >= int(cut["zero_val_warn_from_n_train"]):
            return "WARN"
        return "INFO"
    counts = _class_counts(y_val, class_counts)
    if counts is None:
        return NOT_EVALUABLE
    floor = int(cut["min_rows_per_class"])
    total = sum(counts.values())
    if len(counts) < 2 or any(count < floor for count in counts.values()):
        return "INFO"
    if pred_entity is not None and pred_majority is not None and y_val is not None:
        entity = macro_f1(y_val, pred_entity)
        maj = macro_f1(y_val, pred_majority)
    else:
        if entity_f1 is None or majority is None or stratified is None:
            raise ValueError("computed shortcut slice needs entity, majority and stratified scores")
        entity = float(entity_f1)
        maj = float(majority)
    if majority is None or stratified is None:
        cap = maj + float(cut["dummy_margin"])
    else:
        cap = max(maj, float(stratified)) + float(cut["dummy_margin"])
    # The +0.10 cap is a FAIL with no interval once the per-class floor is met.
    if _gt(entity, cap):
        return "FAIL"
    limit = float(cut["lift_at_or_below"])
    lift = entity - maj
    if total >= int(cut["hard_fail_from_n_val"]):
        return "FAIL" if _gt(lift, limit) else "PASS"
    if not _gt(lift, limit):
        return "PASS"
    if y_val is None or pred_entity is None or pred_majority is None:
        return "WARN"
    interval_cfg = policy["interval"]
    interval = paired_lift_interval(
        y_val,
        pred_entity,
        pred_majority,
        n_resamples=int(interval_cfg["lift_resamples"]),
        seed=int(interval_cfg["lift_seed"]),
        max_skip_fraction=float(interval_cfg["lift_max_skip_fraction"]),
    )
    if interval.status != "ok" or interval.low is None:
        return NOT_EVALUABLE
    if _outside_lift_interval(interval.low, interval.high):
        return "FAIL"
    if _gt(interval.low, limit):
        return "FAIL"
    return "WARN"


def shortcut_from_models(
    policy: dict,
    *,
    n_val: int,
    n_train: int = 0,
    majority: float,
    stratified: float,
    lr: float,
    gbdt: float,
    class_counts: dict[str, int] | None = None,
    y_val: list[str] | None = None,
    pred_lr: list[str] | None = None,
    pred_gbdt: list[str] | None = None,
    pred_majority: list[str] | None = None,
) -> str:
    """Entity-only score is the better of logistic regression and gradient boosting.

    Check before max(). max(0.1, nan) is 0.1, and -inf compares as less than
    every finite score, so either one would otherwise drop out and PASS.
    """
    if _has_nan(lr, gbdt, majority, stratified):
        return "FAIL"
    if _outside_unit_interval(lr, gbdt, majority, stratified):
        return "FAIL"
    if pred_lr is not None and pred_gbdt is not None and y_val is not None and pred_majority is not None:
        entity_pred = pred_lr if macro_f1(y_val, pred_lr) >= macro_f1(y_val, pred_gbdt) else pred_gbdt
        return shortcut_result(
            policy,
            n_val=n_val,
            n_train=n_train,
            entity_f1=max(lr, gbdt),
            majority=majority,
            stratified=stratified,
            class_counts=class_counts,
            y_val=y_val,
            pred_entity=entity_pred,
            pred_majority=pred_majority,
        )
    return shortcut_result(
        policy,
        n_val=n_val,
        n_train=n_train,
        entity_f1=max(float(lr), float(gbdt)),
        majority=majority,
        stratified=stratified,
        class_counts=class_counts,
    )


def source_slice_probe(policy: dict, *, n: int, lift: float, macro_f1: float) -> str:
    """Proposed scorer complement. Not applied by ``v3f-score``.

    Comparisons use full precision and a 1e-12 tolerance. ``render_3dp`` is display only.
    """
    if _has_nan(lift, macro_f1) or _outside_lift_interval(lift) or _outside_unit_interval(macro_f1):
        return "FAIL"
    probe = policy["scorer_source_slice"]
    if n < int(probe["warn_from_n"]):
        return "INFO"
    over = _gt(float(lift), float(probe["lift_at_or_below"]))
    if n >= int(probe["hard_fail_from_n"]):
        return "FAIL" if over else "PASS"
    perfect = _ge(float(macro_f1), float(probe["warn_on_macro_f1_of"]))
    if over or perfect:
        return "WARN"
    return "PASS"


def canonical_sha256(obj: object) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def hash_set_from_rows(rows: list[dict]) -> dict[str, set[str]]:
    """Test helper for a copy check. Not installed. Wiring is a separate, approval-gated change."""
    records: set[str] = set()
    alerts: set[str] = set()
    texts: set[str] = set()
    ids: set[str] = set()
    for row in rows:
        records.add(canonical_sha256(row))
        alert = row.get("alert")
        if isinstance(alert, dict):
            alerts.add(canonical_sha256(alert))
        for field in ("text", "prompt", "plaintext"):
            value = row.get(field)
            if isinstance(value, str) and value:
                texts.add(canonical_sha256(value))
        row_id = row.get("id")
        if isinstance(row_id, str) and row_id:
            ids.add(row_id)
    return {"records": records, "alerts": alerts, "texts": texts, "ids": ids}


def row_blocked(row: dict, hashes: dict[str, set[str]]) -> bool:
    """True when a row copies a registered record hash, alert hash, text hash, or id."""
    if canonical_sha256(row) in hashes["records"]:
        return True
    alert = row.get("alert")
    if isinstance(alert, dict) and canonical_sha256(alert) in hashes["alerts"]:
        return True
    for field in ("text", "prompt", "plaintext"):
        value = row.get(field)
        if isinstance(value, str) and value and canonical_sha256(value) in hashes["texts"]:
            return True
    row_id = row.get("id")
    return isinstance(row_id, str) and row_id in hashes["ids"]


def _retired_status(status: str) -> bool:
    """True only when the status cell is exactly ``retired``.

    ``not retired, active`` and ``unretired`` are not retired. A token or
    substring match would skip them without a report.
    """
    return status.strip() == "retired"


_VERIFIED_DATE = re.compile(r"\b20\d{2}-\d{2}-\d{2}\b")


def _verified_names_who_and_when(text: str) -> bool:
    if _VERIFIED_DATE.search(text) is None:
        return False
    name = _VERIFIED_DATE.sub("", text).strip(" ,;")
    return len(name) >= 2


def _fixture_path(root: Path, rel: str) -> Path | None:
    """Resolved path inside ``root``, or None when the path leaves the repo."""
    rel = rel.replace("\\", "/").strip()
    if not rel or rel.startswith(("/", "$")):
        return None
    parts = Path(rel).parts
    if ".." in parts or any(part.endswith(":") for part in parts):
        return None
    base = root.resolve()
    candidate = (base / rel).resolve()
    if candidate != base and base not in candidate.parents:
        return None
    return candidate


def _table_rows(text: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not cells or cells[0].lower() == "added" or set(cells[0]) <= set("-: "):
            continue
        rows.append(cells)
    return rows


def fixture_pin_problems(repo: Path) -> list[str]:
    """Active fixture-jsonl rows must match the committed file. Case text is not reported."""
    root = Path(repo)
    registry = root / REGISTRY_REL
    if not registry.is_file():
        return [f"{REGISTRY_REL}: missing"]
    bad: list[str] = []
    seen: set[str] = set()
    for cells in _table_rows(registry.read_text(encoding="utf-8")):
        rel = cells[1].replace("\\", "/").strip() if len(cells) > 1 else ""
        kind = cells[5].strip() if len(cells) > 5 else ""
        if kind != FIXTURE_KIND and rel not in REQUIRED_FIXTURES:
            continue
        label = rel or "fixture row"
        if len(cells) < 11:
            bad.append(f"{label}: fixture row has too few cells")
            if rel:
                seen.add(rel)
            continue
        status = cells[10].strip()
        if _retired_status(status):
            continue
        if status != "active":
            bad.append(f"{label}: status {status!r} is not active or retired")
        if rel in REQUIRED_FIXTURES and kind != FIXTURE_KIND:
            bad.append(f"{label}: kind is not {FIXTURE_KIND}")
        if not _verified_names_who_and_when(cells[9]):
            bad.append(f"{label}: verified_by must name who verified and the date")
        path = _fixture_path(root, rel)
        if path is None:
            bad.append(f"{label}: path is outside the repository")
            seen.add(rel)
            continue
        digest = cells[3].strip().lower()
        if not _HEX64.fullmatch(digest):
            bad.append(f"{label}: register sha256 is not 64 hex")
            seen.add(rel)
            continue
        try:
            count = int(cells[6])
        except ValueError:
            bad.append(f"{label}: n_keys is not an integer")
            seen.add(rel)
            continue
        seen.add(rel)
        if not path.is_file():
            bad.append(f"{label}: missing file")
            continue
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if got != digest:
            bad.append(f"{label}: file sha256 does not match the register")
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if len(lines) != count:
            bad.append(f"{label}: row count {len(lines)} != register {count}")
        for raw in lines:
            try:
                row = json.loads(raw)
            except json.JSONDecodeError:
                bad.append(f"{label}: a line is not json")
                break
            if not isinstance(row, dict) or row.get("do_not_train") is not True:
                bad.append(f"{label}: a row is missing do_not_train true")
                break
    for rel in REQUIRED_FIXTURES:
        if rel not in seen:
            bad.append(f"{rel}: active fixture-jsonl row missing")
    return bad
