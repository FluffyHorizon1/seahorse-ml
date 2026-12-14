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
import re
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
    _num(bad, fmt, "pass_at_or_below", "warn_below", "fail_at_or_above", "min_rows_each_side")
    _num(bad, fmt, "hard_fail_n_rendered_at_or_above", "content_review_at_or_above")
    _num(bad, cut, "lift_at_or_below", "dummy_margin", "not_computed_below_n_val")
    _num(bad, cut, "hard_fail_from_n_val", "zero_val_warn_from_n_train")
    _num(bad, probe, "lift_at_or_below", "hard_fail_from_n", "warn_from_n", "warn_on_macro_f1_of")
    band_names = ("pass_at_or_below", "warn_below", "fail_at_or_above")
    band_ok = all(isinstance(fmt.get(name), (int, float)) and not isinstance(fmt.get(name), bool) for name in band_names)
    # WARN is strictly below the FAIL cut, so warn_below and fail_at_or_above are the same number.
    ordered = band_ok and fmt["pass_at_or_below"] < fmt["fail_at_or_above"] and fmt["warn_below"] == fmt["fail_at_or_above"]
    if band_ok and not ordered:
        bad.append(f"{POLICY_REL}: format bands are not ordered")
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


def _num(bad: list[str], block: dict, *names: str) -> None:
    for name in names:
        if isinstance(block.get(name), bool) or not isinstance(block.get(name), (int, float)):
            bad.append(f"{POLICY_REL}: {name} is not a number")


def _macro(value: float) -> float:
    return round(float(value), 3)


def _is_bool(value: object) -> bool:
    """Python ``bool`` and ``numpy.bool_``. ``float(True)`` is 1.0, so reject first."""
    if isinstance(value, bool):
        return True
    cls = type(value)
    return cls.__module__ == "numpy" and cls.__name__ == "bool"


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
    ci_low: float | None = None,
) -> str:
    """Per-source format-only AUC band. INFO when either side is below the floor."""
    if _has_nan(point, ci_low) or _outside_unit_interval(point, ci_low):
        return "FAIL"
    fmt = policy["format_auc"]
    floor = int(fmt["min_rows_each_side"])
    if n_rendered < floor or n_real < floor:
        return "INFO"
    estimate = _macro(point)
    if estimate <= float(fmt["pass_at_or_below"]):
        return "PASS"
    fail_at = float(fmt["fail_at_or_above"])
    if estimate >= fail_at:
        # Flagged for Finnian's decision. Do not change this softer small-source
        # rule here: a point estimate at or above the FAIL cut is a hard FAIL
        # only when n_rendered meets the floor, or the CI lower bound is also
        # at or above that cut. A smaller source stays WARN.
        hard_n = int(fmt["hard_fail_n_rendered_at_or_above"])
        if n_rendered >= hard_n or (ci_low is not None and ci_low >= fail_at):
            return "FAIL"
        return "WARN"
    return "WARN"


def content_review(policy: dict, content_auc: float) -> bool:
    """True when a per-source content-view AUC is a review trigger, not a hard fail.

    A non-finite or out-of-range AUC is a review trigger. Leaving it False would skip the review.
    """
    if _has_nan(content_auc) or _outside_unit_interval(content_auc):
        return True
    return _macro(content_auc) >= float(policy["format_auc"]["content_review_at_or_above"])


def shortcut_result(
    policy: dict,
    *,
    n_val: int,
    n_train: int = 0,
    entity_f1: float | None = None,
    majority: float | None = None,
    stratified: float | None = None,
    ci_low: float | None = None,
) -> str:
    """Per-source shortcut macro-F1 on validation rows of one rendered source.

    Macro-F1 is rounded to three decimal places before the lift and the cap,
    matching the leakage audit. The small-n rule softens the lift limit only.
    """
    if _has_nan(entity_f1, majority, stratified, ci_low):
        return "FAIL"
    if _outside_unit_interval(entity_f1, majority, stratified) or _outside_lift_interval(ci_low):
        return "FAIL"
    cut = policy["shortcut_macro_f1"]
    if n_val < int(cut["not_computed_below_n_val"]):
        if n_val == 0 and n_train >= int(cut["zero_val_warn_from_n_train"]):
            return "WARN"
        return "INFO"
    if entity_f1 is None or majority is None or stratified is None:
        raise ValueError("computed shortcut slice needs entity, majority and stratified scores")
    entity = _macro(entity_f1)
    maj = _macro(majority)
    cap = round(_macro(max(majority, stratified)) + float(cut["dummy_margin"]), 3)
    lift = round(entity - maj, 3)
    if entity > cap:
        return "FAIL"
    limit = float(cut["lift_at_or_below"])
    if n_val >= int(cut["hard_fail_from_n_val"]):
        return "FAIL" if lift > limit else "PASS"
    if lift <= limit:
        return "PASS"
    if ci_low is not None and ci_low > limit:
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
    ci_low: float | None = None,
) -> str:
    """Entity-only score is the better of logistic regression and gradient boosting.

    Check before max(). max(0.1, nan) is 0.1, and -inf compares as less than
    every finite score, so either one would otherwise drop out and PASS.
    """
    if _has_nan(lr, gbdt, majority, stratified, ci_low):
        return "FAIL"
    # ci_low is the lift interval, a difference, so it may be negative.
    if _outside_unit_interval(lr, gbdt, majority, stratified) or _outside_lift_interval(ci_low):
        return "FAIL"
    return shortcut_result(
        policy,
        n_val=n_val,
        n_train=n_train,
        entity_f1=max(lr, gbdt),
        majority=majority,
        stratified=stratified,
        ci_low=ci_low,
    )


def source_slice_probe(policy: dict, *, n: int, lift: float, macro_f1: float) -> str:
    """Proposed scorer complement. Not applied by ``v3f-score``."""
    if _has_nan(lift, macro_f1) or _outside_lift_interval(lift) or _outside_unit_interval(macro_f1):
        return "FAIL"
    probe = policy["scorer_source_slice"]
    if n < int(probe["warn_from_n"]):
        return "INFO"
    # Same three-decimal rounding as shortcut macro-F1. A 1e-12 epsilon does not.
    limit = _macro(float(probe["lift_at_or_below"]))
    over = _macro(float(lift)) > limit
    if n >= int(probe["hard_fail_from_n"]):
        return "FAIL" if over else "PASS"
    perfect_at = _macro(float(probe["warn_on_macro_f1_of"]))
    perfect = _macro(float(macro_f1)) >= perfect_at
    if over or perfect:
        return "WARN"
    return "PASS"


def canonical_sha256(obj: object) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def hash_set_from_rows(rows: list[dict]) -> dict[str, set[str]]:
    """Per-record hashes for a caller. Does not read a fixture file."""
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
