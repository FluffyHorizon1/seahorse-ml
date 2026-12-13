"""Proposed per-source gates and QA fixture pins.

This module does not change a leakage-audit result or a guard decision.
The thresholds are PROPOSED, for Finnian's approval, and are not a
gate-decision file. ``scripts/check_dataset_register.py`` calls the pin
and policy checks below.
"""

from __future__ import annotations

import hashlib
import json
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
    if probe.get("near_perfect_or_collapsed_numeric_cuts") is not None:
        bad.append(f"{POLICY_REL}: near-perfect and collapsed cuts are not set")
    return bad


def _num(bad: list[str], block: dict, *names: str) -> None:
    for name in names:
        if isinstance(block.get(name), bool) or not isinstance(block.get(name), (int, float)):
            bad.append(f"{POLICY_REL}: {name} is not a number")


def _macro(value: float) -> float:
    return round(float(value), 3)


def format_auc_result(
    policy: dict,
    point: float,
    *,
    n_rendered: int,
    n_real: int,
    ci_low: float | None = None,
) -> str:
    """Per-source format-only AUC band. INFO when either side is below the floor."""
    fmt = policy["format_auc"]
    floor = int(fmt["min_rows_each_side"])
    if n_rendered < floor or n_real < floor:
        return "INFO"
    estimate = _macro(point)
    if estimate <= float(fmt["pass_at_or_below"]):
        return "PASS"
    fail_at = float(fmt["fail_at_or_above"])
    if estimate >= fail_at:
        hard_n = int(fmt["hard_fail_n_rendered_at_or_above"])
        if n_rendered >= hard_n or (ci_low is not None and ci_low >= fail_at):
            return "FAIL"
        return "WARN"
    return "WARN"


def content_review(policy: dict, content_auc: float) -> bool:
    """True when a per-source content-view AUC is a review trigger, not a hard fail."""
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
    """Entity-only score is the better of logistic regression and gradient boosting."""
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
    probe = policy["scorer_source_slice"]
    if n < int(probe["warn_from_n"]):
        return "INFO"
    over = float(lift) > float(probe["lift_at_or_below"]) + 1e-12
    if n >= int(probe["hard_fail_from_n"]):
        return "FAIL" if over else "PASS"
    perfect = float(macro_f1) >= float(probe["warn_on_macro_f1_of"]) - 1e-12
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
        if len(cells) < 11 or cells[5] != FIXTURE_KIND:
            continue
        if "retired" in cells[10].lower():
            continue
        rel = cells[1].replace("\\", "/").strip()
        digest = cells[3].strip().lower()
        if not _HEX64.fullmatch(digest):
            bad.append(f"{rel}: register sha256 is not 64 hex")
            continue
        try:
            count = int(cells[6])
        except ValueError:
            bad.append(f"{rel}: n_keys is not an integer")
            continue
        seen.add(rel)
        path = root / rel
        if not path.is_file():
            bad.append(f"{rel}: missing file")
            continue
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if got != digest:
            bad.append(f"{rel}: file sha256 does not match the register")
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if len(lines) != count:
            bad.append(f"{rel}: row count {len(lines)} != register {count}")
        for raw in lines:
            try:
                row = json.loads(raw)
            except json.JSONDecodeError:
                bad.append(f"{rel}: a line is not json")
                break
            if not isinstance(row, dict) or row.get("do_not_train") is not True:
                bad.append(f"{rel}: a row is missing do_not_train true")
                break
    for rel in REQUIRED_FIXTURES:
        if rel not in seen:
            bad.append(f"{rel}: active fixture-jsonl row missing")
    return bad
