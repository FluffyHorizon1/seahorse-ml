"""Novel-tuple recall gate for LANL red-team rows.

Subsets are defined against the train and validation LANL auth positives of the
dataset under evaluation (``seen`` is train+val, not train alone). A row is
caught when the predicted verdict is ``malicious``.

The v4 novel-tuple count of 248 out of 298 renderable red-team keys uses this
same train+val definition. Those rows are not in this repository, so the count
was not recomputed from data here. The standalone gate that produced 248
compared test tuples with train+val LANL auth positives, which is what this
module does.

``far_nn`` uses train auth positives only. Validation positives do not set the
threshold. The train reference includes ``lanl-cyber1`` and the simulated
source ``triton-lanl-sim``.

Decided by the project owner on 13 Dec 2026 23:27 UK, and in force:
F = 0.20, G = 0.15. A rule passes only when the lower 95% Wilson bound of
recall on the novel (or far) subset is greater than F and
``recall(repeated or near) - recall(novel or far)`` is at most G. The same
two comparisons are applied to ``novel_tuple`` versus ``repeated_tuple`` and
to ``far_nn`` versus ``near_nn``. ``novel_user`` and ``novel_src_host`` are
reported and are not gates.

An empty subset, or a run that does not include the rows the split needs, is
NOT EVALUABLE. That status is not a pass. A FAIL changes the scorer verdict
only when the run includes the LANL slice.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np

# Project owner, 13 Dec 2026 23:27 UK. In force.
NOVEL_TUPLE_F = 0.20
NOVEL_TUPLE_G = 0.15
NOVEL_TUPLE_DECISION = "project owner, 13 Dec 2026 23:27 UK"
# 97.5% standard-normal quantile, to 6 decimal places. Bounds are still rounded to 4 decimals.
WILSON_Z = 1.959964
SIM_SOURCE = "triton-lanl-sim"
CAUGHT_WHEN = "pred.verdict == malicious"
REPORTED_NOT_GATED = ("novel_user", "novel_src_host")
SUBSET_ORDER = (
    "all",
    "novel_tuple",
    "repeated_tuple",
    "novel_user",
    "novel_src_host",
    "far_nn",
    "near_nn",
)
COUNT_FIELDS = (
    "pair_seen_24h",
    "user_dst_seen_24h",
    "user_src_seen_24h",
    "user_distinct_dst_24h",
    "user_distinct_src_24h",
    "src_distinct_users_24h",
    "dst_distinct_users_24h",
    "user_logons_24h",
)


def wilson_interval(caught: int, n: int, z: float = WILSON_Z) -> tuple[float | None, float | None]:
    """Lower and upper 95% Wilson bounds, rounded to 4 decimal places.

    ``n == 0`` has no interval. A bound that rounds to zero is returned as
    ``0.0`` (the unrounded lower tail of zero successes is not negative).
    """
    if n <= 0:
        return (None, None)
    p = caught / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (_bound(centre - margin), _bound(centre + margin))


def hits_needed_for_lb_gt_f(n: int, floor: float) -> int | None:
    """Smallest caught count whose rounded Wilson lower bound is greater than ``floor``."""
    if n <= 0:
        return None
    for caught in range(n + 1):
        lower, _upper = wilson_interval(caught, n)
        if (lower or 0.0) > floor:
            return caught
    return None


def evaluate_novel_tuple_gate(
    scored_rows: Sequence[Mapping[str, Any]],
    *,
    key_rows: Sequence[Mapping[str, Any]] | None,
    train_rows: Sequence[Mapping[str, Any]] | None,
    val_rows: Sequence[Mapping[str, Any]] | None,
    f: float = NOVEL_TUPLE_F,
    g: float = NOVEL_TUPLE_G,
    lanl_source: str = "lanl-cyber1",
) -> dict[str, Any]:
    """Score the gate from flattened scorer rows plus raw prepared rows.

    ``scored_rows`` use the scorer's flattened shape (``id``, ``source``,
    ``redteam_key``, ``label``, ``has_pred``). ``label`` is ``pred.verdict``.
    ``key_rows``, ``train_rows`` and ``val_rows`` are the raw JSONL objects.
    A missing list (as opposed to an empty list) means that file was not part
    of the run.
    """
    floor = float(f)
    gap_limit = float(g)
    lanl_slice = any(row.get("source") == lanl_source for row in scored_rows)
    if not lanl_slice:
        return _not_evaluable("run has no LANL slice", lanl_slice=False, f=floor, g=gap_limit)
    if _duplicate_scored(scored_rows):
        return _not_evaluable("duplicate scored ids", lanl_slice=True, f=floor, g=gap_limit)
    if key_rows is None or train_rows is None or val_rows is None:
        return _not_evaluable(
            "prepared test rows, train rows, and val rows are required",
            lanl_slice=True,
            f=floor,
            g=gap_limit,
        )
    if _rows_missing_split(key_rows) or _rows_missing_split(train_rows) or _rows_missing_split(val_rows):
        return _not_evaluable("a train, val, or test row has no split", lanl_slice=True, f=floor, g=gap_limit)
    if _overlaps_test(key_rows, train_rows, val_rows):
        return _not_evaluable("train or val rows overlap the test set", lanl_slice=True, f=floor, g=gap_limit)
    red = [row for row in scored_rows if row.get("source") == lanl_source and row.get("redteam_key")]
    if not red:
        return _not_evaluable("LANL slice has no red-team rows", lanl_slice=True, f=floor, g=gap_limit)

    keys_by_id: dict[str, Mapping[str, Any]] = {}
    for row in key_rows:
        rid = _row_id(row)
        if rid is not None and rid not in keys_by_id:
            keys_by_id[rid] = row
    caught = {str(row["id"]): _is_caught(row) for row in scored_rows if row.get("id") is not None}

    missing_key = 0
    missing_entity = 0
    ordered: list[tuple[str, tuple[str, str, str], Mapping[str, Any]]] = []
    for row in red:
        rid = str(row["id"])
        raw = keys_by_id.get(rid)
        if raw is None:
            missing_key += 1
            continue
        entity = _entities(raw)
        if entity is None:
            missing_entity += 1
            continue
        ordered.append((rid, entity, raw))
    if missing_key:
        return _not_evaluable(
            f"{missing_key} scored LANL red-team rows have no prepared key row",
            lanl_slice=True,
            f=floor,
            g=gap_limit,
        )
    if missing_entity:
        return _not_evaluable(
            f"{missing_entity} LANL red-team rows are missing auth_entities_raw",
            lanl_slice=True,
            f=floor,
            g=gap_limit,
        )

    if _unexpected_split(train_rows, "train") or _unexpected_split(val_rows, "val"):
        return _not_evaluable(
            "a train or val row has a split other than its file",
            lanl_slice=True,
            f=floor,
            g=gap_limit,
        )
    train_kept = list(train_rows)
    val_kept = list(val_rows)
    positives: list[tuple[str, str, str]] = []
    incomplete_positives = 0
    for row in train_kept + val_kept:
        if not _is_tuple_positive(row, lanl_source):
            continue
        entity = _entities(row)
        if entity is None:
            incomplete_positives += 1
        else:
            positives.append(entity)
    if incomplete_positives:
        return _not_evaluable(
            f"{incomplete_positives} train or val LANL positives are missing auth_entities_raw",
            lanl_slice=True,
            f=floor,
            g=gap_limit,
        )

    # seen = train+val LANL auth positives, not train alone.
    seen = set(positives)
    seen_users = {user for user, _src, _dst in seen}
    seen_src = {src for _user, src, _dst in seen}
    novel_ids: list[str] = []
    repeated_ids: list[str] = []
    novel_user_ids: list[str] = []
    novel_src_ids: list[str] = []
    raw_by_id: dict[str, Mapping[str, Any]] = {}
    for rid, entity, raw in ordered:
        user, src, _dst = entity
        raw_by_id[rid] = raw
        if entity in seen:
            repeated_ids.append(rid)
        else:
            novel_ids.append(rid)
        if user not in seen_users:
            novel_user_ids.append(rid)
        if src not in seen_src:
            novel_src_ids.append(rid)
    all_ids = [rid for rid, _entity, _raw in ordered]

    nn_ids = [rid for rid, _entity, _raw in ordered]
    threshold, far_flags, nn_why, nn_eligible = _far_flags(train_kept, raw_by_id, nn_ids, lanl_source)
    if far_flags is None:
        far_ids: list[str] = []
        near_ids: list[str] = []
    else:
        far_ids = [rid for rid, is_far in zip(nn_ids, far_flags, strict=True) if is_far]
        near_ids = [rid for rid, is_far in zip(nn_ids, far_flags, strict=True) if not is_far]

    groups = {
        "all": all_ids,
        "novel_tuple": novel_ids,
        "repeated_tuple": repeated_ids,
        "novel_user": novel_user_ids,
        "novel_src_host": novel_src_ids,
        "far_nn": far_ids,
        "near_nn": near_ids,
    }
    subsets = {name: _subset(groups[name], caught) for name in SUBSET_ORDER}
    novel_rule = _apply_rule(subsets["novel_tuple"], subsets["repeated_tuple"], floor, gap_limit, "novel_tuple", "repeated_tuple")
    if far_flags is None:
        far_rule = _rule("NOT EVALUABLE", floor, gap_limit, why=nn_why)
    else:
        far_rule = _apply_rule(subsets["far_nn"], subsets["near_nn"], floor, gap_limit, "far_nn", "near_nn")
    rules = {"novel_tuple": novel_rule, "far_nn": far_rule}
    status = _combine(novel_rule, far_rule)
    why = None
    if status == "NOT EVALUABLE":
        why = "; ".join(rule["why"] for rule in rules.values() if rule["status"] == "NOT EVALUABLE" and rule.get("why"))
    novel_subset = subsets["novel_tuple"]
    return _finish(
        status=status,
        why=why,
        lanl_slice=True,
        f=floor,
        g=gap_limit,
        subsets=subsets,
        rules=rules,
        positives=len(positives),
        nn_eligible=nn_eligible,
        threshold=threshold,
        novel_recall=novel_subset["recall"],
        novel_wilson=novel_subset["wilson95"],
    )


def _bound(value: float) -> float:
    rounded = round(value, 4)
    if rounded == 0:
        return 0.0
    return float(rounded)


def _row_id(row: Mapping[str, Any]) -> str | None:
    alert = row.get("alert") if isinstance(row.get("alert"), Mapping) else {}
    for key in ("alert_id", "id"):
        value = row.get(key)
        if value not in (None, ""):
            return str(value)
    nested = alert.get("id") if isinstance(alert, Mapping) else None
    if nested not in (None, ""):
        return str(nested)
    return None


def _split_name(row: Mapping[str, Any]) -> str | None:
    meta = row.get("meta") if isinstance(row.get("meta"), Mapping) else {}
    value = row.get("split")
    if value in (None, "") and isinstance(meta, Mapping):
        value = meta.get("split")
    if isinstance(value, str) and value:
        return value
    return None


def _unexpected_split(rows: Sequence[Mapping[str, Any]], expected: str) -> bool:
    """A labelled split other than the file's split is not dropped; the gate cannot be scored."""
    return any(_split_name(row) not in (None, expected) for row in rows)


def _source(row: Mapping[str, Any]) -> str | None:
    meta = row.get("meta") if isinstance(row.get("meta"), Mapping) else {}
    if isinstance(meta, Mapping):
        value = meta.get("source")
        if isinstance(value, str) and value:
            return value
    alert = row.get("alert") if isinstance(row.get("alert"), Mapping) else {}
    top = row.get("source")
    record = alert.get("source") if isinstance(alert, Mapping) else None
    if isinstance(top, str) and top and top != record:
        return top
    if isinstance(top, str) and not alert:
        return top
    return None


def _record_type(row: Mapping[str, Any]) -> str | None:
    value = row.get("record_type")
    if isinstance(value, str) and value:
        return value
    alert = row.get("alert") if isinstance(row.get("alert"), Mapping) else {}
    nested = alert.get("source") if isinstance(alert, Mapping) else None
    if isinstance(nested, str) and nested:
        return nested
    return None


def _verdict(row: Mapping[str, Any]) -> str | None:
    gold = row.get("gold")
    if isinstance(gold, Mapping):
        value = gold.get("verdict")
        return value if isinstance(value, str) else None
    if isinstance(gold, str):
        return gold
    for key in ("verdict", "label"):
        value = row.get(key)
        if isinstance(value, str):
            return value
    return None


def _entities(row: Mapping[str, Any]) -> tuple[str, str, str] | None:
    meta = row.get("meta") if isinstance(row.get("meta"), Mapping) else {}
    raw = meta.get("auth_entities_raw") if isinstance(meta, Mapping) else None
    if not isinstance(raw, Mapping):
        raw = row.get("auth_entities_raw")
    if not isinstance(raw, Mapping):
        return None
    user, src, dst = raw.get("user"), raw.get("src_computer"), raw.get("dst_computer")
    if not all(isinstance(part, str) and part for part in (user, src, dst)):
        return None
    return (user, src, dst)


def _count_vector(row: Mapping[str, Any]) -> np.ndarray | None:
    alert = row.get("alert") if isinstance(row.get("alert"), Mapping) else {}
    fields = alert.get("fields") if isinstance(alert, Mapping) else None
    if not isinstance(fields, Mapping):
        fields = row.get("fields")
    if not isinstance(fields, Mapping):
        return None
    values: list[float] = []
    for name in COUNT_FIELDS:
        if name not in fields or isinstance(fields[name], bool):
            return None
        try:
            value = float(fields[name])
        except (TypeError, ValueError):
            return None
        if not math.isfinite(value) or value < 0:
            return None
        values.append(math.log1p(value))
    return np.asarray(values, dtype=float)


def _is_caught(row: Mapping[str, Any]) -> bool:
    if row.get("has_pred") is False:
        return False
    return row.get("label") == "malicious"


def _is_tuple_positive(row: Mapping[str, Any], lanl_source: str) -> bool:
    return _record_type(row) == "auth" and _source(row) == lanl_source and _verdict(row) == "malicious"


def _is_nn_positive(row: Mapping[str, Any], lanl_source: str) -> bool:
    """Train auth positives only, including the simulated source. Validation rows are not included."""
    return _record_type(row) == "auth" and _source(row) in {lanl_source, SIM_SOURCE} and _verdict(row) == "malicious"


def _duplicate_scored(rows: Sequence[Mapping[str, Any]]) -> bool:
    seen: set[str] = set()
    for row in rows:
        rid = row.get("id")
        if rid is None:
            continue
        key = str(rid)
        if key in seen:
            return True
        seen.add(key)
    return False


def _rows_missing_split(rows: Sequence[Mapping[str, Any]]) -> int:
    return sum(1 for row in rows if _split_name(row) is None)


def _redteam_key(row: Mapping[str, Any]) -> str | None:
    meta = row.get("meta") if isinstance(row.get("meta"), Mapping) else {}
    value = meta.get("redteam_key") if isinstance(meta, Mapping) else None
    if not value:
        value = row.get("redteam_key")
    return value if isinstance(value, str) and value else None


def _overlaps_test(
    test_rows: Sequence[Mapping[str, Any]],
    train_rows: Sequence[Mapping[str, Any]],
    val_rows: Sequence[Mapping[str, Any]],
) -> bool:
    test_ids = {rid for row in test_rows if (rid := _row_id(row)) is not None}
    test_keys = {key for row in test_rows if (key := _redteam_key(row)) is not None}
    for row in (*train_rows, *val_rows):
        rid = _row_id(row)
        if rid is not None and rid in test_ids:
            return True
        key = _redteam_key(row)
        if key is not None and key in test_keys:
            return True
    return False


# Difference blocks are (row_chunk, col_chunk, dims) float64. 8 MiB keeps n=20_000, d=8 near a 6-row chunk.
_DIFF_BUDGET = 8 * 1024 * 1024


def _diff_chunks(n_rows: int, n_cols: int, n_dims: int) -> tuple[int, int]:
    """Row and column chunks whose (rows, cols, dims) float64 block stays under 8 MiB."""
    cell = max(n_dims * 8, 1)
    max_cells = max(1, _DIFF_BUDGET // cell)
    col_chunk = max(1, min(n_cols, max_cells))
    row_chunk = max(1, min(n_rows, max_cells // col_chunk))
    return row_chunk, col_chunk


def _squared_diffs(left: np.ndarray, right: np.ndarray) -> np.ndarray:
    """Exact squared Euclidean distances, sum of (a-b)^2. Shape (left rows, right rows)."""
    n_dims = int(left.shape[1])
    n_cols = int(right.shape[0])
    out = np.empty((left.shape[0], n_cols), dtype=float)
    _, col_chunk = _diff_chunks(int(left.shape[0]), n_cols, n_dims)
    for start in range(0, n_cols, col_chunk):
        stop = min(n_cols, start + col_chunk)
        diff = left[:, None, :] - right[None, start:stop, :]
        out[:, start:stop] = np.square(diff).sum(axis=-1)
    return out


def _nearest_other(points: np.ndarray) -> np.ndarray:
    """Distance from each row to its nearest other row. Identical rows are distance 0."""
    n = int(points.shape[0])
    nearest = np.full(n, np.inf, dtype=float)
    if n <= 1 or points.ndim != 2:
        return nearest
    n_dims = int(points.shape[1])
    row_chunk, _col_chunk = _diff_chunks(n, n, n_dims)
    for start in range(0, n, row_chunk):
        stop = min(n, start + row_chunk)
        dist2 = _squared_diffs(points[start:stop], points)
        for offset, row in enumerate(range(start, stop)):
            dist2[offset, row] = np.inf
        nearest[start:stop] = np.sqrt(dist2.min(axis=1))
    return nearest


def _nearest_to(queries: np.ndarray, points: np.ndarray) -> np.ndarray:
    m = int(queries.shape[0])
    n = int(points.shape[0])
    out = np.empty(m, dtype=float)
    if m == 0 or n == 0 or queries.ndim != 2:
        return out
    n_dims = int(queries.shape[1])
    row_chunk, _col_chunk = _diff_chunks(m, n, n_dims)
    for start in range(0, m, row_chunk):
        stop = min(m, start + row_chunk)
        dist2 = _squared_diffs(queries[start:stop], points)
        out[start:stop] = np.sqrt(dist2.min(axis=1))
    return out


def _far_flags(
    train_rows: Sequence[Mapping[str, Any]],
    raw_by_id: Mapping[str, Mapping[str, Any]],
    test_ids: Sequence[str],
    lanl_source: str,
) -> tuple[float | None, list[bool] | None, str, int]:
    """Return ``(threshold, far flags, why, eligible count)``.

    Flags are ``None`` when the distance cannot be computed. The threshold is
    the 5th percentile of train-positive nearest-neighbour distances after
    ``log1p`` and standardisation on those train positives.
    """
    vectors: list[np.ndarray] = []
    incomplete = 0
    eligible = 0
    for row in train_rows:
        if not _is_nn_positive(row, lanl_source):
            continue
        eligible += 1
        vector = _count_vector(row)
        if vector is None:
            incomplete += 1
        else:
            vectors.append(vector)
    test_vectors: list[np.ndarray] = []
    for rid in test_ids:
        vector = _count_vector(raw_by_id[rid])
        if vector is None:
            incomplete += 1
        else:
            test_vectors.append(vector)
    if incomplete:
        return None, None, f"{incomplete} train or test rows are missing the 8 count fields", eligible
    if not vectors:
        return None, None, "no train positives for nearest-neighbour distance", eligible
    if len(test_vectors) != len(test_ids):
        return None, None, "test rows are missing the 8 count fields", eligible
    matrix = np.stack(vectors)
    centre = matrix.mean(axis=0)
    scale = matrix.std(axis=0) + 1e-9
    standardised = (matrix - centre) / scale
    nearest = _nearest_other(standardised)
    if not np.isfinite(nearest).all():
        return None, None, "nearest-neighbour threshold is not finite", eligible
    threshold = float(np.percentile(nearest, 5))
    if not math.isfinite(threshold):
        return None, None, "nearest-neighbour threshold is not finite", eligible
    queries = (np.stack(test_vectors) - centre) / scale
    distances = _nearest_to(queries, standardised)
    if not np.isfinite(distances).all():
        return None, None, "nearest-neighbour distance is not finite", eligible
    return threshold, [float(distance) > threshold for distance in distances], "", eligible


def _subset(ids: Sequence[str], caught: Mapping[str, bool]) -> dict[str, Any]:
    n = len(ids)
    hits = sum(1 for rid in ids if caught.get(rid))
    lower, upper = wilson_interval(hits, n)
    recall = None if n == 0 else _bound(hits / n)
    return {"n": n, "caught": hits, "recall": recall, "wilson95": [lower, upper]}


def _apply_rule(
    novel: Mapping[str, Any],
    repeated: Mapping[str, Any],
    floor: float,
    gap_limit: float,
    novel_name: str,
    repeated_name: str,
) -> dict[str, Any]:
    if not novel["n"]:
        return _rule("NOT EVALUABLE", floor, gap_limit, why=f"{novel_name} empty")
    if not repeated["n"]:
        return _rule("NOT EVALUABLE", floor, gap_limit, why=f"{repeated_name} empty")
    lower = novel["wilson95"][0]
    raw_gap = (repeated["caught"] / repeated["n"]) - (novel["caught"] / novel["n"])
    # G is applied to the unrounded gap. 1e-9 absorbs binary noise, not a real excess such as 0.15005.
    status = "PASS" if lower is not None and lower > floor and raw_gap <= gap_limit + 1e-9 else "FAIL"
    return _rule(status, floor, gap_limit, lower_bound=lower, gap=_bound(raw_gap), gap_raw=float(raw_gap))


def _rule(
    status: str,
    floor: float,
    gap_limit: float,
    *,
    why: str | None = None,
    lower_bound: float | None = None,
    gap: float | None = None,
    gap_raw: float | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "why": why,
        "lower_bound": lower_bound,
        "F": floor,
        "gap": gap,
        "gap_raw": gap_raw,
        "G": gap_limit,
    }


def _combine(novel_rule: Mapping[str, Any], far_rule: Mapping[str, Any]) -> str:
    statuses = (novel_rule["status"], far_rule["status"])
    if "FAIL" in statuses:
        return "FAIL"
    if statuses == ("PASS", "PASS"):
        return "PASS"
    return "NOT EVALUABLE"


def _fmt_threshold(value: float) -> str:
    cents = round(value, 2)
    if math.isclose(value, cents, rel_tol=0.0, abs_tol=5e-13):
        return f"{cents:.2f}"
    return f"{value:.4f}"


def _detail(rules: Mapping[str, Mapping[str, Any]]) -> str:
    parts: list[str] = []
    for name in ("novel_tuple", "far_nn"):
        rule = rules[name]
        if rule["status"] == "NOT EVALUABLE":
            parts.append(f"{name} NOT EVALUABLE ({rule.get('why') or 'not evaluable'})")
            continue
        lower = "n/a" if rule["lower_bound"] is None else f"{rule['lower_bound']:.4f}"
        gap = "n/a" if rule["gap"] is None else f"{rule['gap']:.4f}"
        parts.append(
            f"{name} {rule['status']} (lower bound {lower} > F={_fmt_threshold(rule['F'])}, "
            f"gap {gap} <= G={_fmt_threshold(rule['G'])})"
        )
    return "; ".join(parts)


def _hits(subsets: Mapping[str, Mapping[str, Any]], floor: float) -> dict[str, int | None]:
    return {name: hits_needed_for_lb_gt_f(int(block["n"]), floor) for name, block in subsets.items()}


def _thresholds(floor: float, gap_limit: float) -> dict[str, Any]:
    custom = not (math.isclose(floor, NOVEL_TUPLE_F) and math.isclose(gap_limit, NOVEL_TUPLE_G))
    return {
        "F": floor,
        "G": gap_limit,
        "default_F": NOVEL_TUPLE_F,
        "default_G": NOVEL_TUPLE_G,
        "decision": NOVEL_TUPLE_DECISION,
        "in_force": True,
        "custom": custom,
    }


def _not_evaluable(why: str, *, lanl_slice: bool, f: float, g: float) -> dict[str, Any]:
    rules = {
        "novel_tuple": _rule("NOT EVALUABLE", f, g, why=why),
        "far_nn": _rule("NOT EVALUABLE", f, g, why=why),
    }
    return _finish(
        status="NOT EVALUABLE",
        why=why,
        lanl_slice=lanl_slice,
        f=f,
        g=g,
        subsets={},
        rules=rules,
        positives=None,
        nn_eligible=None,
        threshold=None,
        novel_recall=None,
        novel_wilson=None,
    )


def _finish(
    *,
    status: str,
    why: str | None,
    lanl_slice: bool,
    f: float,
    g: float,
    subsets: dict[str, Any],
    rules: dict[str, Any],
    positives: int | None,
    nn_eligible: int | None,
    threshold: float | None,
    novel_recall: float | None,
    novel_wilson: list[float | None] | None,
) -> dict[str, Any]:
    # A LANL run that cannot be scored is not a pass. A run with no LANL slice is unchanged.
    affects = bool(lanl_slice) and status != "PASS"
    detail = f"NOT EVALUABLE: {why}" if status == "NOT EVALUABLE" else _detail(rules)
    stored_threshold = None if threshold is None or not math.isfinite(threshold) else threshold
    return {
        "headline_metric": "novel_tuple_recall",
        "status": status,
        "why": why,
        "lanl_slice": lanl_slice,
        "affects_verdict": affects,
        "novel_tuple_recall": novel_recall,
        "novel_tuple_wilson95": novel_wilson,
        "caught_when": CAUGHT_WHEN,
        "reported_not_gated": list(REPORTED_NOT_GATED),
        "decision": NOVEL_TUPLE_DECISION,
        "in_force": True,
        "F": f,
        "G": g,
        "thresholds": _thresholds(f, g),
        "custom_thresholds": _thresholds(f, g)["custom"],
        "train_val_lanl_positives": positives,
        "train_positives_for_nn": nn_eligible,
        "nn_threshold_p5": stored_threshold,
        "subsets": subsets,
        "gate": rules,
        "hits_needed_for_lb_gt_F": _hits(subsets, f) if subsets else {},
        "detail": detail,
    }
