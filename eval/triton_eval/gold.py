"""Hand-labelled ATT&CK gold subset: seeded stratified sampler, labelling sheet (JSONL/CSV), validation, hashing.

Sheet columns (one row per event): event_key, alert_id, time, raw_line, eval_label, label_class, technique_ids,
rationale, labeller, date. eval_label is the automatic label (redteam match) shown for reference; label_class is
the labeller's call. technique_ids are ';'-separated in CSV and a list in JSONL. See docs/gold_labelling.md.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Any

from .attack import STRICT_RE, AttackCatalog
from .util import sha256_file, unit_hash

SHEET_FIELDS = [
    "event_key",
    "alert_id",
    "time",
    "raw_line",
    "eval_label",
    "label_class",
    "technique_ids",
    "rationale",
    "labeller",
    "date",
]
GOLD_SCHEMA = "triton-gold-sheet/v1"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def allocate(counts: dict[str, int], n: int, min_per_class: int) -> dict[str, int]:
    """Proportional allocation with a per-class floor (rare malicious events would otherwise get ~2 rows).

    Classes whose proportional share is below min(floor, available) are fixed at that floor; classes whose share
    exceeds what is available are fixed at their count; the rest is re-split proportionally (largest remainder,
    ties broken by class name) until stable.
    """
    n = min(n, sum(counts.values()))
    fixed: dict[str, int] = {}
    while True:
        free = sorted(c for c in counts if c not in fixed)
        budget = n - sum(fixed.values())
        tot = sum(counts[c] for c in free)
        if not free or tot == 0:
            break
        share = {c: budget * counts[c] / tot for c in free}
        changed = False
        for c in free:
            lo = min(min_per_class, counts[c])
            if share[c] < lo:
                fixed[c], changed = lo, True
            elif share[c] > counts[c]:
                fixed[c], changed = counts[c], True
        if not changed:
            alloc = {c: int(share[c]) for c in free}
            rest = budget - sum(alloc.values())
            for c in sorted(free, key=lambda k: (-(share[k] - int(share[k])), k))[:rest]:
                alloc[c] += 1
            return dict(sorted({**fixed, **alloc}.items()))
    return dict(sorted(fixed.items()))


def sample_gold(
    records: list[dict[str, Any]], n: int = 100, seed: int = 0, min_per_class: int = 30, strata_key: str = "label"
) -> list[dict[str, Any]]:
    by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        by[str(r[strata_key])].append(r)
    alloc = allocate({k: len(v) for k, v in by.items()}, n, min_per_class)
    picked = []
    for c, k in sorted(alloc.items()):
        rs = sorted(by[c], key=lambda r: (unit_hash("gold", seed, r["event_key"]), r["event_key"]))
        picked += rs[:k]
    return sorted(picked, key=lambda r: (r["time"], r["event_key"]))


def blank_rows(sample: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "event_key": r["event_key"],
            "alert_id": r["event_key"][:16],
            "time": r["time"],
            "raw_line": r["raw_line"],
            "eval_label": r["label"],
            "label_class": "",
            "technique_ids": [],
            "rationale": "",
            "labeller": "",
            "date": "",
        }
        for r in sample
    ]


def write_sheet(rows: list[dict[str, Any]], path: str | Path) -> Path:
    p = Path(path)
    if p.suffix == ".csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=SHEET_FIELDS, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({**r, "technique_ids": ";".join(r.get("technique_ids") or [])})
        p.write_text(buf.getvalue(), encoding="utf-8")
    else:
        p.write_text(
            "".join(json.dumps({k: r.get(k) for k in SHEET_FIELDS}, ensure_ascii=False, sort_keys=True) + "\n" for r in rows),
            encoding="utf-8",
        )
    return p


def read_sheet(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".csv":
        rows = []
        for r in csv.DictReader(io.StringIO(text)):
            r["technique_ids"] = [t.strip() for t in (r.get("technique_ids") or "").split(";") if t.strip()]
            r["time"] = int(r["time"]) if r.get("time") else None
            rows.append(r)
        return rows
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def validate_sheet(
    rows: list[dict[str, Any]],
    classes: list[str],
    eval_keys: set[str] | None = None,
    catalog: AttackCatalog | None = None,
    require_complete: bool = True,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    seen = set()
    done = 0
    for i, r in enumerate(rows, 1):
        k = r.get("event_key", "")
        if k in seen:
            errors.append(f"row {i}: duplicate event_key")
        seen.add(k)
        if eval_keys is not None and k not in eval_keys:
            errors.append(f"row {i}: event_key not in the eval set")
        if not r.get("label_class"):
            if require_complete:
                errors.append(f"row {i}: label_class is empty")
            continue
        done += 1
        if r["label_class"] not in classes:
            errors.append(f"row {i}: label_class {r['label_class']!r} not in {classes}")
        ids = r.get("technique_ids") or []
        if len(ids) > 5:
            errors.append(f"row {i}: more than 5 technique IDs")
        for t in ids:
            if not STRICT_RE.fullmatch(str(t)):
                errors.append(f"row {i}: technique {t!r} is not canonical Txxxx / Txxxx.yyy")
            elif catalog is not None and catalog.techniques.get(t, {}).get("status") != "active":
                errors.append(f"row {i}: technique {t} is not active in ATT&CK {catalog.version}")
        if r["label_class"] != "benign" and not ids:
            warnings.append(f"row {i}: non-benign without technique IDs")
        if r["label_class"] == "benign" and ids:
            warnings.append(f"row {i}: benign row has technique IDs")
        if not str(r.get("rationale", "")).strip():
            errors.append(f"row {i}: rationale is empty")
        if not str(r.get("labeller", "")).strip():
            errors.append(f"row {i}: labeller is empty")
        d = str(r.get("date", ""))
        if not DATE_RE.fullmatch(d):
            errors.append(f"row {i}: date must be YYYY-MM-DD")
        else:
            try:
                date.fromisoformat(d)
            except ValueError:
                errors.append(f"row {i}: invalid date {d}")
        if r.get("eval_label") and r["label_class"] != r["eval_label"]:
            warnings.append(f"row {i}: label_class {r['label_class']} differs from automatic {r['eval_label']}")
    return {"ok": not errors, "errors": errors, "warnings": warnings, "n_rows": len(rows), "n_labelled": done}


def gold_manifest_entry(path: str | Path, rows: list[dict[str, Any]], catalog: AttackCatalog | None) -> dict[str, Any]:
    return {
        "kind": "gold",
        "schema": GOLD_SCHEMA,
        "file": Path(path).name,
        "sha256": sha256_file(path),
        "n_rows": len(rows),
        "labellers": sorted({str(r.get("labeller")) for r in rows if r.get("labeller")}),
        "dates": sorted({str(r.get("date")) for r in rows if r.get("date")}),
        "attack_version": catalog.version if catalog else None,
    }
