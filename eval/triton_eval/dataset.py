"""Deterministic held-out eval-set builder for LANL cyber1 + reproducibility manifest.

Positives: auth events that appear in redteam.txt (matched on time, src_user, src_computer, dst_computer).
Negatives: other auth events in the window, sampled with a seeded hash (streaming, order-independent), optionally
capped by keeping the lowest hash scores. Records store the canonical event (parsed fields + raw line); the model
input is rendered later by a config-selected renderer (render.py), so labels never reach the model.
"""

from __future__ import annotations

import bisect
import heapq
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .lanl import (
    DATASET_ID,
    KEY_SCHEME,
    LICENCE,
    ReadStats,
    auth_redteam_key,
    find_source,
    iter_rows,
    raw_line_hash,
    redteam_match_key,
)
from .util import canonical_json, sha256_file, sha256_text, unit_hash, write_json

MANIFEST_SCHEMA = "triton-eval-manifest/v1"


class SplitNotConfigured(ValueError):
    pass


@dataclass
class SplitConfig:
    name: str = "heldout"
    # Inclusive [start, end] second ranges. Deliberately no default: must avoid every training window.
    time_ranges: list[list[int]] | None = None
    neg_sample_rate: float = 0.01
    max_negatives: int | None = 5000
    max_positives: int | None = None
    # Exact-match filters on auth fields, e.g. {"auth_orientation": ["LogOn"]}; applied to positives and negatives.
    filters: dict[str, list[str]] = field(default_factory=dict)
    exclude_machine_accounts: bool = False  # drop negatives whose src_user ends in '$'
    # SECONDARY EXPERIMENT ONLY (the runner refuses it unless experiment.secondary is true or the training input used it):
    context_window_s: int = 0  # >0: attach proc/flows/dns counts around each event
    context_sources: list[str] = field(default_factory=lambda: ["proc", "flows", "dns"])

    def validate(self) -> None:
        if not self.time_ranges:
            raise SplitNotConfigured(
                "split.time_ranges is unset. Set a held-out window that does not overlap any training window "
                "(see the Triton Tech Lead training manifest) before building the eval set."
            )
        for r in self.time_ranges:
            if len(r) != 2 or int(r[0]) > int(r[1]) or int(r[0]) < 1:
                raise ValueError(f"bad time range {r!r}; expected [start, end] with 1 <= start <= end")
        if not 0.0 <= self.neg_sample_rate <= 1.0:
            raise ValueError("neg_sample_rate must be within [0, 1]")


@dataclass
class LabelPolicy:
    positive_label: str = "malicious"
    negative_label: str = "benign"
    # Optional WEAK ATT&CK labels per class (LANL has none natively), e.g. {"malicious": ["T1078", "T1021"]}.
    # Stored per record as `weak_techniques`; reported separately from the hand-labelled gold subset.
    technique_labels: dict[str, list[str]] = field(default_factory=dict)
    technique_label_kind: str = "weak"


def _passes(fields: dict, filters: dict[str, list[str]]) -> bool:
    return all(str(fields.get(k)) in set(map(str, v)) for k, v in filters.items())


def _event(row) -> dict[str, Any]:
    return dict(row.fields)


def source_hashes(data_dir: Path, sources: list[str]) -> dict[str, dict[str, Any]]:
    out = {}
    for s in sources:
        p = find_source(data_dir, s)
        if p is None:
            continue
        out[s] = {"file": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)}
    return out


def build_eval_set(
    data_dir: str | Path,
    out_dir: str | Path,
    seed: int,
    split: SplitConfig,
    labels: LabelPolicy | None = None,
) -> dict[str, Any]:
    split.validate()
    labels = labels or LabelPolicy()
    data_dir, out_dir = Path(data_dir), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    auth_p, rt_p = find_source(data_dir, "auth"), find_source(data_dir, "redteam")
    if auth_p is None or rt_p is None:
        raise FileNotFoundError(f"need auth.txt(.gz) and redteam.txt(.gz) in {data_dir}")
    ranges = sorted([int(a), int(b)] for a, b in split.time_ranges)

    redteam = Counter()
    for r in iter_rows(rt_p, "redteam"):
        f = r.fields
        redteam[redteam_match_key(f["time"], f["user"], f["src_computer"], f["dst_computer"])] += 1
    rt_in_window = sum(c for k, c in redteam.items() if any(a <= k[0] <= b for a, b in ranges))

    stats = ReadStats()
    positives: list[tuple[float, str, Any]] = []
    neg_heap: list[tuple[float, str, Any]] = []  # max-heap via negated score
    neg_sampled = 0
    matched_rt: Counter = Counter()
    filtered_pos = 0
    for a, b in ranges:
        for row in iter_rows(auth_p, "auth", a, b, stats):
            key = row.key
            u = unit_hash(seed, split.name, key)
            rk = auth_redteam_key(row.fields)
            is_pos = rk in redteam
            if not _passes(row.fields, split.filters):
                filtered_pos += int(is_pos)
                continue
            if is_pos:
                matched_rt[rk] += 1
                positives.append((u, key, row))
                continue
            if split.exclude_machine_accounts and str(row.fields["src_user"]).split("@")[0].endswith("$"):
                continue
            if u >= split.neg_sample_rate:
                continue
            neg_sampled += 1
            item = (-u, key, row)
            if split.max_negatives is None or len(neg_heap) < split.max_negatives:
                heapq.heappush(neg_heap, item)
            elif -u > neg_heap[0][0]:
                heapq.heapreplace(neg_heap, item)

    positives.sort(key=lambda x: (x[0], x[1]))
    if split.max_positives is not None:
        positives = positives[: split.max_positives]
    negatives = [(-nu, k, r) for nu, k, r in neg_heap]

    records = []
    for label, items in ((labels.positive_label, positives), (labels.negative_label, negatives)):
        for _, key, row in items:
            records.append(
                {
                    "event_key": key,
                    "raw_line": row.raw,
                    "raw_line_sha256": raw_line_hash("auth", row.raw),
                    "time": row.time,
                    "label": label,
                    "weak_techniques": labels.technique_labels.get(label),
                    "event": _event(row),
                }
            )
    records.sort(key=lambda r: (r["time"], r["event_key"]))
    if split.context_window_s > 0:
        _attach_context(data_dir, records, split.context_window_s, split.context_sources)

    eval_path = out_dir / "eval.jsonl"
    eval_bytes = "".join(canonical_json(r) + "\n" for r in records).encode("utf-8")
    eval_path.write_bytes(eval_bytes)
    keys = sorted(r["event_key"] for r in records)
    (out_dir / "eval_keys.txt").write_text("".join(k + "\n" for k in keys), encoding="utf-8")

    used = ["auth", "redteam"] + (split.context_sources if split.context_window_s > 0 else [])
    manifest = {
        "manifest_schema": MANIFEST_SCHEMA,
        "builder": f"triton_eval {__version__}",
        "dataset": DATASET_ID,
        "licence": LICENCE,
        "key_scheme": KEY_SCHEME,
        "seed": seed,
        "split": asdict(split),
        "label_policy": asdict(labels),
        "sources": source_hashes(data_dir, used),
        "eval_file": eval_path.name,
        "eval_sha256": sha256_text(eval_bytes.decode("utf-8")),
        "event_keys_sha256": sha256_text("".join(k + "\n" for k in keys)),
        "n_rows": len(records),
        "counts_per_class": dict(sorted(Counter(r["label"] for r in records).items())),
        "observed_time_range": [records[0]["time"], records[-1]["time"]] if records else None,
        "attack_labels": {
            "weak_per_class": {"kind": labels.technique_label_kind, "labels": labels.technique_labels}
            if labels.technique_labels
            else None,
            "gold_subset": None,  # filled by the runner when a hand-labelled gold sheet is supplied
        },
        "selection": {
            "auth_rows_in_window": stats.rows,
            "auth_malformed_lines_seen": stats.malformed,
            "redteam_events_in_window": rt_in_window,
            "redteam_matched_auth_rows": sum(matched_rt.values()),
            "redteam_unmatched_in_window": sum(
                c for k, c in redteam.items() if any(a <= k[0] <= b for a, b in ranges) and k not in matched_rt
            ),
            "positives_dropped_by_filters": filtered_pos,
            "negatives_sampled_before_cap": neg_sampled,
        },
    }
    write_json(out_dir / "manifest.json", manifest)
    return manifest


def _attach_context(data_dir: Path, records: list[dict], window: int, sources: list[str]) -> None:
    """Count proc/flows/dns events on the same computers within +-window seconds (streaming, one pass each)."""
    comp_field = {"proc": ["computer"], "flows": ["src_computer", "dst_computer"], "dns": ["src_computer"]}
    by_comp: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for i, r in enumerate(records):
        f = r["event"]
        for c in {f["src_computer"], f["dst_computer"]}:
            by_comp[c].append((r["time"], i))
        r["event"]["context"] = {s: 0 for s in sources}
    for v in by_comp.values():
        v.sort()
    times = {c: [t for t, _ in v] for c, v in by_comp.items()}
    if not records:
        return
    lo, hi = records[0]["time"] - window, records[-1]["time"] + window
    for s in sources:
        p = find_source(data_dir, s)
        if p is None:
            continue
        for row in iter_rows(p, s, max(1, lo), hi):
            hit: set[int] = set()
            for fld in comp_field[s]:
                c = row.fields.get(fld)
                if c in by_comp:
                    ts = times[c]
                    j = bisect.bisect_left(ts, row.time - window)
                    while j < len(ts) and ts[j] <= row.time + window:
                        hit.add(by_comp[c][j][1])
                        j += 1
            for i in hit:
                records[i]["event"]["context"][s] += 1


def load_eval(path: str | Path) -> list[dict[str, Any]]:
    import json

    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
