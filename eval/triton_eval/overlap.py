"""Train/eval exclusion check against the Triton Tech Lead training-data manifest.

Accepted training manifest (JSON; proposed format "triton-train-manifest/v1", lenient on aliases):

{
  "manifest_schema": "triton-train-manifest/v1",
  "dataset": "lanl-cyber1",
  "key_scheme": "lanl-cyber1-v1",            # optional; required if event keys are given
  "seed": 42,
  "sources": {"auth": {"file": "auth.txt.gz", "sha256": "..."}, ...},
  "splits": {
    "train": {"time_ranges": [[1, 3000000]], "row_counts": {"malicious": 10, "benign": 90},
              "event_keys_file": "train_keys.txt",      # optional, one key per line (relative to manifest)
              "raw_line_sha256_file": "train_raw.txt"}, # optional, sha256("lanl-cyber1|auth|<line>")
    "val":   {"time_ranges": [[3000001, 3200000]]}
  },
  "label_classes": ["malicious", "suspicious", "benign"],
  "target_schema": "triage-v1",
  "attack_version": "20.1",
  "input_format": {"name": "seahorse_alert_v1", "params": {}, "context_window_s": 0}   # see render.py; the primary
}                                                                                     # eval must use exactly this

Every split in the training manifest (train, val, test, anything) is off-limits for evaluation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .lanl import DATASET_ID, KEY_SCHEME


class OverlapError(AssertionError):
    pass


_RANGE_KEYS = ("time_ranges", "time_windows", "windows")


@dataclass
class TrainManifest:
    path: Path | None
    raw: dict[str, Any]
    ranges: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    event_keys: set[str] = field(default_factory=set)
    raw_line_hashes: set[str] = field(default_factory=set)

    @property
    def all_ranges(self) -> list[tuple[str, int, int]]:
        return [(s, a, b) for s, rs in self.ranges.items() for a, b in rs]


def _read_lines(base: Path | None, ref: str) -> set[str]:
    p = Path(ref)
    if not p.is_absolute() and base is not None:
        p = base / p
    return {ln.strip() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()}


def load_train_manifest(path_or_obj: str | Path | dict) -> TrainManifest:
    if isinstance(path_or_obj, dict):
        raw, base, path = path_or_obj, None, None
    else:
        path = Path(path_or_obj)
        raw, base = json.loads(path.read_text(encoding="utf-8")), path.parent
    splits = raw.get("splits")
    if not splits:  # flat form: a single split described at top level
        splits = {"train": raw}
    tm = TrainManifest(path, raw)
    for name, sp in splits.items():
        rs = next((sp[k] for k in _RANGE_KEYS if k in sp), None)
        if rs is None:
            raise ValueError(f"training manifest split {name!r} has no time_ranges")
        tm.ranges[name] = [(int(a), int(b)) for a, b in rs]
        tm.event_keys |= set(sp.get("event_keys", []))
        if sp.get("event_keys_file"):
            tm.event_keys |= _read_lines(base, sp["event_keys_file"])
        tm.raw_line_hashes |= set(sp.get("raw_line_sha256", []))
        if sp.get("raw_line_sha256_file"):
            tm.raw_line_hashes |= _read_lines(base, sp["raw_line_sha256_file"])
    if tm.event_keys and raw.get("key_scheme", KEY_SCHEME) != KEY_SCHEME:
        raise ValueError(f"training key_scheme {raw.get('key_scheme')!r} != {KEY_SCHEME!r}; keys are not comparable")
    return tm


def _intersects(a: int, b: int, c: int, d: int, guard: int) -> bool:
    return a <= d + guard and c <= b + guard


def check_window(eval_ranges: list[list[int]], train: TrainManifest, guard_s: int = 0) -> list[str]:
    """Problems with a proposed eval window, before any data is read."""
    errs = []
    for ea, eb in eval_ranges:
        for name, ta, tb in train.all_ranges:
            if _intersects(int(ea), int(eb), ta, tb, guard_s):
                errs.append(f"eval window [{ea},{eb}] overlaps training split {name!r} [{ta},{tb}] (guard {guard_s}s)")
    return errs


def check_overlap(
    eval_manifest: dict[str, Any],
    eval_records: list[dict[str, Any]],
    train: TrainManifest,
    guard_s: int = 0,
    expected_classes: list[str] | None = None,
    attack_version: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    if train.raw.get("dataset", DATASET_ID) != eval_manifest.get("dataset"):
        errors.append(f"dataset mismatch: train {train.raw.get('dataset')!r} vs eval {eval_manifest.get('dataset')!r}")
    errors += check_window(eval_manifest["split"]["time_ranges"], train, guard_s)

    in_window = []
    for r in eval_records:
        for name, ta, tb in train.all_ranges:
            if ta - guard_s <= r["time"] <= tb + guard_s:
                in_window.append((r["event_key"], name))
                break
    if in_window:
        errors.append(f"{len(in_window)} eval events fall inside training time windows")
    key_hits = sorted({r["event_key"] for r in eval_records} & train.event_keys)
    if key_hits:
        errors.append(f"{len(key_hits)} eval event keys also appear in the training set")
    raw_hits = sorted({r["raw_line_sha256"] for r in eval_records} & train.raw_line_hashes)
    if raw_hits:
        errors.append(f"{len(raw_hits)} eval raw-line hashes also appear in the training set")

    tsrc = train.raw.get("sources", {})
    for s, info in eval_manifest.get("sources", {}).items():
        t = tsrc.get(s)
        if t is None:
            warnings.append(f"training manifest has no hash for source {s!r}")
        elif t.get("sha256") and t["sha256"] != info["sha256"]:
            errors.append(f"source {s!r} hash differs from training ({t['sha256'][:12]} vs {info['sha256'][:12]})")
    tc = train.raw.get("label_classes")
    if expected_classes and tc and list(tc) != list(expected_classes):
        warnings.append(f"label classes differ: train {tc} vs eval {expected_classes}")
    tv = train.raw.get("attack_version")
    if attack_version and tv and str(tv) != str(attack_version):
        warnings.append(f"ATT&CK version differs: train {tv} vs eval catalog {attack_version}")
    if not train.event_keys and not train.raw_line_hashes:
        warnings.append("training manifest lists no event keys; overlap checked by time window only")
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "guard_s": guard_s,
        "training_manifest": str(train.path) if train.path else None,
        "training_seed": train.raw.get("seed"),
        "training_ranges": {k: [list(x) for x in v] for k, v in train.ranges.items()},
        "n_eval": len(eval_records),
        "n_train_keys": len(train.event_keys),
        "n_train_raw_hashes": len(train.raw_line_hashes),
        "key_overlap": len(key_hits),
        "raw_line_overlap": len(raw_hits),
        "time_window_overlap_events": len(in_window),
    }


def assert_no_overlap(report: dict[str, Any]) -> None:
    if not report["ok"]:
        raise OverlapError("train/eval overlap: " + "; ".join(report["errors"]))
