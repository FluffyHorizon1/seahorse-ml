"""Publish synthgen artifacts: records JSONL, lanl-cyber1-v1 key list, manifest, DO_NOT_TRAIN notice, gold sheet rows.

The key list + namespace are what Tech Lead's v3+ prep excludes (hard-fail). Paths are reported to Tech Lead.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from triton_eval.gold import SHEET_FIELDS
from triton_eval.util import sha256_text, write_json

from .generator import ENTITY_NAMESPACE, GENERATOR_VERSION, SynthConfig, generate, generator_code_sha256

DO_NOT_TRAIN = """DO NOT TRAIN ON THIS DATA
=========================
These synthetic attack events exist ONLY to evaluate the Triton detection fine-tune. They, their entity names
(namespace {ns}) and the generator code must NEVER enter any training set (v3 or later).

How to exclude in prep:
- Drop every event whose lanl-cyber1-v1 key is listed in synth_keys.txt (sha256 of the list: {ksha}).
- Drop every row whose user or computer matches the reserved regex: {rx}
- Exclude everything under /workspace/triton-eval/ (eval harness tree).

Generator: triton-synthgen {ver} (code sha256 {csha}).
Owner: Triton QA. Contact before any dataset build that could touch this namespace.
"""


def publish(out_dir: str | Path, cfg: SynthConfig | None = None) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    g = generate(cfg or SynthConfig())
    recs = g["records"]
    (out / "synth_records.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in recs), encoding="utf-8"
    )
    keys = sorted(r["event_key"] for r in recs)
    ktext = "".join(k + "\n" for k in keys)
    (out / "synth_keys.txt").write_text(ktext, encoding="utf-8")
    ksha = sha256_text(ktext)
    (out / "DO_NOT_TRAIN.txt").write_text(
        DO_NOT_TRAIN.format(
            ns=ENTITY_NAMESPACE,
            ksha=ksha,
            rx=ENTITY_NAMESPACE["reserved_regex"],
            ver=GENERATOR_VERSION,
            csha=generator_code_sha256(),
        ),
        encoding="utf-8",
    )
    manifest = {
        "generator": g["generator"],
        "version": g["version"],
        "code_sha256": g["code_sha256"],
        "seed": g["seed"],
        "config": g["config"],
        "entity_namespace": ENTITY_NAMESPACE,
        "scenarios": g["scenarios"],
        "n_records": len(recs),
        "keys_file": "synth_keys.txt",
        "keys_sha256": ksha,
        "records_file": "synth_records.jsonl",
        "do_not_train": "DO_NOT_TRAIN.txt",
        "feature_profile": g["config"]["feature_profile"],
        "note": "Synthetic malicious events for the primary gold eval set. NEVER for training.",
    }
    write_json(out / "manifest.json", manifest)
    # Pre-filled gold sheet rows for the synthetic attacks (labelled from scenario ground truth by Triton QA).
    rows = [
        {
            "event_key": r["event_key"],
            "alert_id": "FT" + r["event_key"][:5].upper(),
            "time": r["time"],
            "raw_line": r["raw_line"],
            "eval_label": r["label"],
            "label_class": r["label"],
            "technique_ids": r["gold_techniques"],
            "rationale": f"[{r['scenario']}] {r['rationale']}",
            "labeller": "Triton QA",
            "date": "2026-11-29",
            "severity": r["severity"],
        }
        for r in recs
    ]
    (out / "gold_synth_rows.jsonl").write_text(
        "".join(
            json.dumps({k: row.get(k) for k in SHEET_FIELDS + ["severity"]}, sort_keys=True, ensure_ascii=False) + "\n"
            for row in rows
        ),
        encoding="utf-8",
    )
    return manifest
