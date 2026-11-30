"""Score PILOT raw outputs with the harness. usage: score_pilot.py RAW_PRED_JSONL STAGES OUT_NAME"""

from __future__ import annotations

import json
import os
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from triton_eval import guardrails
from triton_eval.adapters import FilePredictionsAdapter, Prediction
from triton_eval.attack import AttackCatalog, set_match_report, validity_report
from triton_eval.metrics import bootstrap, classification_report, headline, score_report, to_binary
from triton_eval.util import sha256_file, write_json

from triton_triage.schema import validate
from triton_triage.triage import parse_json

raw_p, stages, name = Path(sys.argv[1]), set(sys.argv[2].split(",")), sys.argv[3]
out = ROOT / "results" / name
(out / "predictions").mkdir(parents=True, exist_ok=True)
bundle = ROOT / "pilot" / "bundle"
manifest = json.loads((bundle / "manifest.json").read_text())
recs = [json.loads(l) for l in (bundle / "eval.jsonl").read_text().splitlines() if l.strip()]
recs = [r for r in recs if r["stage"] in stages or (r["stage"] == "smoke" and "stage1" in stages)]

# raw runner output -> harness Prediction dicts (same parse/validate path as TritonEndpointAdapter)
preds, lat = [], []
for l in raw_p.read_text(encoding="utf-8").splitlines():
    d = json.loads(l)
    aid = d["alert_id"]
    lat.append(d["latency_s"])
    if d.get("content") is None:
        preds.append(Prediction(aid, None, [], ok=False, error=d.get("http_error"), latency_s=d["latency_s"]))
        continue
    try:
        o = parse_json(d["content"])
    except ValueError:
        preds.append(Prediction(aid, None, [], ok=False, error="not JSON", latency_s=d["latency_s"]))
        continue
    errs = validate(o)
    ids = list(o.get("attack_techniques", [])) if isinstance(o, dict) else []
    if errs:
        preds.append(Prediction(aid, None, ids, ok=False, error="; ".join(errs)[:300], latency_s=d["latency_s"]))
        continue
    preds.append(
        Prediction(
            aid,
            o["verdict"],
            ids,
            latency_s=d["latency_s"],
            confidence=o.get("confidence"),
            severity=o.get("severity"),
            evidence=list(o.get("evidence", [])),
            next_steps=list(o.get("next_steps", [])),
        )
    )
pf = out / "predictions" / "baseline.jsonl"
pf.write_text("".join(json.dumps(p.to_dict()) + "\n" for p in preds))
have = {p.alert_id for p in preds}
recs = [r for r in recs if r["alert"]["id"] in have]  # score only completed alerts (partial runs)
ad = FilePredictionsAdapter("baseline", pf)
ps = ad.predict_all(recs)
classes = ["malicious", "suspicious", "benign"]
head = ["malicious", "benign"]
pos = ["malicious", "suspicious"]
y = [r["label"] for r in recs]
cat = AttackCatalog.from_json(ROOT / "data/attack/attack_catalog.json")


def view(labels):
    mc = classification_report(y, labels, classes)
    return {
        "headline": headline(mc, head),
        "multiclass": mc,
        "binary": classification_report(to_binary(y, pos, classes), to_binary(labels, pos, classes), ["escalate", "benign"]),
    }


raw_l = [p.label for p in ps]
sp = guardrails.apply_shipped(recs, ps)
ship_l = [s.label for s in sp]
q = sorted(lat)
pct = lambda f: q[min(len(q) - 1, int(round(f * (len(q) - 1))))] if q else None
res = {
    "label": manifest["label"],
    "status": "not-final",
    "stages": sorted(stages),
    "n": len(recs),
    "counts": dict(Counter(y)),
    "model": manifest["model"],
    "endpoint": os.environ.get("TRITON_PILOT_ENDPOINT", "cpu-instance"),
    "raw": view(raw_l),
    "shipped": {
        **view(ship_l),
        "guardrails_fired": dict(Counter(g for s in sp for g in s.guardrails)),
        "labels_changed": sum(s.label != s.raw_label for s in sp),
    },
    "bootstrap_raw": bootstrap(y, {"baseline": raw_l}, classes, 1000, 20261129, 0.05, headline_classes=head),
    "bootstrap_shipped": bootstrap(y, {"baseline": ship_l}, classes, 1000, 20261129, 0.05, headline_classes=head),
    "scores": score_report([t in pos for t in y], [p.escalate_score for p in ps]),
    "invalid_output_rate": round(sum(not p.ok for p in ps) / len(ps), 4) if ps else None,
    "errors": dict(Counter((p.error or "")[:80] for p in ps if not p.ok)),
    "predicted_verdicts": dict(Counter(raw_l)),
    "attack_validity_raw": validity_report([p.techniques for p in ps], cat),
    "attack_set_match_weak": {
        "kind": "weak",
        **set_match_report([p.techniques for p in ps], [r.get("weak_techniques") for r in recs]),
    },
    "latency_s": {"n": len(q), "p50": pct(0.5), "p95": pct(0.95), "mean": round(statistics.mean(q), 2) if q else None},
    "inputs": {
        "eval_sha256": manifest["eval_sha256"],
        "requests_sha256": manifest["requests_sha256"],
        "raw_predictions_sha256": sha256_file(raw_p),
        "manifest": "pilot/bundle/manifest.json",
    },
    "notes": manifest["notes"],
}
write_json(out / "metrics.json", res)
(out / "manifest.json").write_text((bundle / "manifest.json").read_text())
h, b = res["raw"]["headline"], res["bootstrap_raw"].get("systems", {}).get("baseline", {})
print(
    json.dumps(
        {
            "n": res["n"],
            "headline_raw": h,
            "ci_raw": b.get("headline_macro_f1"),
            "headline_shipped": res["shipped"]["headline"],
            "ci_shipped": res["bootstrap_shipped"].get("systems", {}).get("baseline", {}).get("headline_macro_f1"),
            "binary_raw_macro": res["raw"]["binary"]["macro"],
            "binary_per": res["raw"]["binary"]["per_class"],
            "per_class": {
                c: {k: v[k] for k in ("precision", "recall", "f1", "support")}
                for c, v in res["raw"]["multiclass"]["per_class"].items()
            },
            "cm": res["raw"]["multiclass"]["confusion_matrix"]["matrix"],
            "invalid": res["invalid_output_rate"],
            "verdicts": res["predicted_verdicts"],
            "validity": res["attack_validity_raw"]["valid_share"],
            "n_ids": res["attack_validity_raw"]["n_predicted_ids"],
            "top_invalid": res["attack_validity_raw"]["top_invalid"][:3],
            "weak_exact": res["attack_set_match_weak"]["exact_id"],
            "lat": res["latency_s"],
            "scores": res["scores"],
            "shipped_changed": res["shipped"]["labels_changed"],
            "fired": res["shipped"]["guardrails_fired"],
        },
        indent=1,
    )
)
