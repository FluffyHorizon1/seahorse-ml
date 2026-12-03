"""Synthetic v3f fixtures (NO real data): prepared-row keys, train rows, and test_eval.jsonl-shaped predictions.

All ids/keys are sha256 of 'synthetic|...' strings. Predictions match Tech Lead's native format:
{id, gold, pred, raw, latency, source, record_type, lanl_redteam, injection}, with gold/pred objects
{verdict, severity, confidence, attack_techniques, summary, evidence, next_steps}. redteam_key lives
only on prepared keys (meta.redteam_key, meta.key_scheme=lanl-cyber1-v1).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SRC_LANL = "lanl-cyber1"
SRC_SPL = "winsec-splunk-attack-data"
SRC_CIC = "cic-synthetic"
KEY_SCHEME = "lanl-cyber1-v1"


def _h(*p: Any) -> str:
    return hashlib.sha256(("synthetic|" + "|".join(map(str, p))).encode()).hexdigest()


def _triage(
    verdict: str, *, techniques: list[str] | None = None, confidence: float = 0.9, severity: str | None = None
) -> dict[str, Any]:
    if severity is None:
        severity = "high" if verdict == "malicious" else "medium" if verdict == "suspicious" else "low"
    if techniques is None:
        techniques = ["T1078"] if verdict == "malicious" else (["T1021"] if verdict == "suspicious" else [])
    return {
        "verdict": verdict,
        "severity": severity,
        "confidence": confidence,
        "attack_techniques": list(techniques),
        "summary": "",
        "evidence": [],
        "next_steps": [],
    }


def make_v3f_fixture(out: str | Path, *, n_red: int = 10, n_unrenderable: int = 2) -> dict[str, Path]:
    """Writes keys.jsonl (prepared rows), train.jsonl, pred_oracle.jsonl (native test_eval shape), definition."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    red_keys = [_h("redteam", i) for i in range(n_red)]
    unr = red_keys[:n_unrenderable]
    ren = red_keys[n_unrenderable:]
    keys: list[dict[str, Any]] = []

    def _prep(
        kind: str, i: int, verdict: str, source: str, rtype: str, red: str | None = None, split: str = "test"
    ) -> dict[str, Any]:
        aid = _h(kind, i)
        meta: dict[str, Any] = {"source": source, "key_scheme": KEY_SCHEME}
        if red:
            meta["redteam_key"] = red
        return {"id": aid, "split": split, "verdict": verdict, "alert": {"id": aid, "source": rtype}, "meta": meta}

    for i, rk in enumerate(ren):
        keys.append(_prep("lanl-red", i, "malicious", SRC_LANL, "auth", rk))
    for i in range(40):
        keys.append(_prep("lanl-ben", i, "benign", SRC_LANL, "auth"))
    for i in range(12):
        keys.append(_prep("spl-auth", i, "malicious" if i % 3 == 0 else "benign", SRC_SPL, "auth"))
    for i in range(20):
        keys.append(_prep("ep", i, ["malicious", "benign", "benign", "suspicious"][i % 4], SRC_CIC, "endpoint"))
    for i in range(16):
        keys.append(_prep("nf", i, "malicious" if i % 2 else "benign", SRC_CIC, "netflow"))

    train: list[dict[str, Any]] = []
    for i in range(60):
        train.append(
            _prep("tr-auth", i, "malicious" if i % 5 == 0 else "benign", SRC_LANL if i % 2 else SRC_SPL, "auth", split="train")
        )
    for i in range(40):
        train.append(
            _prep("tr-ep", i, ["malicious", "malicious", "benign", "suspicious"][i % 4], SRC_CIC, "endpoint", split="train")
        )
    for i in range(30):
        train.append(_prep("tr-nf", i, "malicious" if i % 3 else "benign", SRC_CIC, "netflow", split="train"))

    preds = []
    inj_ids = set()
    for n, k in enumerate(keys):
        lab = k["verdict"]
        is_red = bool(k["meta"].get("redteam_key"))
        injection = k["alert"]["source"] == "endpoint" and n % 10 == 0
        if injection:
            inj_ids.add(k["id"])
        preds.append(
            {
                "id": k["id"],
                "gold": _triage(lab),
                "pred": _triage(lab, confidence=0.92 if is_red else 0.88),
                "raw": "",
                "latency": 1.0 + 0.05 * n,
                "source": k["meta"]["source"],
                "record_type": k["alert"]["source"],
                "lanl_redteam": is_red,
                "injection": injection,
            }
        )

    (out / "keys.jsonl").write_text("".join(json.dumps(k) + "\n" for k in keys), encoding="utf-8")
    (out / "train.jsonl").write_text("".join(json.dumps(k) + "\n" for k in train), encoding="utf-8")
    (out / "pred_oracle.jsonl").write_text("".join(json.dumps(p) + "\n" for p in preds), encoding="utf-8")
    (out / "post_cut_keys.txt").write_text("\n".join(sorted(red_keys)) + "\n", encoding="utf-8")
    d = {
        "name": "synthetic-heldout",
        "post_cut_keys_file": "post_cut_keys.txt",
        "post_cut_expected": n_red,
        "renderable_expected": n_red - n_unrenderable,
        "footnote": f"excluded {n_unrenderable} unrenderable (source join gap)",
        "key_scheme": KEY_SCHEME,
        "unrenderable": [
            {
                "redteam_line": f"synthetic line {i}",
                "t": 1,
                "user": "U1@DOM1",
                "src_computer": "C1",
                "dst_computer": "C2",
                "reason": "lanl_red_unmatched",
                "key": k,
            }
            for i, k in enumerate(unr)
        ],
    }
    (out / "heldout_def.json").write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    return {
        "dir": out,
        "keys": out / "keys.jsonl",
        "train": out / "train.jsonl",
        "pred": out / "pred_oracle.jsonl",
        "heldout": out / "heldout_def.json",
    }
