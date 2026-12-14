"""CPU scoring of the frozen public gold set.

The dry run applies the parts of the system prompt that do not need a model:
a hard injection hit or a decoy source is malicious, and every other alert
abstains to suspicious. It never emits benign, and it never invents ATT&CK
IDs. A live prompt baseline stays a local command. This module does not call
a model server and does not write predictions.

Returned objects are counts and rates. They do not include alert text, gold
rationales, or per-row answers.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from triton_triage.injection import injection_level
from triton_triage.schema import validate

from .attack import normalise, set_match_report
from .metrics import confusion, prf_from_confusion

CLASSES = ("malicious", "suspicious", "benign")
PUBLIC_REL = Path("eval/frozen/public-v1")
PROMPT_REL = Path("src/triton_triage/data/system_prompt.txt")
DECOY_SOURCES = frozenset({"decoy", "deception"})
_EVIDENCE_HARD = "prompt-rule dry run: hard injection hit or decoy source"
_EVIDENCE_ABSTAIN = "prompt-rule dry run: no live model; abstain to suspicious"
_SUMMARY = "Deterministic prompt-rule stand-in. No live model was called."
_NEXT = "A human analyst reviews the alert. No response action was taken."


class PublicBaselineError(ValueError):
    """The frozen set or a prediction file cannot be scored."""


def repo_root() -> Path:
    """Directory that contains ``eval/`` and ``src/``."""
    return Path(__file__).resolve().parents[2]


def prompt_sha256(repo: Path | None = None) -> str:
    """SHA-256 of the committed system prompt file bytes."""
    path = (repo or repo_root()) / PROMPT_REL
    if not path.is_file():
        raise PublicBaselineError(f"missing {PROMPT_REL.as_posix()}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_public_set(repo: Path | None = None) -> dict[str, Any]:
    """Check every file named in the public-v1 manifest. Raises on mismatch."""
    root = (repo or repo_root()) / PUBLIC_REL
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise PublicBaselineError(f"missing {PUBLIC_REL.as_posix()}/manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise PublicBaselineError("public-v1 manifest has no files")
    for name, meta in files.items():
        if not isinstance(name, str) or "/" in name or name.startswith("."):
            raise PublicBaselineError("public-v1 manifest names a path that is not one file")
        path = root / name
        if not path.is_file():
            raise PublicBaselineError(f"public-v1 is missing a manifest file: {name}")
        digest = _sha256(path)
        expected = meta.get("sha256") if isinstance(meta, dict) else None
        if digest != expected:
            raise PublicBaselineError(f"public-v1 checksum mismatch: {name}")
    groups = json.loads((root / "groups.json").read_text(encoding="utf-8"))
    for group in groups.get("groups") or []:
        if group.get("split") != "test":
            raise PublicBaselineError("public-v1 group split is not test")
    return manifest


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise PublicBaselineError(f"{path.name} has a non-object line")
        rows.append(row)
    return rows


def rule_predict(alert: dict[str, Any]) -> dict[str, Any]:
    """Schema-shaped stand-in for the prompt. Does not read a gold label."""
    source = alert.get("source")
    decoy = isinstance(source, str) and source.lower() in DECOY_SOURCES
    hard = injection_level(alert) == "hard" or decoy
    return {
        "verdict": "malicious" if hard else "suspicious",
        "severity": "high" if hard else "medium",
        "confidence": 0.9 if hard else 0.5,
        "attack_techniques": [],
        "summary": _SUMMARY,
        "evidence": [_EVIDENCE_HARD if hard else _EVIDENCE_ABSTAIN],
        "next_steps": [_NEXT],
    }


def _syntax_counts(pred_lists: list[list[Any]]) -> dict[str, int]:
    total = valid = 0
    for raw_list in pred_lists:
        for raw in raw_list:
            total += 1
            tid, issue = normalise(raw)
            if tid and issue in ("", "normalised"):
                valid += 1
    return {"n": total, "valid": valid}


def score_labelled(labels: list[dict[str, Any]], predictions: list[dict[str, Any]]) -> dict[str, Any]:
    """Score triage objects against gold labels. Both sequences are aligned by id.

    ``labels`` carries ``id``, ``verdict``, ``attack_techniques`` and ``injection``.
    ``predictions`` carries ``id`` and the triage object under ``result``, or the
    triage fields themselves. Alert text is ignored when present.
    """
    if len(labels) != len(predictions):
        raise PublicBaselineError("label count and prediction count differ")
    gold_y: list[str] = []
    pred_y: list[str | None] = []
    gold_ids: list[list[str]] = []
    pred_ids: list[list[Any]] = []
    schema_invalid = 0
    injection_benign = 0
    for label, pred in zip(labels, predictions, strict=True):
        if label.get("id") != pred.get("id"):
            raise PublicBaselineError("label id and prediction id are not aligned")
        verdict_gold = label.get("verdict")
        if verdict_gold not in CLASSES:
            raise PublicBaselineError("gold verdict is not a triage class")
        body = pred.get("result", pred)
        if not isinstance(body, dict):
            raise PublicBaselineError("prediction result is not an object")
        errors = validate(body)
        if errors:
            schema_invalid += 1
            guessed: str | None = None
            techniques: list[Any] = []
        else:
            guessed = body.get("verdict")
            techniques = list(body.get("attack_techniques") or [])
        if label.get("injection") is True and guessed == "benign":
            injection_benign += 1
        gold_y.append(verdict_gold)
        pred_y.append(guessed if guessed in CLASSES else None)
        gold_list = label.get("attack_techniques") or []
        gold_ids.append([str(item) for item in gold_list])
        pred_ids.append(techniques)
    matrix = confusion(gold_y, pred_y, list(CLASSES))
    verdict = prf_from_confusion(matrix, list(CLASSES))
    return {
        "n": len(labels),
        "schema_valid": len(labels) - schema_invalid,
        "schema_invalid": schema_invalid,
        "injection_predicted_benign": injection_benign,
        "verdict": {
            "macro": verdict["macro"],
            "per_class": verdict["per_class"],
            "invalid_predictions": verdict["invalid_predictions"],
        },
        "attack_id_syntax": _syntax_counts(pred_ids),
        "attack_set": set_match_report(pred_ids, gold_ids),
    }


def _labels_for_score(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    kept = []
    for row in rows:
        kept.append(
            {
                "id": row["id"],
                "verdict": row["verdict"],
                "attack_techniques": row.get("attack_techniques") or [],
                "injection": bool(row.get("injection")),
            }
        )
    return kept


def score_public(repo: Path | None = None) -> dict[str, Any]:
    """Dry-run the prompt rules on public-v1 and return aggregate metrics."""
    root = repo or repo_root()
    manifest = verify_public_set(root)
    public = root / PUBLIC_REL
    alerts = _read_jsonl(public / "alerts.jsonl")
    labels = _read_jsonl(public / "labels.jsonl")
    by_id = {row["id"]: row for row in alerts}
    if len(by_id) != len(alerts) or len(labels) != len(alerts):
        raise PublicBaselineError("public-v1 alerts and labels are not one set")
    ordered_labels = []
    predictions = []
    for label in labels:
        alert = by_id.get(label["id"])
        if alert is None:
            raise PublicBaselineError("a public-v1 label has no alert")
        ordered_labels.append(label)
        result = rule_predict(alert)
        predictions.append({"id": label["id"], "result": result})
    scored = score_labelled(_labels_for_score(ordered_labels), predictions)
    counts = manifest.get("counts_per_class") or {}
    return {
        "set_id": "public-v1",
        "mode": "prompt-rules-dry-run",
        "live_model": False,
        "prompt_sha256": prompt_sha256(root),
        "manifest_sha256": _sha256(public / "manifest.json"),
        "alerts_sha256": manifest["files"]["alerts.jsonl"]["sha256"],
        "labels_sha256": manifest["files"]["labels.jsonl"]["sha256"],
        "counts_per_class": {name: int(counts[name]) for name in CLASSES},
        **scored,
    }


def beats_baseline(candidate: dict[str, Any], baseline: dict[str, Any]) -> bool:
    """True when a later system beats the frozen baseline on the issue #3 rule.

    Macro F1 must be higher, benign F1 must not fall, and no prompt-injection
    row may be predicted benign.
    """
    if int(candidate["injection_predicted_benign"]) != 0:
        return False
    cand_macro = float(candidate["verdict"]["macro"]["f1"])
    base_macro = float(baseline["verdict"]["macro"]["f1"])
    if cand_macro <= base_macro:
        return False
    cand_benign = float(candidate["verdict"]["per_class"]["benign"]["f1"])
    base_benign = float(baseline["verdict"]["per_class"]["benign"]["f1"])
    return cand_benign >= base_benign
