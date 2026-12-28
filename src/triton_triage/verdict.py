"""Build and check a triton-verdict/1.0.0 document.

The verdict is advisory. Triton never executes ``recommended_action``.
Runtime checks use the standard library so the installed package does not
need jsonschema. The JSON Schema file lives in ``contracts/schemas/``.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any

from . import __version__

SCHEMA_VERSION = "triton-verdict/1.0.0"
LABELS = frozenset({"malicious", "suspicious", "benign"})
SEVERITIES = frozenset({"low", "medium", "high", "critical"})
HOLD_ACTION = "Hold for analyst review. Triton does not act on this alert."
_ID_TOKEN = re.compile(r"^(?![0-9]+$)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/-]{0,79}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
_TID = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
_GUARD = re.compile(r"^[a-z][a-z0-9_]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_REQUIRED = (
    "schema_version",
    "alert_id",
    "ok",
    "label",
    "confidence",
    "explanation",
    "recommended_action",
    "model",
    "model_version",
    "severity",
    "attack_techniques",
    "needs_human",
    "advisory",
    "errors",
    "guardrails",
    "idempotency_key",
    "triaged_at",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def idempotency_key(alert_id: Any, alert: dict[str, Any], model: str, model_version: str) -> str:
    material = "|".join(
        [
            "" if alert_id is None else str(alert_id),
            hashlib.sha256(canonical_json(alert).encode("utf-8")).hexdigest(),
            model,
            model_version,
            SCHEMA_VERSION,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _finite(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number < 0 or number > 1:
        return None
    return number


def _safe_alert_id(value: Any) -> int | str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int) and 1 <= value <= 9223372036854775807:
        return value
    if isinstance(value, str) and _ID_TOKEN.fullmatch(value):
        return value
    return None


def _techniques(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    kept: list[str] = []
    for item in raw:
        if isinstance(item, str) and _TID.fullmatch(item) and item not in kept:
            kept.append(item)
        if len(kept) == 5:
            break
    return kept


def _guardrails(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    kept: list[str] = []
    for item in raw:
        if isinstance(item, str) and _GUARD.fullmatch(item) and item not in kept and len(item) <= 64:
            kept.append(item)
        if len(kept) == 16:
            break
    return kept


def _errors(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return ["triage failed"]
    kept: list[str] = []
    for item in raw:
        text = str(item).strip() or "triage failed"
        kept.append(_clip(text, 200))
        if len(kept) == 16:
            break
    return kept or ["triage failed"]


def recommended_action(label: str | None, next_steps: Any, *, needs_human: bool, ok: bool) -> str:
    """Advisory text only. The caller must not execute this string."""
    if not ok or needs_human or label != "benign":
        prefix = "Advisory only. "
        if isinstance(next_steps, list):
            steps = [item.strip() for item in next_steps if isinstance(item, str) and item.strip()]
            if steps:
                return _clip(prefix + steps[0], 500)
        return HOLD_ACTION
    return "Advisory only. No response action. An analyst may close the alert if they agree it is benign."


def build_verdict(
    *,
    alert_id: Any,
    triage_body: dict[str, Any],
    model: str,
    model_version: str = __version__,
    alert: dict[str, Any] | None = None,
    triaged_at: str | None = None,
) -> dict[str, Any]:
    """Map a library triage dict onto triton-verdict/1.0.0."""
    ok = bool(triage_body.get("ok"))
    result = triage_body.get("result") if ok else None
    needs_human = True if not ok else bool(triage_body.get("needs_human", True))
    label = None
    severity = None
    confidence = None
    explanation = "Triage did not return a verdict."
    techniques: list[str] = []
    next_steps: Any = []
    if isinstance(result, dict):
        raw_label = result.get("verdict")
        raw_severity = result.get("severity")
        confidence = _finite(result.get("confidence"))
        summary = result.get("summary")
        if raw_label in LABELS and raw_severity in SEVERITIES and confidence is not None and isinstance(summary, str) and summary:
            label = raw_label
            severity = raw_severity
            explanation = _clip(summary, 600)
            techniques = _techniques(result.get("attack_techniques"))
            next_steps = result.get("next_steps")
        else:
            ok = False
            needs_human = True
            confidence = None
    if not ok:
        label = None
        severity = None
        techniques = []
        errors = _errors(triage_body.get("errors"))
        explanation = _clip(errors[0], 600)
    else:
        errors = []
        if confidence is not None and confidence < 0.8:
            needs_human = True
        if label != "benign":
            needs_human = True
    model_name = model if isinstance(model, str) and _MODEL.fullmatch(model) else "triton-triage"
    version = model_version if isinstance(model_version, str) and _VERSION.fullmatch(model_version) else __version__
    source = alert if isinstance(alert, dict) else {"id": alert_id}
    document = {
        "schema_version": SCHEMA_VERSION,
        "alert_id": _safe_alert_id(alert_id),
        "ok": ok,
        "label": label,
        "confidence": confidence,
        "explanation": explanation,
        "recommended_action": recommended_action(label, next_steps, needs_human=needs_human, ok=ok),
        "model": model_name,
        "model_version": version,
        "severity": severity,
        "attack_techniques": techniques,
        "needs_human": needs_human,
        "advisory": True,
        "errors": errors,
        "guardrails": _guardrails(triage_body.get("guardrails")),
        "idempotency_key": idempotency_key(_safe_alert_id(alert_id), source, model_name, version),
        "triaged_at": triaged_at or utc_now(),
    }
    return document


def validate_verdict(document: Any) -> list[str]:
    """Return human-readable errors. An empty list means the document conforms."""
    if not isinstance(document, dict):
        return ["$: expected object"]
    errors: list[str] = []
    extra = [key for key in document if key not in _REQUIRED]
    if extra:
        errors.append(f"$: unexpected key {extra[0]!r}")
    for key in _REQUIRED:
        if key not in document:
            errors.append(f"$: missing required key {key!r}")
    if errors:
        return errors
    if document["schema_version"] != SCHEMA_VERSION:
        errors.append("$.schema_version: rejected contract version")
    alert_id = document["alert_id"]
    if alert_id is not None and _safe_alert_id(alert_id) is None:
        errors.append("$.alert_id: expected a positive integer, a token string, or null")
    if not isinstance(document["ok"], bool):
        errors.append("$.ok: expected boolean")
    if document["label"] is not None and document["label"] not in LABELS:
        errors.append("$.label: not a known label")
    confidence = document["confidence"]
    if confidence is not None and _finite(confidence) is None:
        errors.append("$.confidence: expected a finite number from 0 to 1 or null")
    if not isinstance(document["explanation"], str) or not document["explanation"] or len(document["explanation"]) > 600:
        errors.append("$.explanation: expected a string of 1 to 600 characters")
    action = document["recommended_action"]
    if not isinstance(action, str) or not action or len(action) > 500:
        errors.append("$.recommended_action: expected a string of 1 to 500 characters")
    if not isinstance(document["model"], str) or _MODEL.fullmatch(document["model"]) is None:
        errors.append("$.model: expected a model name")
    if not isinstance(document["model_version"], str) or _VERSION.fullmatch(document["model_version"]) is None:
        errors.append("$.model_version: expected a version token")
    if document["severity"] is not None and document["severity"] not in SEVERITIES:
        errors.append("$.severity: not a known severity")
    techniques = document["attack_techniques"]
    if (
        not isinstance(techniques, list)
        or len(techniques) > 5
        or any(not isinstance(item, str) or _TID.fullmatch(item) is None for item in techniques)
    ):
        errors.append("$.attack_techniques: expected at most 5 ATT&CK IDs")
    if not isinstance(document["needs_human"], bool):
        errors.append("$.needs_human: expected boolean")
    if document["advisory"] is not True:
        errors.append("$.advisory: must be true")
    if not isinstance(document["errors"], list) or len(document["errors"]) > 16:
        errors.append("$.errors: expected a list of at most 16 strings")
    elif any(not isinstance(item, str) or len(item) > 200 for item in document["errors"]):
        errors.append("$.errors: each item must be a string of at most 200 characters")
    guards = document["guardrails"]
    if (
        not isinstance(guards, list)
        or len(guards) > 16
        or any(not isinstance(item, str) or _GUARD.fullmatch(item) is None for item in guards)
    ):
        errors.append("$.guardrails: expected guardrail names")
    if not isinstance(document["idempotency_key"], str) or _HEX64.fullmatch(document["idempotency_key"]) is None:
        errors.append("$.idempotency_key: expected 64 lowercase hex characters")
    if not isinstance(document["triaged_at"], str) or _RFC3339.fullmatch(document["triaged_at"]) is None:
        errors.append("$.triaged_at: expected an RFC 3339 timestamp")
    if document.get("ok") is True:
        if document.get("label") not in LABELS:
            errors.append("$.label: an ok verdict needs a label")
        if _finite(document.get("confidence")) is None:
            errors.append("$.confidence: an ok verdict needs a score")
        if document.get("severity") not in SEVERITIES:
            errors.append("$.severity: an ok verdict needs a severity")
        if document.get("errors"):
            errors.append("$.errors: an ok verdict has an empty error list")
    if document.get("ok") is False:
        if document.get("label") is not None or document.get("severity") is not None:
            errors.append("$: a failed verdict has a null label and a null severity")
        if document.get("needs_human") is not True:
            errors.append("$.needs_human: a failed verdict needs a human")
        if document.get("attack_techniques"):
            errors.append("$.attack_techniques: a failed verdict stores no techniques")
    if document.get("needs_human") is False:
        if document.get("ok") is not True or document.get("label") != "benign":
            errors.append("$.needs_human: only a confident benign verdict may clear review")
        score = _finite(document.get("confidence"))
        if score is None or score < 0.8:
            errors.append("$.confidence: clearing review needs confidence of at least 0.8")
        if document.get("guardrails"):
            errors.append("$.guardrails: a guardrail keeps the verdict in review")
    return errors
