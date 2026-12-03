"""Map a library TriageResult onto triage-result/1.0.0.

This is the contract projection used to show that Triton's triage output can be
stored. It is not the write-back dispatcher: it does not open a socket, and it
does not read a credential. The summary string is hashed and then dropped.
tenant_id is an argument (the credential's tenant), never a field of the model
object.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any

ABSTAIN_FLOOR = 0.5
LIBRARY_SCHEMA = "triage-v1"
DEFAULT_TENANT = "default"
STORED_VERSION = "triage-result/1.0.0"
REQUEST_VERSION = "triage-result-request/1.0.0"
_TID = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
_GUARD = re.compile(r"^[a-z][a-z0-9_]*$")


_RFC3339 = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[Tt](?P<time>\d{2}:\d{2}:\d{2})"
    r"(?P<frac>\.\d+)?(?P<tz>Z|z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)


def parse_rfc3339(value: str) -> datetime:
    """Parse an RFC 3339 date-time. Fractional seconds and Z or ±HH:MM are accepted."""
    if not isinstance(value, str):
        raise ProjectionError("timestamps must be RFC 3339")
    match = _RFC3339.fullmatch(value)
    if match is None:
        raise ProjectionError("timestamps must be RFC 3339")
    fraction = match.group("frac") or ""
    if fraction:
        digits = fraction[1:7]
        fraction = "." + digits.ljust(6, "0")
    tz = match.group("tz")
    if tz in ("Z", "z"):
        tz = "+00:00"
    text = f"{match.group('date')}T{match.group('time')}{fraction}{tz}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ProjectionError("timestamps must be RFC 3339") from exc
    return parsed.astimezone(timezone.utc)


def format_utc(moment: datetime) -> str:
    """UTC timestamp with a Z suffix. The year is four digits. Fractional seconds are kept when present."""
    utc = moment.astimezone(timezone.utc)
    stamp = f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}"
    if utc.microsecond:
        fraction = f"{utc.microsecond:06d}".rstrip("0")
        return stamp + "." + fraction + "Z"
    return stamp + "Z"


def canonical_json(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def alert_content_hash(alert: dict[str, Any]) -> str:
    return sha256_text(canonical_json(alert))


def idempotency_key(
    alert_id: int,
    content_hash: str,
    model_version: str,
    prompt_version: str,
    schema_version: str,
    attack_index_version: str,
) -> str:
    material = "|".join(
        [
            str(alert_id),
            content_hash,
            model_version,
            prompt_version,
            schema_version,
            attack_index_version,
        ]
    )
    return sha256_text(material)


def _finite(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(float(value)):
        return None
    return float(value)


def _error_code(errors: list[str]) -> str:
    text = " ".join(errors).lower()
    if "timeout" in text:
        return "timeout"
    if "unreachable" in text or "model server" in text:
        return "model_unavailable"
    if "alert must" in text or "could not be read" in text:
        return "bad_alert"
    return "bad_output"


def _techniques(result: dict[str, Any]) -> str | None:
    raw = result.get("attack_techniques")
    if not isinstance(raw, list) or len(raw) > 5:
        return None
    kept: list[str] = []
    for item in raw:
        if not isinstance(item, str) or _TID.fullmatch(item) is None or item in kept:
            return None
        kept.append(item)
    return ",".join(kept)


def _guardrails(names: Any) -> str | None:
    if not isinstance(names, list):
        return None
    kept: list[str] = []
    for name in names:
        if not isinstance(name, str) or _GUARD.fullmatch(name) is None or name in kept:
            return None
        kept.append(name)
    joined = ",".join(kept)
    if len(joined) > 200:
        return None
    return joined


class ProjectionError(ValueError):
    """The alert and the credential tenant cannot be put in one record."""


def project_triage_result(
    alert: dict[str, Any],
    triage_result: Any,
    *,
    tenant_id: str,
    model_version: str,
    prompt_version: str,
    writer: str,
    mode: str,
    triaged_at: str,
    received_at: str,
) -> dict[str, Any]:
    """Return one triage-result/1.0.0 document.

    A library failure, a non-finite score, or a technique list that is not
    regex-clean becomes ``failed`` with a null verdict. Confidence below 0.50
    becomes ``abstained`` with a null verdict and no summary hash. ``needs_human``
    is never cleared.
    """
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ProjectionError("tenant_id is required")
    if "tenant_id" not in alert or not isinstance(alert.get("tenant_id"), str) or not alert["tenant_id"]:
        raise ProjectionError("alert tenant_id is required")
    # Re-derive: the credential tenant must match the alert. A fields tenant is not read.
    if alert["tenant_id"] != tenant_id:
        raise ProjectionError("tenant_id does not match the alert document")
    if mode == "live" and tenant_id != DEFAULT_TENANT:
        raise ProjectionError("only the default tenant is writable until SIEM v5.2 item 2")
    triaged_at = format_utc(parse_rfc3339(triaged_at))
    received_at = format_utc(parse_rfc3339(received_at))

    alert_id = alert.get("id")
    if isinstance(alert_id, bool) or not isinstance(alert_id, int) or alert_id < 1:
        raise ProjectionError("alert id must be a positive integer")
    content_hash = alert_content_hash(alert)
    index_version = getattr(triage_result, "attack_index_version", None)
    index_text = index_version if isinstance(index_version, str) else ""
    stored_index = index_text or None
    key = idempotency_key(
        alert_id,
        content_hash,
        model_version,
        prompt_version,
        LIBRARY_SCHEMA,
        index_text,
    )

    def failed(code: str) -> dict[str, Any]:
        return _record(
            tenant_id=tenant_id,
            alert_id=alert_id,
            status="failed",
            verdict=None,
            severity=None,
            confidence=None,
            techniques=None,
            needs_human=True,
            guardrails="",
            summary_hash=None,
            error_code=code,
            model_version=model_version,
            prompt_version=prompt_version,
            attack_index_version=stored_index,
            content_hash=content_hash,
            key=key,
            writer=writer,
            mode=mode,
            triaged_at=triaged_at,
            received_at=received_at,
        )

    if not getattr(triage_result, "ok", False):
        errors = list(getattr(triage_result, "errors", []) or [])
        return failed(_error_code([str(item) for item in errors]))

    result = getattr(triage_result, "result", None)
    if not isinstance(result, dict):
        return failed("bad_output")
    confidence = _finite(result.get("confidence"))
    if confidence is None or confidence < 0 or confidence > 1:
        return failed("bad_output")

    guardrails = _guardrails(getattr(triage_result, "guardrails", []))
    if guardrails is None:
        return failed("bad_output")

    if confidence < ABSTAIN_FLOOR:
        return _record(
            tenant_id=tenant_id,
            alert_id=alert_id,
            status="abstained",
            verdict=None,
            severity=None,
            confidence=confidence,
            techniques=None,
            needs_human=True,
            guardrails=guardrails,
            summary_hash=None,
            error_code="low_confidence",
            model_version=model_version,
            prompt_version=prompt_version,
            attack_index_version=stored_index,
            content_hash=content_hash,
            key=key,
            writer=writer,
            mode=mode,
            triaged_at=triaged_at,
            received_at=received_at,
        )

    verdict = result.get("verdict")
    severity = result.get("severity")
    techniques = _techniques(result)
    summary = result.get("summary")
    if verdict not in ("malicious", "suspicious", "benign"):
        return failed("bad_output")
    if severity not in ("low", "medium", "high", "critical"):
        return failed("bad_output")
    if techniques is None or not isinstance(summary, str):
        return failed("bad_output")

    library_needs_human = bool(getattr(triage_result, "needs_human", True))
    needs_human = True
    if verdict == "benign" and confidence >= 0.8 and guardrails == "" and not library_needs_human:
        needs_human = False
    return _record(
        tenant_id=tenant_id,
        alert_id=alert_id,
        status="ok",
        verdict=verdict,
        severity=severity,
        confidence=confidence,
        techniques=techniques,
        needs_human=needs_human,
        guardrails=guardrails,
        summary_hash=sha256_text(summary),
        error_code=None,
        model_version=model_version,
        prompt_version=prompt_version,
        attack_index_version=stored_index,
        content_hash=content_hash,
        key=key,
        writer=writer,
        mode=mode,
        triaged_at=triaged_at,
        received_at=received_at,
    )


def project_triage_request(
    alert: dict[str, Any],
    triage_result: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    """POST body. No tenant_id, writer, or received_at."""
    stored = project_triage_result(alert, triage_result, **kwargs)
    request = {key: value for key, value in stored.items() if key not in {"tenant_id", "writer", "received_at"}}
    request["contract_version"] = REQUEST_VERSION
    return request


def _record(
    *,
    tenant_id: str,
    alert_id: Any,
    status: str,
    verdict: str | None,
    severity: str | None,
    confidence: float | None,
    techniques: str | None,
    needs_human: bool,
    guardrails: str,
    summary_hash: str | None,
    error_code: str | None,
    model_version: str,
    prompt_version: str,
    attack_index_version: str | None,
    content_hash: str,
    key: str,
    writer: str,
    mode: str,
    triaged_at: str,
    received_at: str,
) -> dict[str, Any]:
    return {
        "contract_version": STORED_VERSION,
        "tenant_id": tenant_id,
        "alert_id": alert_id,
        "triage_status": status,
        "triage_verdict": verdict,
        "triage_severity": severity,
        "confidence": confidence,
        "attack_techniques": techniques,
        "needs_human": needs_human,
        "guardrails": guardrails,
        "summary_sha256": summary_hash,
        "error_code": error_code,
        "model_version": model_version,
        "prompt_version": prompt_version,
        "schema_version": LIBRARY_SCHEMA,
        "attack_index_version": attack_index_version,
        "alert_content_hash": content_hash,
        "idempotency_key": key,
        "writer": writer,
        "mode": mode,
        "triaged_at": triaged_at,
        "received_at": received_at,
    }
