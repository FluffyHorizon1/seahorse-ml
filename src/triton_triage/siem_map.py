"""Read-only map from a SecureSeaHorse alert into Triton's triage document.

The triage pipeline reads ``id``, ``source``, ``rule``, ``fields`` and, when
present, ``detail``. This module builds that document from a raw ``/api/alerts``
row or from a ``siem-alert/1.0.0`` document. It does not open a socket, write a
file, or send anything back to the SIEM.

Attacker-controlled text is placed in ``fields`` (and ``detail``). Each string
there is capped at ``FIELD_MAX_CHARS`` characters. ``detail`` keeps the existing
1024-byte cap from :func:`triton_triage.alert_json.normalise_siem_alert`.
Over-long text is rejected, not truncated. ``tenant_id``, ``device_id``,
``disposition`` and ``analyst_id`` are not copied and are not used to choose a
tenant.
"""

from __future__ import annotations

import math
from typing import Any

from .alert_json import DEFAULT_TENANT, DETAIL_MAX_BYTES, AlertShapeError, normalise_siem_alert

FIELD_MAX_CHARS = 8000

# Columns the SIEM contract knows. Anything else on the row is untrusted extra.
_COLUMNS = frozenset(
    {
        "schema_version",
        "tenant_id",
        "id",
        "device_id",
        "timestamp_ms",
        "source",
        "severity",
        "disposition",
        "machine_ip",
        "category",
        "mitre_id",
        "description",
        "analyst_id",
        "rule",
        "fields",
        "detail",
    }
)


def _cap(value: Any, path: str) -> Any:
    """Copy ``value`` and reject a string over the field cap. Does not truncate."""
    if isinstance(value, str):
        if len(value) > FIELD_MAX_CHARS:
            raise AlertShapeError(f"{path} is longer than {FIELD_MAX_CHARS} characters")
        return value
    if isinstance(value, dict):
        return {str(key): _cap(item, f"{path}.{key}") for key, item in value.items()}
    if isinstance(value, list):
        return [_cap(item, f"{path}[]") for item in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AlertShapeError(f"{path} is not a finite number")
        return value
    raise AlertShapeError(f"{path} is not JSON")


def to_triage_alert(raw: Any, *, tenant_id: str = DEFAULT_TENANT) -> dict[str, Any]:
    """Project one SIEM alert onto the triage prompt shape.

    ``tenant_id`` is the authenticated tenant passed in by the caller. A tenant
    on the row is ignored. Unknown keys are copied under ``fields["untrusted_extra"]``.
    """
    if not isinstance(raw, dict):
        raise AlertShapeError("alert must be a JSON object")
    extras = {key: value for key, value in raw.items() if key not in _COLUMNS}
    doc = normalise_siem_alert(raw, tenant_id=tenant_id)
    fields = _cap(doc.get("fields") or {}, "fields")
    if not isinstance(fields, dict):
        raise AlertShapeError("fields must be an object")
    if extras:
        fields = dict(fields)
        fields["untrusted_extra"] = _cap(extras, "fields.untrusted_extra")
    out: dict[str, Any] = {
        "id": doc.get("id"),
        "source": doc.get("source"),
        "rule": doc.get("rule"),
        "fields": fields,
    }
    if "detail" in doc:
        detail = doc["detail"]
        if isinstance(detail, str) and len(detail.encode("utf-8")) > DETAIL_MAX_BYTES:
            raise AlertShapeError("detail is longer than 1024 bytes")
        out["detail"] = detail
    return out
