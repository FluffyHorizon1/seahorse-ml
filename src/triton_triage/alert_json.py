"""One boundary for alert JSON loaded into Triton.

Triton does not call the SIEM REST API. ``triton-triage`` reads one alert
document (a file or stdin) and the triage pipeline uses only:

- ``id`` (prompt header; also the SIEM ``alert_history.id`` column when a row
  is passed through)
- ``source`` (prompt header and the decoy-source guardrail)
- ``rule`` (prompt header and the retrieval query)
- ``fields`` (the ``<untrusted>`` block and retrieval)
- ``detail`` (Chimera text). It is also placed in the ``<untrusted>`` block,
  scanned by the injection guard before the model call, and, when it is a
  string of at most 1024 UTF-8 bytes, appended to the retrieval query as plain text.

The injection guard scans every string in the alert, including ``detail``,
not only the four fields above.

``/api/alerts`` columns other than ``id``, ``source``, ``rule`` and
``fields`` are not used to choose a tenant or to authenticate. Chimera
``detail`` is also included in the prompt (inside ``<untrusted>``) and in
the retrieval query (as a string of at most 1024 bytes). ``device_id`` is an opaque
SIEM key. ``timestamp_ms``, ``machine_ip``, ``category``, ``severity``,
``mitre_id``, ``description``, ``disposition`` and ``analyst_id`` are copied
through, aside from the poller's null-token and all-digit coercions in
:func:`normalise_siem_alert`. The injection guard still scans every string.
``/api/events``, ``/api/ioc``, and ``/api/hunt`` are not read.

Legacy query JSON quoted every column and wrote SQL NULL as ``""`` (some
payloads used the string ``NULL``). Typed query JSON emits numbers and
``null``. Both are accepted here. JSON null, ``""``, and ``"NULL"`` are
absent: they are not defaulted to a benign value, and string methods are not
called on them. A null still renders as JSON ``null`` in the prompt.
"""

from __future__ import annotations

import json
import re
from typing import Any, TextIO

# Authenticated tenant when RBAC is off. The SIEM stamps this from context.
DEFAULT_TENANT = "default"
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
DETAIL_MAX_BYTES = 1024
_HEALTH_CATEGORY = "deception.sensor.health"
_SIEM_TEXT = ("machine_ip", "category", "mitre_id", "description", "analyst_id")


class AlertShapeError(ValueError):
    """The document is not one alert object."""


def coerce_int(v: Any) -> int | None:
    """Integer SQL column. ``''`` and ``'NULL'`` are absent, same as JSON null."""
    if v == "NULL" or v == "":
        v = None
    return None if v is None else int(v)


def _coerce_id(v: Any) -> Any:
    """``id`` is a JSON number on ``/api/alerts`` and a text token in Triton files.

    Numeric values use :func:`coerce_int`. A non-numeric string (``EX2``) stays
    text so ``int()`` cannot fail the load.
    """
    if isinstance(v, bool):
        return v
    if isinstance(v, float) and not v.is_integer():
        return v
    if isinstance(v, str) and v not in ("", "NULL"):
        try:
            return coerce_int(v)
        except ValueError:
            return v
    try:
        return coerce_int(v)
    except (TypeError, ValueError):
        return v


def _coerce_text(v: Any) -> Any:
    """Text Triton reads. Null tokens are absent. Non-strings are left as-is."""
    if v == "NULL" or v == "":
        v = None
    if v is None or isinstance(v, str):
        return v
    return v


def _coerce_fields(v: Any) -> Any:
    """The untrusted object. A null token is absent; nested values are not rewritten."""
    if v == "NULL" or v == "":
        v = None
    return v


def coerce_alert(data: Any) -> dict[str, Any]:
    """Return a new alert dict with the fields Triton reads normalised.

    Does not mutate ``data``. Columns Triton does not read are shallow-copied.
    """
    if not isinstance(data, dict):
        raise AlertShapeError("alert must be a JSON object")
    out = dict(data)
    if "id" in out:
        out["id"] = _coerce_id(out["id"])
    if "source" in out:
        out["source"] = _coerce_text(out["source"])
    if "rule" in out:
        out["rule"] = _coerce_text(out["rule"])
    if "fields" in out:
        out["fields"] = _coerce_fields(out["fields"])
    return out


def load_alert(fp: TextIO) -> dict[str, Any]:
    """Read one alert document and normalise it. A REST array is not one alert."""
    return coerce_alert(json.load(fp))


def deception_sensor_health(alert: dict[str, Any]) -> bool:
    """Health telemetry never takes the decoy floor."""
    category = alert.get("category")
    return isinstance(category, str) and category == _HEALTH_CATEGORY


def deception_floor_applies(alert: dict[str, Any]) -> bool:
    """Chimera deception alerts escalate. ``deception.sensor.health`` does not."""
    source = alert.get("source")
    category = alert.get("category")
    if not isinstance(source, str) or source.lower() != "chimera":
        return False
    if not isinstance(category, str) or not category.startswith("deception."):
        return False
    return not deception_sensor_health(alert)


def _copied_text(value: Any) -> Any:
    """Null tokens become JSON null. Every other value is kept as it arrived."""
    if value == "NULL" or value == "":
        return None
    return value


def _coerce_decimal(value: Any) -> Any:
    """All-digit strings become integers. Other values are not rewritten."""
    if isinstance(value, str) and value.isdigit():
        return int(value)
    if value == "NULL" or value == "":
        return None
    return value


def normalise_siem_alert(raw: Any, *, tenant_id: str = DEFAULT_TENANT) -> dict[str, Any]:
    """Build a ``siem-alert/1.0.0`` document from one ``/api/alerts`` row.

    ``tenant_id`` is the authenticated tenant. A tenant on the row, or
    ``fields.tenant_id``, is ignored. With RBAC off the caller passes
    ``default``. ``rule`` is ``category`` when that is a non-empty string,
    otherwise ``source``. ``fields`` is ``machine_ip``, ``description`` and
    ``mitre_id`` only. Chimera ``detail`` is copied as a string and is not parsed.
    """
    if not isinstance(raw, dict):
        raise AlertShapeError("alert must be a JSON object")
    if not isinstance(tenant_id, str) or TENANT_RE.fullmatch(tenant_id) is None:
        raise AlertShapeError("tenant_id must be the authenticated tenant slug")
    if "detail" in raw and isinstance(raw["detail"], (dict, list)):
        raise AlertShapeError("detail is a string and is not flattened")

    out: dict[str, Any] = {
        "schema_version": "siem-alert/1.0.0",
        "tenant_id": tenant_id,
        "id": _coerce_id(raw.get("id")),
        "device_id": _coerce_decimal(raw.get("device_id")),
        "timestamp_ms": _coerce_decimal(raw.get("timestamp_ms")),
        "source": _copied_text(raw.get("source")),
        "severity": raw.get("severity"),
        "disposition": raw.get("disposition"),
    }
    for key in _SIEM_TEXT:
        out[key] = _copied_text(raw.get(key))
    category = out["category"]
    source = out["source"]
    if isinstance(category, str) and category != "":
        out["rule"] = category
    elif isinstance(source, str):
        out["rule"] = source
    else:
        out["rule"] = None
    out["fields"] = {
        "machine_ip": out["machine_ip"],
        "description": out["description"],
        "mitre_id": out["mitre_id"],
    }
    if "detail" in raw:
        detail = _copied_text(raw["detail"])
        if isinstance(detail, str) and len(detail.encode("utf-8")) > DETAIL_MAX_BYTES:
            raise AlertShapeError("detail is longer than 1024 bytes")
        out["detail"] = detail
    return out
