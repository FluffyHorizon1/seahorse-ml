"""Read-only map from a SecureSeaHorse alert into Triton's triage document.

The triage pipeline reads ``id``, ``source``, ``rule``, ``category``, ``fields``
and, when present, ``detail``. ``category`` is kept so the deception floor and
the sensor-health exemption still see it. This module builds that document from
a raw ``/api/alerts`` row or from a ``siem-alert/1.0.0`` document. It does not
open a socket, write a file, or send anything back to the SIEM.

Attacker-controlled text is placed in ``fields`` (and ``detail``). Each string
there is capped at ``FIELD_MAX_CHARS`` characters. Header strings (``id``,
``source``, ``rule``, ``category``) are capped at ``HEADER_MAX_CHARS``.
``detail`` keeps the existing 1024-byte cap from
:func:`triton_triage.alert_json.normalise_siem_alert`. Over-long text is
rejected, not truncated. ``tenant_id``, ``device_id``, ``disposition`` and
``analyst_id`` are not copied and are not used to choose a tenant.
"""

from __future__ import annotations

import math
import re
from typing import Any

from .alert_json import DEFAULT_TENANT, DETAIL_MAX_BYTES, AlertShapeError, normalise_siem_alert

FIELD_MAX_CHARS = 8000
HEADER_MAX_CHARS = 64
ID_INT_MIN = 1
ID_INT_MAX = 9223372036854775807
EXTRA_KEY_MAX_CHARS = 128
EXTRA_MAX_KEYS = 32
EXTRA_MAX_BYTES = 65536
MAX_DEPTH = 8
SCHEMA_VERSION = "siem-alert/1.0.0"

_ID_TOKEN = re.compile(r"^(?![0-9]+$)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_KNOWN_FIELDS = ("machine_ip", "description", "mitre_id")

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


def _cap(value: Any, path: str, depth: int) -> Any:
    """Copy ``value`` and reject a string over the field cap. Does not truncate.

    Depth is bounded so a deep document raises :class:`AlertShapeError` instead
    of ``RecursionError``.
    """
    if depth > MAX_DEPTH:
        raise AlertShapeError(f"{path} is nested too deeply")
    if isinstance(value, str):
        if len(value) > FIELD_MAX_CHARS:
            raise AlertShapeError(f"{path} is longer than {FIELD_MAX_CHARS} characters")
        return value
    if isinstance(value, dict):
        if len(value) > EXTRA_MAX_KEYS:
            raise AlertShapeError(f"{path} has too many keys")
        copied: dict[str, Any] = {}
        for key, item in value.items():
            name = key if isinstance(key, str) else str(key)
            if len(name) > EXTRA_KEY_MAX_CHARS:
                raise AlertShapeError(f"{path} key is too long")
            copied[name] = _cap(item, f"{path}.{name}", depth + 1)
        return copied
    if isinstance(value, list):
        if len(value) > EXTRA_MAX_KEYS:
            raise AlertShapeError(f"{path} has too many items")
        return [_cap(item, f"{path}[]", depth + 1) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AlertShapeError(f"{path} is not a finite number")
        return value
    raise AlertShapeError(f"{path} is not JSON")


def _byte_size(value: Any) -> int:
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, dict):
        return sum(len(str(key).encode("utf-8")) + _byte_size(item) for key, item in value.items())
    if isinstance(value, list):
        return sum(_byte_size(item) for item in value)
    return len(str(value).encode("utf-8"))


def _cap_extra(extras: dict[Any, Any]) -> dict[str, Any]:
    if len(extras) > EXTRA_MAX_KEYS:
        raise AlertShapeError("too many untrusted keys")
    total = 0
    out: dict[str, Any] = {}
    for key, value in extras.items():
        name = key if isinstance(key, str) else str(key)
        if len(name) > EXTRA_KEY_MAX_CHARS:
            raise AlertShapeError("untrusted key is too long")
        copied = _cap(value, f"fields.untrusted_extra.{name}", 1)
        total += len(name.encode("utf-8")) + _byte_size(copied)
        if total > EXTRA_MAX_BYTES:
            raise AlertShapeError("untrusted extra exceeds the byte cap")
        out[name] = copied
    return out


def _require_id(value: Any) -> int | str:
    if isinstance(value, bool) or isinstance(value, float):
        raise AlertShapeError("id must be an integer or a token string")
    if isinstance(value, int):
        if value < ID_INT_MIN or value > ID_INT_MAX:
            raise AlertShapeError("id is outside the allowed integer range")
        return value
    if isinstance(value, str) and _ID_TOKEN.fullmatch(value) is not None:
        return value
    raise AlertShapeError("id must be an integer or a token string")


def _header(value: Any, name: str, *, required: bool) -> str | None:
    if value is None:
        if required:
            raise AlertShapeError(f"{name} is required")
        return None
    if not isinstance(value, str) or len(value) > HEADER_MAX_CHARS or (required and value == ""):
        raise AlertShapeError(f"{name} must be a string of at most {HEADER_MAX_CHARS} characters")
    return value


def _known_fields(fields: Any) -> dict[str, str | None]:
    if not isinstance(fields, dict):
        raise AlertShapeError("fields must be an object")
    out: dict[str, str | None] = {}
    for key in _KNOWN_FIELDS:
        value = fields.get(key)
        if value is None:
            out[key] = None
            continue
        if not isinstance(value, str):
            raise AlertShapeError(f"fields.{key} must be a string or null")
        if len(value) > FIELD_MAX_CHARS:
            raise AlertShapeError(f"fields.{key} is longer than {FIELD_MAX_CHARS} characters")
        out[key] = value
    return out


def _reject_mismatched_rule(raw: dict[str, Any], derived: str) -> None:
    if "rule" not in raw:
        return
    supplied = raw["rule"]
    if supplied == "NULL" or supplied == "":
        supplied = None
    if supplied != derived:
        raise AlertShapeError("rule does not match the derived rule")


def _reject_mismatched_fields(raw: dict[str, Any], derived: dict[str, str | None]) -> None:
    """A row-supplied ``fields`` object must match the derived fields.

    ``fields.tenant_id`` is ignored and is not copied. Any other difference is
    rejected rather than dropped silently.
    """
    if "fields" not in raw:
        return
    supplied = raw["fields"]
    if supplied == "NULL" or supplied == "":
        return
    if not isinstance(supplied, dict):
        raise AlertShapeError("fields must be an object")
    comparable = {key: value for key, value in supplied.items() if key != "tenant_id"}
    if comparable != derived:
        raise AlertShapeError("fields does not match the derived fields")


def to_triage_alert(raw: Any, *, tenant_id: str = DEFAULT_TENANT) -> dict[str, Any]:
    """Project one SIEM alert onto the triage prompt shape.

    ``tenant_id`` is the authenticated tenant passed in by the caller. A tenant
    on the row is ignored. Unknown keys are copied under ``fields["untrusted_extra"]``.
    ``category`` is copied onto the triage document (or null when the row has none)
    so the deception floor and the sensor-health exemption still apply.
    """
    if not isinstance(raw, dict):
        raise AlertShapeError("alert must be a JSON object")
    if "schema_version" in raw and raw["schema_version"] != SCHEMA_VERSION:
        raise AlertShapeError("schema_version is not siem-alert/1.0.0")
    extras = {key: value for key, value in raw.items() if key not in _COLUMNS}
    doc = normalise_siem_alert(raw, tenant_id=tenant_id)
    alert_id = _require_id(doc.get("id"))
    source = _header(doc.get("source"), "source", required=True)
    category = _header(doc.get("category"), "category", required=False)
    rule = _header(doc.get("rule"), "rule", required=True)
    if not isinstance(rule, str):
        raise AlertShapeError("rule is required")
    _reject_mismatched_rule(raw, rule)
    fields = _known_fields(doc.get("fields") or {})
    _reject_mismatched_fields(raw, fields)
    if extras:
        fields = dict(fields)
        fields["untrusted_extra"] = _cap_extra(extras)
    out: dict[str, Any] = {
        "id": alert_id,
        "source": source,
        "rule": rule,
        "category": category,
        "fields": fields,
    }
    if "detail" in doc:
        detail = doc["detail"]
        if detail is not None and not isinstance(detail, str):
            raise AlertShapeError("detail must be a string")
        if isinstance(detail, str) and len(detail.encode("utf-8")) > DETAIL_MAX_BYTES:
            raise AlertShapeError("detail is longer than 1024 bytes")
        out["detail"] = detail
    return out
