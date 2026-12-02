"""One boundary for alert JSON loaded into Triton.

Triton does not call the SIEM REST API. ``triton-triage`` reads one alert
document (a file or stdin) and the triage pipeline uses only:

- ``id`` (prompt header; also the SIEM ``alert_history.id`` column when a row
  is passed through)
- ``source`` (prompt header and the decoy-source guardrail)
- ``rule`` (prompt header and the retrieval query)
- ``fields`` (the ``<untrusted>`` block and retrieval)

The injection guard scans every string in the alert, not only these four.

``/api/alerts`` numeric columns other than ``id`` (``device_id``,
``timestamp_ms``), ``/api/threats`` ``confidence``, ``/api/anomalies``
``score``, ``/api/fim`` ``old_size`` / ``new_size``, and the nullable
``/api/alerts`` text columns (``machine_ip``, ``category``, ``mitre_id``,
``description``, ``analyst_id``) are not placed in the prompt or the retrieval
query. They are copied through, and the injection guard scans every string.

Legacy query JSON quoted every column and wrote SQL NULL as ``""`` (some
payloads used the string ``NULL``). Typed query JSON emits numbers and
``null``. Both are accepted here. JSON null, ``""``, and ``"NULL"`` are
absent: they are not defaulted to a benign value, and string methods are not
called on them. A null still renders as JSON ``null`` in the prompt.
"""

from __future__ import annotations

import json
from typing import Any, TextIO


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
