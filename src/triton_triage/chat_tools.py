"""Advisory tools for Triton Chat.

The only tools are triage, ATT&CK ID validation, and technique lookup.
They call the triage library and return a checked result. They do not
change a SIEM record, change infrastructure, or call a model-server
control API. Every call is written to a local audit record: tool name,
time, outcome, and a sanitised alert id when there is one. Alert text
and exception text are not written.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .attack import AttackIndex
from .client import LocalModelClient
from .injection import injection_detected
from .triage import triage

TOOLS = ("lookup_techniques", "triage_alert", "validate_attack_ids")
OUTCOMES = ("error", "needs_human", "ok", "rejected")
_SAFE_ALERT_ID = re.compile(r"\A[A-Za-z0-9._:-]{1,64}\Z")
_INDEX_UNAVAILABLE = "ATT&CK index unavailable"
_NO_MODEL = "local model is not configured"
_TRIAGE_ERROR = "triage failed"
_LOOKUP_ERROR = "lookup failed"
_VALIDATE_ERROR = "validation failed"


@dataclass(frozen=True)
class AuditRecord:
    tool: str
    at: str
    outcome: str
    alert_id: str | None = None


class AuditLog:
    """Append-only local log. One JSON object per line, with no alert body."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else None
        self.records: list[AuditRecord] = []

    def add(self, tool: str, outcome: str, alert_id: str | None = None) -> AuditRecord:
        if tool not in TOOLS:
            raise ValueError("unknown tool")
        if outcome not in OUTCOMES:
            raise ValueError("unknown outcome")
        record = AuditRecord(
            tool,
            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            outcome,
            alert_id,
        )
        self.records.append(record)
        if self.path is not None:
            line = json.dumps(
                {"tool": record.tool, "at": record.at, "outcome": record.outcome, "alert_id": record.alert_id},
                ensure_ascii=True,
            )
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        return record


def _alert_id(alert: Any) -> str | None:
    if not isinstance(alert, dict):
        return None
    value = alert.get("id")
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value)
    if not text or len(text) > 64:
        return None
    try:
        unsafe = _SAFE_ALERT_ID.fullmatch(text) is None or injection_detected(text)
    except Exception:
        unsafe = True
    if unsafe:
        digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"sha256:{digest}"
    return text


def _rejected(errors: list[str]) -> dict[str, Any]:
    return {
        "ok": False,
        "result": None,
        "errors": errors,
        "needs_human": True,
        "advisory": True,
        "guardrails": [],
    }


def triage_alert(
    alert: dict[str, Any],
    client: LocalModelClient | None,
    index: AttackIndex | None,
    audit: AuditLog,
) -> dict[str, Any]:
    """Triage one alert. A missing client is a rejection and does not open a connection."""
    alert_id = None
    try:
        alert_id = _alert_id(alert)
        if client is None:
            audit.add("triage_alert", "rejected", alert_id)
            return _rejected([_NO_MODEL])
        result = triage(alert, client, index)
        body = result.to_dict()
        body["advisory"] = True
        audit.add("triage_alert", "ok" if result.ok else "rejected", alert_id)
        return body
    except Exception:
        audit.add("triage_alert", "error", alert_id)
        return _rejected([_TRIAGE_ERROR])


def validate_attack_ids(ids: Any, index: AttackIndex | None, audit: AuditLog) -> dict[str, Any]:
    """Check technique IDs. Arguments are untrusted and are not logged."""
    try:
        if index is None:
            audit.add("validate_attack_ids", "rejected", None)
            return {**_rejected([_INDEX_UNAVAILABLE]), "kept": [], "report": []}
        raw_ids = [str(item) for item in ids] if isinstance(ids, list) else []
        if any(injection_detected(item) for item in raw_ids):
            audit.add("validate_attack_ids", "needs_human", None)
            return {
                "ok": True,
                "result": None,
                "needs_human": True,
                "advisory": True,
                "injection": True,
                "kept": [],
                "report": [],
                "errors": [],
                "guardrails": [],
            }
        kept, report = index.validate(raw_ids, max_items=max(len(raw_ids), 1))
        audit.add("validate_attack_ids", "ok", None)
        return {
            "ok": True,
            "needs_human": False,
            "advisory": True,
            "injection": False,
            "kept": kept,
            "report": [vars(item) for item in report],
            "attack_index_version": index.version,
            "errors": [],
            "guardrails": [],
        }
    except Exception:
        audit.add("validate_attack_ids", "error", None)
        return {**_rejected([_VALIDATE_ERROR]), "kept": [], "report": []}


def lookup_techniques(query: Any, index: AttackIndex | None, audit: AuditLog) -> dict[str, Any]:
    """Look up techniques. The query is untrusted and is not logged or treated as an instruction."""
    try:
        if index is None:
            audit.add("lookup_techniques", "rejected", None)
            return {**_rejected([_INDEX_UNAVAILABLE]), "techniques": []}
        text = query if isinstance(query, str) else ""
        if not text or injection_detected(text):
            audit.add("lookup_techniques", "needs_human", None)
            return {
                "ok": True,
                "result": None,
                "needs_human": True,
                "advisory": True,
                "injection": True,
                "techniques": [],
                "errors": [],
                "guardrails": [],
            }
        cards = [{"id": tech.id, "name": tech.name, "tactics": list(tech.tactics)} for tech, _score in index.search(text, k=5)]
        audit.add("lookup_techniques", "ok", None)
        return {
            "ok": True,
            "needs_human": False,
            "advisory": True,
            "injection": False,
            "techniques": cards,
            "errors": [],
            "guardrails": [],
        }
    except Exception:
        audit.add("lookup_techniques", "error", None)
        return {**_rejected([_LOOKUP_ERROR]), "techniques": []}
