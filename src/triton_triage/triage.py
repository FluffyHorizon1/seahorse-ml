"""Triage pipeline: alert -> prompt -> local model -> schema check -> ATT&CK validation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .attack import AttackIndex
from .client import LocalModelClient, ModelError
from .schema import load_schema, load_system_prompt, validate

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)
_TAGS = re.compile(r"</?\s*(untrusted|alert|attack_candidates)\s*>", re.IGNORECASE)


def _neutralise(text: str) -> str:
    """Stop attacker-controlled data from closing or opening our prompt sections."""
    return _TAGS.sub(lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), text)


def _flatten(v: Any) -> str:
    if isinstance(v, dict):
        return " ".join(_flatten(x) for x in v.values())
    if isinstance(v, list):
        return " ".join(_flatten(x) for x in v)
    return str(v)


def retrieval_query(alert: dict[str, Any]) -> str:
    rule = str(alert.get("rule", ""))
    return f"{rule} {rule} {_flatten(alert.get('fields', {}))}"


def build_messages(alert: dict[str, Any], candidates: str | None = None, system_in_messages: bool = True) -> list[dict[str, str]]:
    header = {k: alert.get(k) for k in ("id", "source", "rule") if k in alert}
    fields = json.dumps(alert.get("fields", {}), ensure_ascii=False, separators=(",", ":"))
    user = (
        "<alert>\n" + _neutralise(json.dumps(header, ensure_ascii=False)) + "\n</alert>\n"
        "<untrusted>\n" + _neutralise(fields) + "\n</untrusted>"
    )
    if candidates:
        user = (
            "<attack_candidates>\nTrusted reference: ATT&CK techniques retrieved for this alert from the local "
            "ATT&CK index. Prefer these IDs; use a different ID only if the evidence clearly supports it.\n"
            + candidates
            + "\n</attack_candidates>\n"
            + user
        )
    msgs = [{"role": "user", "content": user}]
    if system_in_messages:
        msgs.insert(0, {"role": "system", "content": load_system_prompt()})
    return msgs


def parse_json(text: str) -> Any:
    return json.loads(_FENCE.sub("", text.strip()))


@dataclass
class TriageResult:
    ok: bool
    result: dict[str, Any] | None
    errors: list[str] = field(default_factory=list)
    attack_report: list[dict[str, Any]] = field(default_factory=list)
    latency_s: float | None = None
    needs_human: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "result": self.result,
            "errors": self.errors,
            "attack_report": self.attack_report,
            "latency_s": self.latency_s,
            "needs_human": self.needs_human,
        }


def triage(
    alert: dict[str, Any],
    client: LocalModelClient,
    index: AttackIndex | None = None,
    k_candidates: int = 8,
    system_in_messages: bool = True,
) -> TriageResult:
    """Triage one alert. Never raises for model/server problems; returns ok=False instead."""
    candidates = index.candidates_block(retrieval_query(alert), k_candidates) if index else None
    msgs = build_messages(alert, candidates, system_in_messages)
    try:
        reply = client.chat(msgs, schema=load_schema())
    except ModelError as e:
        return TriageResult(False, None, [str(e)])
    try:
        out = parse_json(reply.content)
    except ValueError:
        return TriageResult(False, None, ["model output is not valid JSON"], latency_s=reply.latency_s)
    errs = validate(out)
    if errs:
        return TriageResult(False, out if isinstance(out, dict) else None, errs, latency_s=reply.latency_s)
    report: list[dict[str, Any]] = []
    if index:
        kept, rep = index.validate(out["attack_techniques"])
        out["attack_techniques"] = kept
        report = [vars(v) for v in rep]
    needs_human = out["verdict"] != "benign" or out["confidence"] < 0.8
    return TriageResult(True, out, [], report, reply.latency_s, needs_human)
