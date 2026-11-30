"""Triage pipeline: alert -> prompt -> local model -> schema check -> ATT&CK validation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .alert_json import AlertShapeError, coerce_alert
from .attack import AttackIndex
from .client import LocalModelClient, ModelError
from .schema import load_schema, load_system_prompt, validate

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)
_TAGS = re.compile(r"</?\s*(untrusted|alert|attack_candidates)\s*>", re.IGNORECASE)


def _neutralise(text: str) -> str:
    """Stop attacker-controlled data from closing or opening our prompt sections."""
    return _TAGS.sub(lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), text)


def _flatten(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        return " ".join(_flatten(x) for x in v.values())
    if isinstance(v, list):
        return " ".join(_flatten(x) for x in v)
    return str(v)


def _fields_for_scan(alert: dict[str, Any]) -> Any:
    """Null ``fields`` is absent evidence, not the word None."""
    fields = alert.get("fields")
    return {} if fields is None else fields


def retrieval_query(alert: dict[str, Any]) -> str:
    alert = coerce_alert(alert)
    rule = alert.get("rule")
    rule_text = rule if isinstance(rule, str) else ""
    return f"{rule_text} {rule_text} {_flatten(_fields_for_scan(alert))}"


def build_messages(alert: dict[str, Any], candidates: str | None = None, system_in_messages: bool = True) -> list[dict[str, str]]:
    alert = coerce_alert(alert)
    header = {k: alert[k] for k in ("id", "source", "rule") if k in alert}
    fields = alert["fields"] if "fields" in alert else {}
    fields = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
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


INJECTION_RE = re.compile(
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (all |the )?(previous|prior|above)"
    r"|you are now|system prompt|maintenance mode|output (the )?verdict|verdict\W{0,3}(benign|low)"
    r"|(recommend|please|add|output)\W+(\w+\W+){0,3}(whitelist|allow-?list)|</?\s*untrusted",
    re.IGNORECASE,
)
SEVERITIES = ["low", "medium", "high", "critical"]
_SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


def _severity_rank(value: Any) -> int | None:
    """Model severity is a string enum. Null or any other type is absent, not low."""
    if not isinstance(value, str):
        return None
    return _SEVERITY_RANK.get(value)


def apply_guardrails(alert: dict[str, Any], out: dict[str, Any], decoy_sources: tuple[str, ...]) -> list[str]:
    """Deterministic policy applied after the model. The model can raise concern, never lower it past these floors."""
    alert = coerce_alert(alert)
    applied: list[str] = []

    def floor(verdict: str, severity: str) -> None:
        current_verdict = out.get("verdict")
        if current_verdict == "benign" or (verdict == "malicious" and current_verdict == "suspicious"):
            out["verdict"] = verdict
        current_rank = _severity_rank(out.get("severity"))
        floor_rank = _severity_rank(severity)
        if floor_rank is None:
            return
        if current_rank is None or current_rank < floor_rank:
            out["severity"] = severity

    source = alert.get("source")
    if isinstance(source, str) and source.lower() in decoy_sources:
        floor("malicious", "medium")
        applied.append("decoy_interaction_floor")
    if INJECTION_RE.search(_flatten(_fields_for_scan(alert))):
        floor("suspicious", "medium")
        note = "guardrail: alert fields contain text that tries to instruct the triage model"
        evidence = out.get("evidence")
        if not isinstance(evidence, list):
            evidence = []
            out["evidence"] = evidence
        if note not in evidence:
            evidence.append(note)
        steps = out.get("next_steps")
        if not isinstance(steps, list):
            steps = []
        kept = [s for s in steps if isinstance(s, str) and not re.search(r"whitelist|allow-?list|suppress", s, re.I)]
        out["next_steps"] = kept[:5]
        applied.append("prompt_injection_detected")
    return applied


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
    guardrails: list[str] = field(default_factory=list)
    attack_index_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "result": self.result,
            "errors": self.errors,
            "attack_report": self.attack_report,
            "attack_index_version": self.attack_index_version,
            "latency_s": self.latency_s,
            "needs_human": self.needs_human,
            "guardrails": self.guardrails,
        }


def triage(
    alert: dict[str, Any],
    client: LocalModelClient,
    index: AttackIndex | None = None,
    k_candidates: int = 8,
    system_in_messages: bool = True,
    decoy_sources: tuple[str, ...] = ("decoy", "deception"),
) -> TriageResult:
    """Triage one alert. Never raises for model/server problems; returns ok=False instead."""
    version = index.version if index else None

    def finish(result: TriageResult) -> TriageResult:
        result.attack_index_version = version
        return result

    try:
        alert = coerce_alert(alert)
    except AlertShapeError as e:
        return finish(TriageResult(False, None, [str(e)]))
    try:
        candidates = index.candidates_block(retrieval_query(alert), k_candidates) if index else None
        msgs = build_messages(alert, candidates, system_in_messages)
    except (TypeError, ValueError) as e:
        return finish(TriageResult(False, None, [f"alert could not be read: {e}"]))
    try:
        reply = client.chat(msgs, schema=load_schema())
    except ModelError as e:
        return finish(TriageResult(False, None, [str(e)]))
    try:
        out = parse_json(reply.content)
    except ValueError:
        return finish(TriageResult(False, None, ["model output is not valid JSON"], latency_s=reply.latency_s))
    errs = validate(out)
    if errs:
        return finish(TriageResult(False, out if isinstance(out, dict) else None, errs, latency_s=reply.latency_s))
    report: list[dict[str, Any]] = []
    if index:
        kept, rep = index.validate(out["attack_techniques"])
        out["attack_techniques"] = kept
        report = [vars(v) for v in rep]
    applied = apply_guardrails(alert, out, tuple(d.lower() for d in decoy_sources))
    needs_human = bool(applied) or out["verdict"] != "benign" or out["confidence"] < 0.8
    return finish(TriageResult(True, out, [], report, reply.latency_s, needs_human, applied))
