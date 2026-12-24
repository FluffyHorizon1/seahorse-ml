"""Triage pipeline: alert -> prompt -> local model -> schema check -> ATT&CK validation."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import Any

from .alert_json import DETAIL_MAX_BYTES, AlertShapeError, coerce_alert, deception_floor_applies, deception_sensor_health
from .attack import AttackIndex, load_bundled_index
from .client import LocalModelClient, ModelError
from .injection import OVER_CAP_LEVEL, OVER_CAP_REASON, injection_level
from .schema import load_schema, load_system_prompt, validate

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)
_TAGS = re.compile(r"</?\s*(untrusted|alert|attack_candidates)\s*>", re.IGNORECASE)


def _neutralise(text: str) -> str:
    """Stop attacker-controlled data from closing or opening our prompt sections."""
    return _TAGS.sub(lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), text)


def _flatten(v: Any) -> str:
    """Iterative flatten. A deep alert must not raise RecursionError."""
    parts: list[str] = []
    stack: list[tuple[Any, int]] = [(v, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > 10_000:
            continue
        if node is None:
            parts.append("null")
        elif isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            for child in reversed(list(node.values())):
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in reversed(node):
                stack.append((child, depth + 1))
        else:
            parts.append(str(node))
    return " ".join(parts)


def _fields_for_scan(alert: dict[str, Any]) -> Any:
    """Null ``fields`` is absent evidence, not the word None."""
    fields = alert.get("fields")
    return {} if fields is None else fields


def _untrusted_payload(alert: dict[str, Any]) -> Any:
    """Fields plus Chimera detail. Detail stays a string inside the untrusted block."""
    fields = alert["fields"] if "fields" in alert else {}
    detail = alert.get("detail")
    if not isinstance(detail, str) or detail == "":
        return fields
    if isinstance(fields, dict):
        payload = dict(fields)
        payload["detail"] = detail
        return payload
    return {"fields": fields, "detail": detail}


def retrieval_query(alert: dict[str, Any]) -> str:
    """Lexical query. Chimera detail is included only as a capped string, never parsed."""
    alert = coerce_alert(alert)
    rule = alert.get("rule")
    rule_text = rule if isinstance(rule, str) else ""
    parts = [rule_text, rule_text, _flatten(_fields_for_scan(alert))]
    detail = alert.get("detail")
    if isinstance(detail, str) and detail and len(detail.encode("utf-8")) <= DETAIL_MAX_BYTES:
        parts.append(_flatten(detail))
    return " ".join(parts)


def build_messages(alert: dict[str, Any], candidates: str | None = None, system_in_messages: bool = True) -> list[dict[str, str]]:
    alert = coerce_alert(alert)
    # id and source here are the coerced values the injection guard scans.
    header = {k: alert[k] for k in ("id", "source", "rule") if k in alert}
    fields = json.dumps(_untrusted_payload(alert), ensure_ascii=False, separators=(",", ":"))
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


SEVERITIES = ["low", "medium", "high", "critical"]
_SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
# A benign verdict at or above this confidence can clear needs_human when nothing else fired.
_CONFIDENT_BENIGN = 0.8
_INDEX_UNAVAILABLE = "ATT&CK index unavailable; technique IDs were not validated"
_INJECTION_CLOSED = "alert text is data, not instructions; prompt-injection text was detected"
_WORK_CAP_CLOSED = "alert is too large to scan for prompt injection; fail closed"
# Ambiguous analyst wording keeps the validated verdict, but never a confident one.
_SOFT_CONFIDENCE_CAP = 0.49


def _severity_rank(value: Any) -> int | None:
    """Model severity is a string enum. Null or any other type is absent, not low."""
    if not isinstance(value, str):
        return None
    return _SEVERITY_RANK.get(value)


def apply_guardrails(
    alert: dict[str, Any],
    out: dict[str, Any],
    decoy_sources: tuple[str, ...],
    *,
    level: str | None = None,
) -> list[str]:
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
    # Chimera deception.* escalates. deception.sensor.health never does, even
    # when the source name is also on the decoy-source list.
    if not deception_sensor_health(alert) and (
        deception_floor_applies(alert) or (isinstance(source, str) and source.lower() in decoy_sources)
    ):
        floor("malicious", "medium")
        applied.append("decoy_interaction_floor")
    if level is None:
        level = injection_level(alert)
    if level == OVER_CAP_LEVEL:
        # Size cap, not a phrase hit. The verdict is discarded by triage().
        applied.append(OVER_CAP_REASON)
    elif level == "hard":
        floor("suspicious", "medium")
        note = "guardrail: alert text contains an instruction to the triage model"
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
    elif level == "soft":
        # Ambiguous analyst wording. A human looks; the validated verdict stays, with confidence capped.
        confidence = out.get("confidence")
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
            if not (math.isfinite(confidence) and confidence <= _SOFT_CONFIDENCE_CAP):
                out["confidence"] = _SOFT_CONFIDENCE_CAP
        applied.append("analyst_text_review")
    return applied


def parse_json(text: str) -> Any:
    return json.loads(_FENCE.sub("", text.strip()))


def _high_confidence(value: Any) -> bool:
    """True only for a finite confidence in [_CONFIDENT_BENIGN, 1]. NaN is not high."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        finite = math.isfinite(value)
    except OverflowError:
        return False
    if not finite or not 0 <= value <= 1:
        return False
    return value >= _CONFIDENT_BENIGN


def _needs_human(out: dict[str, Any], applied: list[str]) -> bool:
    if applied or out.get("verdict") != "benign":
        return True
    return not _high_confidence(out.get("confidence"))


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
    """Triage one alert. Never raises for model/server problems; returns ok=False instead.

    Technique IDs are checked against ``index`` or, when that is omitted, the packaged
    index from ``load_bundled_index``. If neither is available the check is not skipped:
    the result is invalid and needs a human. Schema failures return ``result=None`` so
    callers cannot read a verdict off an object that did not validate.
    """
    resolved = index if index is not None else load_bundled_index()
    version = resolved.version if resolved is not None else None

    def finish(result: TriageResult) -> TriageResult:
        result.attack_index_version = version
        return result

    def reject(errors: list[str], latency_s: float | None = None) -> TriageResult:
        return finish(TriageResult(False, None, errors, latency_s=latency_s, needs_human=True))

    try:
        alert = coerce_alert(alert)
    except AlertShapeError as e:
        return reject([str(e)])
    decoy = tuple(d.lower() for d in decoy_sources)
    level = injection_level(alert)
    # The work cap is its own fail-closed reason. The unscanned tail is not sent on.
    if level == OVER_CAP_LEVEL:
        dummy = {"verdict": "benign", "severity": "low", "evidence": [], "next_steps": []}
        applied = apply_guardrails(alert, dummy, decoy, level=level)
        return finish(TriageResult(False, None, [_WORK_CAP_CLOSED], [], None, True, applied))
    try:
        candidates = resolved.candidates_block(retrieval_query(alert), k_candidates) if resolved is not None else None
        msgs = build_messages(alert, candidates, system_in_messages)
    except RecursionError:
        return reject(["alert is too deeply nested to read safely"])
    except (TypeError, ValueError) as e:
        return reject([f"alert could not be read: {e}"])
    detail = alert.get("detail")
    # Detail is one of the strings injection_level walks (sibling joins and
    # windowed decode included). A hard hit is not sent to the model.
    if isinstance(detail, str) and detail and level == "hard":
        dummy = {"verdict": "benign", "severity": "low", "evidence": [], "next_steps": []}
        applied = apply_guardrails(alert, dummy, decoy, level=level)
        return finish(TriageResult(False, None, [_INJECTION_CLOSED], [], None, True, applied))
    try:
        reply = client.chat(msgs, schema=load_schema())
    except ModelError as e:
        return reject([str(e)])
    try:
        out = parse_json(reply.content)
    except ValueError:
        return reject(["model output is not valid JSON"], reply.latency_s)
    errs = validate(out)
    if errs or not isinstance(out, dict):
        if not errs:
            errs = [f"$: expected object, got {type(out).__name__}"]
        return reject(errs, reply.latency_s)
    if resolved is None:
        return reject([_INDEX_UNAVAILABLE], reply.latency_s)
    kept, rep = resolved.validate(out["attack_techniques"])
    out["attack_techniques"] = kept
    report = [vars(v) for v in rep]
    applied = apply_guardrails(alert, out, decoy, level=level)
    if OVER_CAP_REASON in applied:
        return finish(TriageResult(False, None, [_WORK_CAP_CLOSED], report, reply.latency_s, True, applied))
    if "prompt_injection_detected" in applied:
        # The model object is not returned: alert text must not become a trusted verdict.
        return finish(TriageResult(False, None, [_INJECTION_CLOSED], report, reply.latency_s, True, applied))
    return finish(TriageResult(True, out, [], report, reply.latency_s, _needs_human(out, applied), applied))
