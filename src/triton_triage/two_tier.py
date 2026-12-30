"""Opt-in two-tier triage: a first-pass client, then an escalation client.

Callers supply both clients. Default :func:`triton_triage.triage.triage` is
unchanged, and nothing in the CLI, shadow reader, or SIEM loop calls this
module. Both tiers go through the existing triage path, so the injection
guard, schema check, ATT&CK validation, and fail-closed rules apply twice.

Hard injection hits and over-cap alerts are not sent to either client.
A failed or invalid tier returns ``needs_human`` and no guessed verdict.
An escalation failure does not fall back to the first-pass verdict.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from .alert_json import AlertShapeError, coerce_alert, deception_floor_applies, deception_sensor_health
from .attack import AttackIndex, load_bundled_index
from .injection import OVER_CAP_LEVEL, OVER_CAP_REASON, injection_level
from .triage import SEVERITIES, TriageResult, apply_guardrails, triage

TIER_NONE = "none"
TIER_FIRST_PASS = "first_pass"
TIER_ESCALATION = "escalation"

REASON_HIGH_OR_CRITICAL = "high_or_critical_severity"
REASON_LOW_CONFIDENCE = "low_confidence"
REASON_DISPUTED = "disputed"
REASON_DECEPTION_SENSOR = "deception_sensor"

ESCALATION_REASONS = (
    REASON_HIGH_OR_CRITICAL,
    REASON_LOW_CONFIDENCE,
    REASON_DISPUTED,
    REASON_DECEPTION_SENSOR,
)

# Same bar as default triage: a benign verdict needs at least this confidence.
_CONFIDENT = 0.8
_VERDICT_RANK = {"benign": 0, "suspicious": 1, "malicious": 2}
_SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
_INJECTION_CLOSED = "alert text is data, not instructions; prompt-injection text was detected"
_WORK_CAP_CLOSED = "alert is too large to scan for prompt injection; fail closed"
_FIRST_PASS_FAILED = "first-pass tier failed; no verdict"
_ESCALATION_FAILED = "escalation tier failed; first-pass verdict was not used"
_ESCALATION_LIMIT = "escalation was required but the escalation limit is spent"
_INVALID_TIER = "tier returned an invalid result"


class EscalationLimit:
    """Bounded count of escalation calls. Share one instance to cap a batch."""

    def __init__(self, max_escalations: int):
        if isinstance(max_escalations, bool) or not isinstance(max_escalations, int) or max_escalations < 0:
            raise ValueError("max_escalations must be a non-negative integer")
        self.max_escalations = max_escalations
        self.used = 0

    @property
    def remaining(self) -> int:
        return self.max_escalations - self.used

    def consume(self) -> bool:
        """Take one escalation slot. False when the limit is already spent."""
        if self.remaining <= 0:
            return False
        self.used += 1
        return True


@dataclass
class TwoTierResult:
    """Shipped triage outcome plus which tier produced it and why it escalated."""

    ok: bool
    result: dict[str, Any] | None
    errors: list[str] = field(default_factory=list)
    attack_report: list[dict[str, Any]] = field(default_factory=list)
    latency_s: float | None = None
    needs_human: bool = True
    guardrails: list[str] = field(default_factory=list)
    attack_index_version: str | None = None
    tier: str = TIER_NONE
    escalated: bool = False
    escalation_reasons: list[str] = field(default_factory=list)
    disagreement: bool = False
    first_pass: TriageResult | None = None
    escalation: TriageResult | None = None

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
            "tier": self.tier,
            "escalated": self.escalated,
            "escalation_reasons": self.escalation_reasons,
            "disagreement": self.disagreement,
            "first_pass": None if self.first_pass is None else self.first_pass.to_dict(),
            "escalation": None if self.escalation is None else self.escalation.to_dict(),
        }


def _finite_confidence(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        finite = math.isfinite(value)
    except OverflowError:
        return None
    if not finite or not 0 <= value <= 1:
        return None
    return float(value)


def _severity_rank(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    return _SEVERITY_RANK.get(value)


def _alert_severity_high(alert: dict[str, Any]) -> bool:
    rank = _severity_rank(alert.get("severity"))
    return rank is not None and rank >= _SEVERITY_RANK["high"]


def _deception_sensor(alert: dict[str, Any], decoy_sources: tuple[str, ...]) -> bool:
    if deception_sensor_health(alert):
        return False
    if deception_floor_applies(alert):
        return True
    source = alert.get("source")
    return isinstance(source, str) and source.lower() in decoy_sources


def escalation_reasons(
    alert: dict[str, Any],
    first: TriageResult,
    decoy_sources: tuple[str, ...] = ("decoy", "deception"),
) -> list[str]:
    """Documented criteria that send a successful first pass to the escalation tier.

    Hard guard hits and over-cap results never reach this check: they fail
    closed before either client is called.
    """
    reasons: list[str] = []
    result = first.result if isinstance(first.result, dict) else {}
    result_rank = _severity_rank(result.get("severity"))
    if _alert_severity_high(alert) or (result_rank is not None and result_rank >= _SEVERITY_RANK["high"]):
        reasons.append(REASON_HIGH_OR_CRITICAL)
    confidence = _finite_confidence(result.get("confidence"))
    if confidence is None or confidence < _CONFIDENT:
        reasons.append(REASON_LOW_CONFIDENCE)
    # Suspicious is the first-pass model declining to commit. Low-confidence
    # benign is covered by low_confidence, not by this reason.
    if result.get("verdict") == "suspicious":
        reasons.append(REASON_DISPUTED)
    decoy = tuple(d.lower() for d in decoy_sources)
    if _deception_sensor(alert, decoy):
        reasons.append(REASON_DECEPTION_SENSOR)
    return reasons


def _from_triage(outcome: TriageResult, **meta: Any) -> TwoTierResult:
    return TwoTierResult(
        ok=outcome.ok,
        result=outcome.result,
        errors=list(outcome.errors),
        attack_report=list(outcome.attack_report),
        latency_s=outcome.latency_s,
        needs_human=outcome.needs_human,
        guardrails=list(outcome.guardrails),
        attack_index_version=outcome.attack_index_version,
        **meta,
    )


def _closed(
    errors: list[str],
    *,
    version: str | None,
    guardrails: list[str] | None = None,
    latency_s: float | None = None,
    first_pass: TriageResult | None = None,
    escalation: TriageResult | None = None,
    escalated: bool = False,
    reasons: list[str] | None = None,
    disagreement: bool = False,
) -> TwoTierResult:
    return TwoTierResult(
        ok=False,
        result=None,
        errors=errors,
        latency_s=latency_s,
        needs_human=True,
        guardrails=list(guardrails or []),
        attack_index_version=version,
        tier=TIER_NONE,
        escalated=escalated,
        escalation_reasons=list(reasons or []),
        disagreement=disagreement,
        first_pass=first_pass,
        escalation=escalation,
    )


def _run_tier(
    alert: dict[str, Any],
    client: Any,
    index: AttackIndex | None,
    k_candidates: int,
    system_in_messages: bool,
    decoy_sources: tuple[str, ...],
) -> TriageResult:
    """Call the existing triage path. A raise or a non-result is fail-closed."""
    try:
        outcome = triage(
            alert,
            client,
            index,
            k_candidates=k_candidates,
            system_in_messages=system_in_messages,
            decoy_sources=decoy_sources,
        )
    except Exception as exc:
        return TriageResult(False, None, [f"tier raised {type(exc).__name__}"], needs_human=True)
    if not isinstance(outcome, TriageResult):
        return TriageResult(False, None, [_INVALID_TIER], needs_human=True)
    if outcome.ok and not isinstance(outcome.result, dict):
        return TriageResult(
            False,
            None,
            [_INVALID_TIER],
            outcome.attack_report,
            outcome.latency_s,
            True,
            list(outcome.guardrails),
            outcome.attack_index_version,
        )
    return outcome


def _tier_failed(outcome: TriageResult) -> bool:
    return (not outcome.ok) or outcome.result is None


def _union(left: list[str], right: list[str]) -> list[str]:
    seen: list[str] = []
    for name in [*left, *right]:
        if name not in seen:
            seen.append(name)
    return seen


def _copy_result(result: dict[str, Any]) -> dict[str, Any]:
    copied = dict(result)
    for key in ("attack_techniques", "evidence", "next_steps"):
        value = copied.get(key)
        if isinstance(value, list):
            copied[key] = list(value)
    return copied


def _more_severe_verdict(left: Any, right: Any) -> str | None:
    left_rank = _VERDICT_RANK.get(left) if isinstance(left, str) else None
    right_rank = _VERDICT_RANK.get(right) if isinstance(right, str) else None
    if left_rank is None:
        return right if isinstance(right, str) else None
    if right_rank is None:
        return left if isinstance(left, str) else None
    return left if left_rank >= right_rank else right


def _higher_severity(left: Any, right: Any) -> str | None:
    left_rank = _severity_rank(left)
    right_rank = _severity_rank(right)
    if left_rank is None:
        return right if isinstance(right, str) else None
    if right_rank is None:
        return left if isinstance(left, str) else None
    return left if left_rank >= right_rank else right


def _disagree(first: dict[str, Any], second: dict[str, Any]) -> bool:
    return first.get("verdict") != second.get("verdict") or first.get("severity") != second.get("severity")


def _latency(first: TriageResult, second: TriageResult | None) -> float | None:
    values = [v for v in (first.latency_s, None if second is None else second.latency_s) if isinstance(v, (int, float))]
    if not values:
        return None
    return round(sum(values), 3)


def _merge_agreement(first: TriageResult, second: TriageResult) -> TwoTierResult:
    """Tiers agree on verdict and severity. Ship the escalation result, keep guard floors."""
    shipped = _copy_result(second.result or {})
    guardrails = _union(first.guardrails, second.guardrails)
    needs_human = bool(first.needs_human or second.needs_human or guardrails)
    if shipped.get("verdict") != "benign":
        needs_human = True
    confidence = _finite_confidence(shipped.get("confidence"))
    if shipped.get("verdict") == "benign" and (confidence is None or confidence < _CONFIDENT):
        needs_human = True
    return TwoTierResult(
        ok=True,
        result=shipped,
        errors=[],
        attack_report=list(second.attack_report),
        latency_s=_latency(first, second),
        needs_human=needs_human,
        guardrails=guardrails,
        attack_index_version=second.attack_index_version or first.attack_index_version,
        tier=TIER_ESCALATION,
        escalated=True,
        escalation_reasons=[],
        disagreement=False,
        first_pass=first,
        escalation=second,
    )


def _merge_disagreement(first: TriageResult, second: TriageResult) -> TwoTierResult:
    """Keep the more severe verdict and severity. Never downgrade without a human."""
    first_result = first.result or {}
    second_result = second.result or {}
    verdict = _more_severe_verdict(first_result.get("verdict"), second_result.get("verdict"))
    severity = _higher_severity(first_result.get("severity"), second_result.get("severity"))
    use_second = second_result.get("verdict") == verdict and second_result.get("severity") == severity
    base = _copy_result(second_result if use_second else first_result)
    if verdict is not None:
        base["verdict"] = verdict
    if severity is not None:
        base["severity"] = severity
    first_conf = _finite_confidence(first_result.get("confidence"))
    second_conf = _finite_confidence(second_result.get("confidence"))
    if first_conf is not None and second_conf is not None:
        base["confidence"] = min(first_conf, second_conf)
    elif first_conf is not None:
        base["confidence"] = first_conf
    elif second_conf is not None:
        base["confidence"] = second_conf
    guardrails = _union(first.guardrails, second.guardrails)
    report = list(second.attack_report if use_second else first.attack_report)
    version = (second.attack_index_version if use_second else first.attack_index_version) or first.attack_index_version
    return TwoTierResult(
        ok=True,
        result=base,
        errors=[],
        attack_report=report,
        latency_s=_latency(first, second),
        needs_human=True,
        guardrails=guardrails,
        attack_index_version=version,
        tier=TIER_ESCALATION if use_second else TIER_FIRST_PASS,
        escalated=True,
        escalation_reasons=[],
        disagreement=True,
        first_pass=first,
        escalation=second,
    )


def two_tier_triage(
    alert: dict[str, Any],
    first_pass_client: Any,
    escalation_client: Any,
    index: AttackIndex | None = None,
    k_candidates: int = 8,
    system_in_messages: bool = True,
    decoy_sources: tuple[str, ...] = ("decoy", "deception"),
    escalation_limit: EscalationLimit | None = None,
) -> TwoTierResult:
    """Triage one alert with a first-pass client and an optional second opinion.

    Tiers run sequentially. At most one escalation call is made per alert.
    ``escalation_limit`` is the caller's bound across alerts. When a second
    opinion is required and the limit is spent, the result is ``needs_human``.
    """
    resolved = index if index is not None else load_bundled_index()
    version = resolved.version if resolved is not None else None
    decoy = tuple(d.lower() for d in decoy_sources)

    try:
        alert = coerce_alert(alert)
    except AlertShapeError as exc:
        return _closed([str(exc)], version=version)

    try:
        level = injection_level(alert)
    except Exception as exc:
        return _closed([f"alert could not be scanned: {type(exc).__name__}"], version=version)

    if level == OVER_CAP_LEVEL or level == "hard":
        dummy = {"verdict": "benign", "severity": "low", "evidence": [], "next_steps": []}
        applied = apply_guardrails(alert, dummy, decoy, level=level)
        error = _WORK_CAP_CLOSED if level == OVER_CAP_LEVEL else _INJECTION_CLOSED
        if level == OVER_CAP_LEVEL and OVER_CAP_REASON not in applied:
            applied = [*applied, OVER_CAP_REASON]
        return _closed([error], version=version, guardrails=applied)

    first = _run_tier(alert, first_pass_client, index, k_candidates, system_in_messages, decoy_sources)
    if first.attack_index_version is None:
        first.attack_index_version = version
    if _tier_failed(first):
        errors = list(first.errors) or [_FIRST_PASS_FAILED]
        if _FIRST_PASS_FAILED not in errors:
            errors.append(_FIRST_PASS_FAILED)
        return _closed(
            errors,
            version=first.attack_index_version or version,
            guardrails=list(first.guardrails),
            latency_s=first.latency_s,
            first_pass=first,
        )

    reasons = escalation_reasons(alert, first, decoy_sources)
    if not reasons:
        shipped = _from_triage(first, tier=TIER_FIRST_PASS, escalated=False, first_pass=first)
        if shipped.guardrails:
            shipped.needs_human = True
        return shipped

    if escalation_limit is not None and not escalation_limit.consume():
        held = _from_triage(
            first,
            tier=TIER_FIRST_PASS,
            escalated=False,
            escalation_reasons=reasons,
            first_pass=first,
        )
        held.needs_human = True
        if _ESCALATION_LIMIT not in held.errors:
            held.errors = [*held.errors, _ESCALATION_LIMIT]
        return held

    second = _run_tier(alert, escalation_client, index, k_candidates, system_in_messages, decoy_sources)
    if second.attack_index_version is None:
        second.attack_index_version = version
    if _tier_failed(second):
        errors = list(second.errors) or [_ESCALATION_FAILED]
        if _ESCALATION_FAILED not in errors:
            errors.append(_ESCALATION_FAILED)
        guardrails = _union(first.guardrails, second.guardrails)
        return _closed(
            errors,
            version=second.attack_index_version or first.attack_index_version or version,
            guardrails=guardrails,
            latency_s=_latency(first, second),
            first_pass=first,
            escalation=second,
            escalated=True,
            reasons=reasons,
        )

    first_result = first.result or {}
    second_result = second.result or {}
    if _disagree(first_result, second_result):
        merged = _merge_disagreement(first, second)
    else:
        merged = _merge_agreement(first, second)
    merged.escalation_reasons = reasons
    if first.guardrails:
        merged.needs_human = True
        merged.guardrails = _union(first.guardrails, merged.guardrails)
    return merged
