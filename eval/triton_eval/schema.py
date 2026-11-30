"""Label classes and output schema, reused from seahorse-ml (triton_triage) when it is installed."""

from __future__ import annotations

from typing import Any

FALLBACK_CLASSES = ["malicious", "suspicious", "benign"]  # seahorse-ml triage-v1 verdict enum @5e8a227


def triage_classes() -> list[str]:
    try:
        from triton_triage.schema import load_schema

        return list(load_schema()["properties"]["verdict"]["enum"])
    except Exception:
        return list(FALLBACK_CLASSES)


def validate_triage_output(out: Any) -> list[str]:
    """Validate a model reply against triage-v1. Falls back to a minimal check without seahorse-ml."""
    try:
        from triton_triage.schema import validate

        return validate(out)
    except ImportError:
        if not isinstance(out, dict):
            return ["$: expected object"]
        errs = [f"$: missing required key {k!r}" for k in ("verdict", "attack_techniques") if k not in out]
        if out.get("verdict") not in FALLBACK_CLASSES:
            errs.append("$.verdict: not a triage class")
        return errs
