"""'As-shipped' view: seahorse-ml's deterministic guardrails applied post hoc, identically to every system.

Primary comparison = raw model output (guardrails OFF). Shipped view = same predictions after
triton_triage.triage.apply_guardrails (decoy floor, prompt-injection floor). An alert whose injection check was cut
short gets no verdict, as in the shipped system, and is scored like a failure. ATT&CK validity is always on raw IDs.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from .adapters import Prediction


@dataclass
class ShippedPrediction:
    alert_id: str
    label: str | None
    raw_label: str | None
    guardrails: list[str]


def available() -> tuple[bool, str]:
    try:
        from triton_triage.triage import apply_guardrails  # noqa: F401

        return True, "triton_triage.triage.apply_guardrails"
    except ImportError as e:
        return False, f"seahorse-ml (triton_triage) not installed: {e}"


def apply_shipped(
    records: list[dict[str, Any]], preds: list[Prediction], decoy_sources: tuple[str, ...] = ("decoy", "deception")
) -> list[ShippedPrediction]:
    from triton_triage.triage import apply_guardrails

    out = []
    for r, p in zip(records, preds, strict=False):
        if p.label is None:  # failures go to a human in the shipped system; still scored as invalid
            out.append(ShippedPrediction(p.alert_id, None, None, []))
            continue
        o = copy.deepcopy(p.as_triage_output())
        applied = apply_guardrails(r["alert"], o, tuple(d.lower() for d in decoy_sources))
        if "injection_scan_incomplete" in applied:
            # The shipped system returns no verdict when the injection check was cut short.
            out.append(ShippedPrediction(p.alert_id, None, p.label, applied))
            continue
        out.append(ShippedPrediction(p.alert_id, o["verdict"], p.label, applied))
    return out
