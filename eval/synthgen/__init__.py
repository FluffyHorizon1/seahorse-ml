"""Triton QA synthetic LANL-auth attack generator (kept OUT of training; see DO_NOT_TRAIN.txt).

Produces malicious auth events in LANL cyber1's exact schema with a disjoint entity namespace, for the primary
gold eval set. Scenarios carry ground-truth labels (class, severity, ATT&CK IDs, rationale) that Triton QA reviews.
"""

from .generator import (
    ENTITY_NAMESPACE,
    GENERATOR_VERSION,
    SCENARIOS,
    SynthConfig,
    generate,
    generator_code_sha256,
    lanl_line,
)

__all__ = ["ENTITY_NAMESPACE", "GENERATOR_VERSION", "SCENARIOS", "SynthConfig", "generate", "generator_code_sha256", "lanl_line"]
