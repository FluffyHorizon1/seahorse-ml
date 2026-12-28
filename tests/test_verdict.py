"""triton-verdict/1.0.0 is advisory and fail-closed."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from contracts.check import load_schema, validate_document
from triton_triage.verdict import SCHEMA_VERSION, build_verdict, validate_verdict

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "contracts" / "fixtures" / "triton-verdict"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_runtime_validator_matches_the_schema_on_fixtures():
    schema = load_schema("triton-verdict/1.0.0")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    for path in sorted((FIXTURES / "valid").glob("*.json")):
        document = _load(path)
        assert list(validator.iter_errors(document)) == [], path.name
        assert validate_verdict(document) == [], path.name
        assert validate_document(document) == [], path.name
    for path in sorted((FIXTURES / "invalid").glob("*.json")):
        document = _load(path)
        assert list(validator.iter_errors(document)), path.name
        assert validate_verdict(document), path.name


def test_build_verdict_from_a_library_result():
    body = {
        "ok": True,
        "needs_human": True,
        "errors": [],
        "guardrails": [],
        "result": {
            "verdict": "suspicious",
            "severity": "high",
            "confidence": 0.82,
            "attack_techniques": ["T1059.001"],
            "summary": "Encoded PowerShell from a document editor.",
            "evidence": ["parent"],
            "next_steps": ["Ask an analyst to review the host."],
        },
    }
    document = build_verdict(
        alert_id=42,
        triage_body=body,
        model="triage-local",
        alert={"id": 42, "source": "sigma"},
        triaged_at="2026-12-28T02:00:00Z",
    )
    assert document["schema_version"] == SCHEMA_VERSION
    assert document["label"] == "suspicious"
    assert document["advisory"] is True
    assert document["needs_human"] is True
    assert "Ask an analyst" in document["recommended_action"]
    assert validate_verdict(document) == []
    assert validate_document(document) == []


def test_failed_triage_has_no_label_and_needs_a_human():
    document = build_verdict(
        alert_id=9,
        triage_body={"ok": False, "needs_human": True, "errors": ["alert could not be mapped"], "result": None},
        model="triage-local",
        alert={"id": 9, "source": "fim"},
        triaged_at="2026-12-28T02:00:00Z",
    )
    assert document["ok"] is False
    assert document["label"] is None
    assert document["needs_human"] is True
    assert document["advisory"] is True
    assert validate_verdict(document) == []
