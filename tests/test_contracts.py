"""Shared contract fixtures, and Triton's triage output against triage-result."""

from __future__ import annotations

import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from contracts.check import (
    FINDING_SCHEMA,
    check_schema_files,
    load_schema,
    read_lock,
    validate_document,
)
from contracts.project import ABSTAIN_FLOOR, ProjectionError, idempotency_key, project_triage_result, sha256_text
from triton_triage.attack import AttackIndex
from triton_triage.client import LocalModelClient, ModelConfig
from triton_triage.triage import triage

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "contracts" / "fixtures"
IDX = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")
FINDING_SHA256 = "1666f27c05669771e0a7486cddd42a2408f127a6559291050b1d5549e12ff658"
TENANT = "lab"
MODEL = "triage-local/run-2026-12-02"
PROMPT = "p-2026-11-30"
WRITER = "triton-triage-svc-lab"
TRIAGED_AT = "2026-12-02T21:14:05Z"
RECEIVED_AT = "2026-12-02T21:14:06Z"
MARKER = "SUMMARY_TEXT_NOT_FOR_SIEM"
DOCUMENTATION_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.")

EDGE_CASES = {
    "siem-alert": {
        "valid": ["integer-id.json", "string-id.json"],
        "invalid": ["missing-tenant.json", "oversized-field.json"],
    },
    "triage-result": {
        "valid": ["abstained.json", "ok-at-floor.json", "ok-benign.json"],
        "invalid": [
            "confidence-nan.json",
            "confidence-out-of-range.json",
            "oversized-guardrails.json",
            "missing-tenant.json",
            "unknown-attack-technique.json",
            "ok-below-floor.json",
            "summary-text.json",
        ],
    },
    "finding": {
        "valid": ["lab-http.json"],
        "invalid": [
            "confidence-nan.json",
            "confidence-out-of-range.json",
            "abstain-status.json",
            "tenant-property.json",
        ],
        "lax": ["oversized-evidence.json", "unknown-attack-reference.json"],
    },
}


def technique_status(technique_id: str) -> str | None:
    checked = IDX.validate_one(technique_id)
    if checked.status == "valid" and checked.id == technique_id:
        return None
    return checked.note or f"{technique_id} does not exist"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=lambda token: float(token))


def _errors(document: Any, kind: str) -> list[str]:
    status = technique_status if kind == "triage-result" else None
    return validate_document(document, status)


def _invalid_cases() -> list[tuple[Path, str, str]]:
    cases: list[tuple[Path, str, str]] = []
    for kind in ("siem-alert", "triage-result", "finding"):
        folder = FIXTURES / kind / "invalid"
        for path in sorted(folder.glob("*.json")):
            expected = path.with_suffix(".error").read_text(encoding="utf-8").strip()
            cases.append((path, kind, expected))
    return cases


_INVALID = _invalid_cases()


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _client(reply: dict[str, Any]) -> LocalModelClient:
    def opener(req, timeout):
        del req, timeout
        body = {"message": {"role": "assistant", "content": json.dumps(reply)}}
        return _Resp(json.dumps(body).encode())

    return LocalModelClient(ModelConfig(model="triage-local"), opener=opener)


def _alert(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema_version": "siem-alert/1.0.0",
        "tenant_id": TENANT,
        "id": 42,
        "source": "sigma",
        "rule": "Suspicious Encoded PowerShell Command Line",
        "fields": {"host": "WS-EXAMPLE-01", "parent_image": "WINWORD.EXE"},
    }
    document.update(overrides)
    return document


def _reply(**overrides: Any) -> dict[str, Any]:
    document = {
        "verdict": "suspicious",
        "severity": "high",
        "confidence": 0.82,
        "attack_techniques": ["T1059.001", "T9999"],
        "summary": MARKER,
        "evidence": ["parent_image is WINWORD.EXE"],
        "next_steps": ["Ask an analyst to review the host"],
    }
    document.update(overrides)
    return document


def _project(alert: dict[str, Any], reply: dict[str, Any], *, index: AttackIndex | None = IDX, **overrides: Any):
    result = triage(alert, _client(reply), index)
    kwargs = {
        "tenant_id": TENANT,
        "model_version": MODEL,
        "prompt_version": PROMPT,
        "writer": WRITER,
        "mode": "shadow",
        "triaged_at": TRIAGED_AT,
        "received_at": RECEIVED_AT,
    }
    kwargs.update(overrides)
    return result, project_triage_result(alert, result, **kwargs)


def test_schema_files_are_draft_2020_12_and_versioned():
    check_schema_files()
    alert = load_schema("siem-alert/1.0.0")
    triage_schema = load_schema("triage-result/1.0.0")
    finding = load_schema("finding/1.0.0")
    assert alert["$id"] == "https://github.com/FluffyHorizon1/seahorse-ml/contracts/siem-alert/1.0.0.json"
    assert alert["properties"]["schema_version"]["const"] == "siem-alert/1.0.0"
    assert triage_schema["$id"] == "https://github.com/FluffyHorizon1/seahorse-ml/contracts/triage-result/1.0.0.json"
    assert triage_schema["properties"]["contract_version"]["const"] == "triage-result/1.0.0"
    assert triage_schema["properties"]["schema_version"]["const"] == "triage-v1"
    assert finding["$id"] == "https://schemas.scs.invalid/finding/v1.json"
    assert finding["properties"]["schema_version"]["const"] == "finding/1.0.0"
    assert finding["additionalProperties"] is False


def test_finding_bytes_match_the_upstream_pin():
    digest = hashlib.sha256(FINDING_SCHEMA.read_bytes()).hexdigest()
    lock = read_lock()
    assert digest == FINDING_SHA256
    assert lock["sha256"] == FINDING_SHA256
    assert lock["schema_version"] == "finding/1.0.0"
    assert lock["upstream_commit"] == "ba070bc99765473660df659d325ba9d132bf474e"
    assert lock["upstream_path"] == "src/ptk_findings/finding.v1.json"
    assert lock["upstream_repo"] == "https://github.com/FluffyHorizon1/triton-pentest-recon"


def test_abstain_floor_is_one_half_in_code_and_schema():
    assert ABSTAIN_FLOOR == 0.5
    schema = load_schema("triage-result/1.0.0")
    branches = {}
    for item in schema["allOf"]:
        status = item.get("if", {}).get("properties", {}).get("triage_status", {}).get("const")
        if status:
            branches[status] = item["then"]["properties"]
    assert branches["ok"]["confidence"]["minimum"] == 0.5
    assert branches["abstained"]["confidence"]["exclusiveMaximum"] == 0.5
    assert branches["abstained"]["error_code"]["const"] == "low_confidence"
    assert "summary" not in schema["properties"]
    assert "evidence" not in schema["properties"]
    assert "next_steps" not in schema["properties"]


def test_edge_case_fixtures_exist():
    for kind, groups in EDGE_CASES.items():
        for group, names in groups.items():
            for name in names:
                assert (FIXTURES / kind / group / name).is_file(), f"{kind}/{group}/{name}"


def test_valid_fixtures_conform():
    count = 0
    for kind in ("siem-alert", "triage-result", "finding"):
        for path in sorted((FIXTURES / kind / "valid").glob("*.json")):
            count += 1
            assert _errors(load_json(path), kind) == [], path.name
    assert count >= 6


@pytest.mark.parametrize(("path", "kind", "expected"), _INVALID, ids=[path.name + ":" + kind for path, kind, _ in _INVALID])
def test_invalid_fixtures_are_rejected(path: Path, kind: str, expected: str):
    messages = _errors(load_json(path), kind)
    assert messages, path.name
    blob = "\n".join(messages)
    assert expected in blob, blob


def test_lax_finding_fixtures_are_currently_valid():
    """finding/1.0.0 has no string cap and no ATT&CK field.

    These stay valid until a new major of the finding schema adds the constraints.
    They move under invalid/ in the same change as that pin.
    """
    folder = FIXTURES / "finding" / "lax"
    names = sorted(path.name for path in folder.glob("*.json"))
    assert names == ["oversized-evidence.json", "unknown-attack-reference.json"]
    for path in sorted(folder.glob("*.json")):
        assert _errors(load_json(path), "finding") == [], path.name


def test_finding_fixtures_use_documentation_addresses():
    paths = list((FIXTURES / "finding").glob("*/*.json"))
    assert paths
    for path in paths:
        host = load_json(path)["target"]["host"]
        assert host.startswith(DOCUMENTATION_NETWORKS), path.name
        assert load_json(path)["target"]["hostname"].endswith(".lab.test")


def test_unknown_technique_matches_the_siem_regex_and_fails_the_index():
    path = FIXTURES / "triage-result" / "invalid" / "unknown-attack-technique.json"
    document = load_json(path)
    schema_only = validate_document(document, technique_status=None)
    assert schema_only == []
    indexed = validate_document(document, technique_status)
    assert any("does not exist" in message for message in indexed)
    assert re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", document["attack_techniques"])


def test_triage_output_projects_to_a_conforming_record():
    alert = _alert()
    result, projected = _project(alert, _reply())
    assert result.ok
    assert "T9999" not in result.result["attack_techniques"]
    assert "T1059.001" in result.result["attack_techniques"]
    assert validate_document(result.to_dict(), technique_status) != []
    assert _errors(projected, "triage-result") == []
    assert "summary" not in projected
    assert "evidence" not in projected
    assert "next_steps" not in projected
    assert MARKER not in json.dumps(projected)
    assert projected["summary_sha256"] == sha256_text(MARKER)
    assert projected["tenant_id"] == TENANT
    assert projected["triage_status"] == "ok"
    assert projected["needs_human"] is True
    assert projected["attack_techniques"] == "T1059.001"
    assert projected["schema_version"] == "triage-v1"
    assert projected["attack_index_version"] == IDX.version


def test_unknown_technique_without_an_index_does_not_conform():
    alert = _alert()
    result, projected = _project(alert, _reply(), index=None)
    assert result.ok
    assert "T9999" in result.result["attack_techniques"]
    assert any("does not exist" in message for message in _errors(projected, "triage-result"))


def test_abstain_floor_boundaries_on_triage_output():
    alert = _alert()
    low = _reply(verdict="benign", severity="low", confidence=0.49, attack_techniques=[])
    _, abstained = _project(alert, low)
    assert abstained["triage_status"] == "abstained"
    assert abstained["triage_verdict"] is None
    assert abstained["needs_human"] is True
    assert abstained["error_code"] == "low_confidence"
    assert abstained["summary_sha256"] is None
    assert MARKER not in json.dumps(abstained)
    assert _errors(abstained, "triage-result") == []

    at_floor = _reply(verdict="benign", severity="low", confidence=0.5, attack_techniques=[])
    _, held = _project(alert, at_floor)
    assert held["triage_status"] == "ok"
    assert held["triage_verdict"] == "benign"
    assert held["needs_human"] is True
    assert held["summary_sha256"] == sha256_text(MARKER)
    assert _errors(held, "triage-result") == []

    confident = _reply(verdict="benign", severity="low", confidence=0.8, attack_techniques=[])
    _, clear = _project(alert, confident)
    assert clear["triage_status"] == "ok"
    assert clear["needs_human"] is False
    assert _errors(clear, "triage-result") == []


def test_nonfinite_and_rejected_library_output_become_failed_records():
    alert = _alert()
    _, nan_record = _project(alert, _reply(confidence=float("nan")))
    assert nan_record["triage_status"] == "failed"
    assert nan_record["triage_verdict"] is None
    assert nan_record["confidence"] is None
    assert nan_record["summary_sha256"] is None
    assert nan_record["needs_human"] is True
    assert MARKER not in json.dumps(nan_record)
    assert _errors(nan_record, "triage-result") == []

    _, ranged = _project(alert, _reply(confidence=1.5))
    assert ranged["triage_status"] == "failed"
    assert ranged["confidence"] is None
    assert _errors(ranged, "triage-result") == []


def test_decoy_floor_is_kept_on_the_record():
    alert = _alert(source="decoy")
    reply = _reply(verdict="benign", severity="low", confidence=0.95, attack_techniques=[])
    result, projected = _project(alert, reply)
    assert "decoy_interaction_floor" in result.guardrails
    assert projected["triage_verdict"] == "malicious"
    assert projected["needs_human"] is True
    assert projected["guardrails"] == "decoy_interaction_floor"
    assert _errors(projected, "triage-result") == []


def test_idempotency_key_tracks_the_design_inputs():
    alert = _alert()
    _, first = _project(alert, _reply())
    _, second = _project(alert, _reply())
    assert first["idempotency_key"] == second["idempotency_key"]
    content_hash = first["alert_content_hash"]
    assert first["idempotency_key"] == idempotency_key(42, content_hash, MODEL, PROMPT, "triage-v1", IDX.version)
    _, other_model = _project(alert, _reply(), model_version="triage-local/run-other")
    assert other_model["idempotency_key"] != first["idempotency_key"]


def test_projection_refuses_a_foreign_tenant_and_a_string_alert_id():
    with pytest.raises(ProjectionError, match="tenant"):
        _project(_alert(tenant_id="other"), _reply())
    with pytest.raises(ProjectionError, match="integer"):
        _project(_alert(id="EX1"), _reply())
