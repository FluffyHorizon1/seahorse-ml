"""SecureSeaHorse rows become triage alerts. The mapper does not write anywhere."""

import json
from pathlib import Path

import pytest

from triton_triage.alert_json import (
    AlertShapeError,
    deception_floor_applies,
    deception_sensor_health,
    normalise_siem_alert,
)
from triton_triage.siem_map import (
    EXTRA_MAX_BYTES,
    EXTRA_MAX_KEYS,
    FIELD_MAX_CHARS,
    HEADER_MAX_CHARS,
    to_triage_alert,
)
from triton_triage.triage import apply_guardrails

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
CONTRACTS = ROOT / "contracts" / "fixtures" / "siem-alert" / "valid"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_legacy_row_maps_to_the_triage_shape():
    raw = _load(FIXTURES / "siem_alerts_legacy.json")[0]
    before = json.dumps(raw)
    alert = to_triage_alert(raw)
    assert json.dumps(raw) == before
    doc = normalise_siem_alert(raw)
    assert set(alert) == {"id", "source", "rule", "category", "fields"}
    assert alert["category"] is None
    assert alert["id"] == doc["id"]
    assert alert["source"] == doc["source"]
    assert alert["rule"] == doc["rule"]
    assert alert["fields"] == doc["fields"]
    assert "tenant_id" not in alert
    assert "disposition" not in alert
    assert "analyst_id" not in alert
    assert "device_id" not in alert


def test_deception_detail_stays_untrusted_and_is_not_a_write():
    raw = _load(CONTRACTS / "deception-command-attempt.json")
    alert = to_triage_alert(raw, tenant_id="default")
    assert alert["source"] == "chimera"
    assert alert["category"] == "deception.command.attempt"
    assert alert["rule"] == "deception.command.attempt"
    assert alert["detail"] == raw["detail"]
    assert alert["fields"]["description"] == "Lab command attempt"
    assert "tenant_id" not in alert


def test_unknown_fields_go_to_the_untrusted_section():
    raw = _load(FIXTURES / "siem_alerts_typed.json")[0]
    raw = dict(raw, user_agent="lab-agent", tenant_id="from-the-row")
    alert = to_triage_alert(raw, tenant_id="default")
    assert alert["fields"]["untrusted_extra"] == {"user_agent": "lab-agent"}
    assert "from-the-row" not in json.dumps(alert)


def test_over_long_untrusted_text_is_rejected():
    raw = _load(FIXTURES / "siem_alerts_typed.json")[0]
    raw = dict(raw, description="x" * (FIELD_MAX_CHARS + 1))
    with pytest.raises(AlertShapeError, match="longer than"):
        to_triage_alert(raw)
    nested = dict(raw, description="ok", user_agent="y" * (FIELD_MAX_CHARS + 1))
    with pytest.raises(AlertShapeError, match="untrusted_extra"):
        to_triage_alert(nested)


def test_row_tenant_is_not_copied_even_when_the_caller_passes_default():
    raw = _load(CONTRACTS / "string-id.json")
    raw = dict(raw, tenant_id="from-the-row")
    raw["fields"] = dict(raw["fields"], tenant_id="from-the-row")
    alert = to_triage_alert(raw, tenant_id="labtenant")
    blob = json.dumps(alert)
    assert "from-the-row" not in blob
    assert "labtenant" not in blob
    assert "tenant_id" not in blob
    assert "default" not in blob


def _base():
    return _load(CONTRACTS / "string-id.json")


def test_mapped_deception_keeps_the_floor_and_sensor_health_stays_exempt():
    command = _load(CONTRACTS / "deception-command-attempt.json")
    mapped = to_triage_alert(command, tenant_id="labtenant")
    assert mapped["category"] == "deception.command.attempt"
    assert deception_floor_applies(command) is True
    assert deception_floor_applies(mapped) is True
    out = {"verdict": "benign", "severity": "low", "evidence": [], "next_steps": []}
    applied = apply_guardrails(mapped, out, ("decoy", "deception"))
    assert "decoy_interaction_floor" in applied
    assert out["verdict"] == "malicious"
    assert out["severity"] == "medium"

    health = _load(CONTRACTS / "deception-sensor-health.json")
    mapped_health = to_triage_alert(health, tenant_id="labtenant")
    assert mapped_health["category"] == "deception.sensor.health"
    assert deception_sensor_health(mapped_health) is True
    assert deception_floor_applies(mapped_health) is False
    healthy = {"verdict": "benign", "severity": "low", "evidence": [], "next_steps": []}
    applied_health = apply_guardrails(mapped_health, healthy, ("decoy", "deception", "chimera"))
    assert "decoy_interaction_floor" not in applied_health
    assert healthy["verdict"] == "benign"


def test_header_length_and_types_fail_closed():
    ok = dict(_base(), source="s" * HEADER_MAX_CHARS, rule="s" * HEADER_MAX_CHARS)
    assert to_triage_alert(ok)["source"] == "s" * HEADER_MAX_CHARS
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), source="s" * (HEADER_MAX_CHARS + 1)))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), id="I" * (HEADER_MAX_CHARS + 1), rule="sigma"))
    long_category = "c" * (HEADER_MAX_CHARS + 1)
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), category=long_category, rule=long_category))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), id={"not": "an id"}))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), id=True))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), source=["sigma"]))
    with pytest.raises(AlertShapeError):
        to_triage_alert({})
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), source=""))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), detail=12345))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), description=["not", "a", "string"]))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), description={"nested": True}))
    with pytest.raises(AlertShapeError, match="finite"):
        to_triage_alert(dict(_base(), user_agent=float("nan")))
    with pytest.raises(AlertShapeError, match="finite"):
        to_triage_alert(dict(_base(), user_agent=float("inf")))
    with pytest.raises(AlertShapeError):
        to_triage_alert(dict(_base(), description=float("nan")))


def test_field_and_detail_boundaries():
    exact = dict(_base(), description="x" * FIELD_MAX_CHARS)
    exact["fields"] = dict(exact["fields"], description="x" * FIELD_MAX_CHARS)
    assert to_triage_alert(exact)["fields"]["description"] == "x" * FIELD_MAX_CHARS
    inside = "é" * 512
    assert len(inside.encode("utf-8")) == 1024
    mapped = to_triage_alert(dict(_base(), detail=inside))
    assert mapped["detail"] == inside
    over = inside + "é"
    with pytest.raises(AlertShapeError, match="1024"):
        to_triage_alert(dict(_base(), detail=over))


def test_extra_bounds_and_depth_fail_closed():
    raw = dict(_base(), note="ok")
    assert to_triage_alert(raw)["fields"]["untrusted_extra"] == {"note": "ok"}
    with pytest.raises(AlertShapeError, match="too long"):
        to_triage_alert(dict(_base(), **{"k" * 100_000: "v"}))
    many = {f"k{i}": "v" for i in range(EXTRA_MAX_KEYS + 1)}
    with pytest.raises(AlertShapeError, match="too many"):
        to_triage_alert(dict(_base(), **many))
    bulky = {f"k{i}": "y" * 4000 for i in range(20)}
    assert sum(len(v) for v in bulky.values()) > EXTRA_MAX_BYTES
    with pytest.raises(AlertShapeError, match="byte cap"):
        to_triage_alert(dict(_base(), **bulky))
    node: object = "leaf"
    for _ in range(5000):
        node = {"wrap": node}
    with pytest.raises(AlertShapeError, match="nested too deeply"):
        to_triage_alert(dict(_base(), nested=node))


def test_schema_rule_and_fields_mismatches_are_rejected():
    with pytest.raises(AlertShapeError, match="schema_version"):
        to_triage_alert(dict(_base(), schema_version="evil/9"))
    assert to_triage_alert(dict(_base(), schema_version="siem-alert/1.0.0"))["source"] == "sigma"
    with pytest.raises(AlertShapeError, match="rule"):
        to_triage_alert(dict(_base(), rule="not-derived"))
    with pytest.raises(AlertShapeError, match="fields"):
        bad_fields = dict(_base()["fields"], description="different text")
        to_triage_alert(dict(_base(), fields=bad_fields))
    triage_shaped = {"id": 1, "source": "x", "rule": "r", "fields": {"note": "hi"}}
    with pytest.raises(AlertShapeError):
        to_triage_alert(triage_shaped)


def test_mapping_is_deterministic_and_rejects_a_bad_tenant():
    raw = _base()
    before = json.dumps(raw)
    assert to_triage_alert(raw, tenant_id="labtenant") == to_triage_alert(raw, tenant_id="labtenant")
    assert json.dumps(raw) == before
    with pytest.raises(AlertShapeError, match="tenant_id"):
        to_triage_alert(raw, tenant_id="Not A Tenant")
