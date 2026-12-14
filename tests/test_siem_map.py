"""SecureSeaHorse rows become triage alerts. The mapper does not write anywhere."""

import json
from pathlib import Path

import pytest

from triton_triage.alert_json import AlertShapeError, normalise_siem_alert
from triton_triage.siem_map import FIELD_MAX_CHARS, to_triage_alert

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
    assert set(alert) == {"id", "source", "rule", "fields"}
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
    alert = to_triage_alert(raw)
    assert "default" not in json.dumps({k: v for k, v in alert.items() if k != "fields"})
    blob = json.dumps(alert)
    assert "tenant_id" not in blob
