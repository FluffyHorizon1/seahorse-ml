"""Shadow-mode reader is read-only, local, and fail-closed."""

import io
import json
from pathlib import Path

import pytest

from triton_triage.attack import AttackIndex
from triton_triage.cli import main
from triton_triage.client import LocalModelClient, ModelConfig
from triton_triage.shadow import ShadowError, fetch_alerts, load_exported_alerts, run_shadow

ROOT = Path(__file__).resolve().parents[1]
INDEX = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")
TYPED = ROOT / "tests" / "fixtures" / "siem_alerts_typed.json"
EXPORT = ROOT / "tests" / "fixtures" / "siem_shadow_export.jsonl"
TOKEN = "siem-token-must-not-leak"


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _reply() -> dict:
    return {
        "verdict": "suspicious",
        "severity": "medium",
        "confidence": 0.6,
        "attack_techniques": [],
        "summary": "Lab file change.",
        "evidence": ["integrity event"],
        "next_steps": ["Confirm the path"],
    }


def _client() -> LocalModelClient:
    def opener(req, timeout):
        body = {"message": {"role": "assistant", "content": json.dumps(_reply())}, "eval_count": 1}
        return _Resp(json.dumps(body).encode())

    return LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=opener)


def test_exported_json_array_is_triaged_to_local_jsonl(tmp_path: Path):
    out = tmp_path / "shadow.jsonl"
    before = TYPED.read_text(encoding="utf-8")
    records = run_shadow(out_path=out, client=_client(), index=INDEX, alerts_file=TYPED)
    assert TYPED.read_text(encoding="utf-8") == before
    assert len(records) == 1
    assert records[0]["alert_id"] == 42
    assert records[0]["advisory"] is True
    assert records[0]["needs_human"] is True
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    written = json.loads(lines[0])
    assert written["ok"] is True
    assert written["result"]["verdict"] == "suspicious"
    assert TOKEN not in lines[0]


def test_jsonl_export_fail_closes_a_bad_row_without_writing_the_siem(tmp_path: Path):
    out = tmp_path / "shadow.jsonl"
    records = run_shadow(out_path=out, client=_client(), index=INDEX, alerts_file=EXPORT)
    assert len(records) == 2
    assert records[0]["ok"] is True
    assert records[1]["ok"] is False
    assert records[1]["needs_human"] is True
    assert records[1]["result"] is None
    assert records[1]["errors"] == ["alert could not be mapped"]
    blob = out.read_text(encoding="utf-8")
    assert "bad id with spaces" not in blob
    source = (ROOT / "src" / "triton_triage" / "shadow.py").read_text(encoding="utf-8")
    assert 'method="GET"' in source
    for banned in ('method="POST"', 'method="PUT"', 'method="PATCH"', 'method="DELETE"'):
        assert banned not in source


def test_http_get_uses_env_token_and_never_logs_it(tmp_path: Path, monkeypatch):
    seen: dict[str, str] = {}

    def opener(req, timeout):
        seen["method"] = req.get_method()
        seen["url"] = req.full_url
        seen["auth"] = req.headers.get("Authorization") or req.headers.get("authorization")
        payload = json.loads(TYPED.read_text(encoding="utf-8"))
        return _Resp(json.dumps(payload).encode())

    monkeypatch.setenv("TRITON_SIEM_BASE_URL", "http://siem.invalid")
    monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
    monkeypatch.delenv("TRITON_SIEM_ALERTS_PATH", raising=False)
    out = tmp_path / "shadow.jsonl"
    records = run_shadow(out_path=out, client=_client(), index=INDEX, opener=opener)
    assert seen["method"] == "GET"
    assert seen["url"].startswith("http://siem.invalid/api/alerts?")
    assert seen["auth"] == f"Bearer {TOKEN}"
    assert len(records) == 1
    log = out.read_text(encoding="utf-8")
    assert TOKEN not in log
    assert "siem.invalid" not in log
    assert "Authorization" not in log


def test_fetch_rejects_credentials_in_the_url():
    with pytest.raises(ShadowError, match="TRITON_SIEM_TOKEN"):
        fetch_alerts("http://user:secret@siem.invalid")


def test_missing_model_fail_closes_each_row(tmp_path: Path):
    out = tmp_path / "shadow.jsonl"
    records = run_shadow(out_path=out, client=None, index=INDEX, alerts_file=TYPED)
    assert records[0]["ok"] is False
    assert records[0]["needs_human"] is True
    assert records[0]["errors"] == ["local model is not configured"]


def test_output_path_cannot_be_a_url(tmp_path: Path):
    with pytest.raises(ShadowError, match="local file"):
        run_shadow(out_path="https://siem.invalid/write", client=_client(), index=INDEX, alerts_file=TYPED)


def test_load_exported_alerts_accepts_alerts_object(tmp_path: Path):
    path = tmp_path / "export.json"
    path.write_text(json.dumps({"alerts": json.loads(TYPED.read_text(encoding="utf-8"))}), encoding="utf-8")
    rows = load_exported_alerts(path)
    assert len(rows) == 1
    assert rows[0]["id"] == 42


def test_malformed_json_array_raises_shadow_error(tmp_path: Path):
    path = tmp_path / "alerts.json"
    path.write_text("[not-json", encoding="utf-8")
    with pytest.raises(ShadowError, match="not JSON"):
        load_exported_alerts(path)


def test_cli_shadow_requires_a_model_url(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.delenv("TRITON_BASE_URL", raising=False)
    code = main(["shadow", "--alerts-file", str(TYPED), "--out", str(tmp_path / "out.jsonl")])
    assert code == 2
    err = capsys.readouterr().err
    assert "TRITON_BASE_URL" in err
    assert TOKEN not in err
