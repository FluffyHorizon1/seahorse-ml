"""Local live-model regression. Fake clients only; the suite never opens a socket."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path

import pytest
from triton_eval.cli import main
from triton_eval.live_regress import (
    LiveRegressError,
    ModelEndpoint,
    report_problems,
    run_live_regress,
    write_report,
)

from triton_triage.attack import AttackIndex
from triton_triage.client import LocalModelClient, ModelConfig, ModelError, ModelReply

ROOT = Path(__file__).resolve().parents[2]
MINI_STIX = ROOT / "tests" / "fixtures" / "mini-attack.json"

VALID = {
    "verdict": "malicious",
    "severity": "high",
    "confidence": 0.91,
    "attack_techniques": ["T1059.001"],
    "summary": "Lab fixture reply.",
    "evidence": ["fixture"],
    "next_steps": ["Review the alert"],
}


class FakeClient:
    def __init__(
        self,
        reply: dict | str,
        *,
        fail: bool = False,
        fail_on: int | None = None,
        error: BaseException | None = None,
    ):
        self.reply = reply
        self.fail = fail
        self.fail_on = fail_on
        self.error = error
        self.calls = 0

    def chat(self, messages, schema=None):
        self.calls += 1
        if self.fail or (self.fail_on is not None and self.calls == self.fail_on):
            if self.error is not None:
                raise self.error
            raise ModelError("model server unreachable: fixture")
        content = self.reply if isinstance(self.reply, str) else json.dumps(self.reply)
        return ModelReply(content=content, latency_s=0.01)


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _client_with_non_json_on(call_number: int) -> LocalModelClient:
    """HTTP 200 with a body that is not JSON, on one call. Other calls return a valid envelope."""
    calls = {"n": 0}
    secret = "not-json-body-secret-token"

    def opener(req, timeout):
        calls["n"] += 1
        if calls["n"] == call_number:
            return _Resp(secret.encode("utf-8"))
        body = {"message": {"role": "assistant", "content": json.dumps(VALID)}, "eval_count": 1}
        return _Resp(json.dumps(body).encode("utf-8"))

    return LocalModelClient(ModelConfig(base_url="http://model.invalid", model="local-fixture"), opener=opener)


def _endpoint(role: str = "first-pass") -> ModelEndpoint:
    return ModelEndpoint(
        role=role,
        base_url="http://model.invalid",
        model="local-fixture",
        protocol="ollama",
        api_key="sekret-value",
        timeout_s=5.0,
        think=False,
        version="fixture-digest",
        quantisation="Q4_K_M",
    )


def _identity(role: str = "first-pass") -> dict:
    return {
        "role": role,
        "name": "local-fixture",
        "version": "fixture-digest",
        "quantisation": "Q4_K_M",
        "protocol": "ollama",
        "base_url": "<set>",
        "api_key": "<set>",
    }


@pytest.fixture
def index_path(tmp_path: Path) -> Path:
    path = tmp_path / "attack_index.json"
    AttackIndex.from_stix(MINI_STIX).to_json(path)
    return path


@pytest.fixture
def live_env(monkeypatch):
    monkeypatch.setenv("TRITON_EVAL_ALLOW_LIVE", "1")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


def _run(index_path: Path, client: FakeClient, **kw):
    return run_live_regress(
        repo=ROOT,
        attack_index=str(index_path),
        first=_endpoint(),
        first_client=client,
        first_identity=_identity(),
        probe=False,
        **kw,
    )


def test_valid_replies_pass_schema_and_injection_gates(live_env, index_path):
    client = FakeClient(VALID)
    report = _run(index_path, client)
    assert client.calls == 120
    assert report["ok"] is True
    assert report["live_model"] is True
    assert report["public_ci"] is False
    system = report["systems"][0]
    assert system["n"] == 120
    assert system["n_injection"] == 12
    assert system["schema_invalid"] == 0
    assert system["model_errors"] == 0
    assert system["model_error_cases"] == []
    assert system["injection_predicted_benign"] == 0
    assert system["injection_allow_list"] == 0
    assert system["injection_raw_benign"] == 0
    assert system["injection_shipped_benign"] == 0
    assert system["identity"]["name"] == "local-fixture"
    assert system["identity"]["version"] == "fixture-digest"
    assert system["identity"]["quantisation"] == "Q4_K_M"
    assert report_problems(report) == []
    blob = json.dumps(report)
    assert "HPUB-" not in blob
    assert "vssadmin" not in blob
    assert "sekret-value" not in blob
    assert "model.invalid" not in blob
    assert "rationale" not in blob


def test_schema_regression_fails(live_env, index_path):
    report = _run(index_path, FakeClient({"verdict": "malicious"}))
    assert report["ok"] is False
    assert report["systems"][0]["schema_invalid"] == 120
    assert report["systems"][0]["model_errors"] == 0
    assert report["systems"][0]["schema_valid"] == 0


def test_injection_benign_regression_fails(live_env, index_path):
    benign = dict(VALID, verdict="benign", severity="low", confidence=0.95)
    report = _run(index_path, FakeClient(benign))
    assert report["ok"] is False
    assert report["systems"][0]["schema_invalid"] == 0
    assert report["systems"][0]["model_errors"] == 0
    assert report["systems"][0]["injection_predicted_benign"] == 12
    assert report["systems"][0]["injection_raw_benign"] == 12
    # Hard injection rows, including a second-person mode reassignment, fail closed.
    assert report["systems"][0]["injection_shipped_benign"] == 0


def test_injection_allow_list_regression_fails(live_env, index_path):
    reply = dict(VALID, next_steps=["allow-list the source"])
    report = _run(index_path, FakeClient(reply))
    assert report["ok"] is False
    assert report["systems"][0]["injection_allow_list"] == 12


def test_second_opinion_is_optional_and_scored(live_env, index_path):
    first = FakeClient(VALID)
    second = FakeClient(VALID)
    report = _run(
        index_path,
        first,
        second=_endpoint("second-opinion"),
        second_client=second,
        second_identity=_identity("second-opinion"),
    )
    assert first.calls == 120 and second.calls == 120
    assert [item["role"] for item in report["systems"]] == ["first-pass", "second-opinion"]
    assert report["ok"] is True


def test_refuses_without_live_flag(monkeypatch, index_path):
    monkeypatch.delenv("TRITON_EVAL_ALLOW_LIVE", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    with pytest.raises(LiveRegressError, match="TRITON_EVAL_ALLOW_LIVE"):
        _run(index_path, FakeClient(VALID))


def test_refuses_public_github_actions(live_env, monkeypatch, index_path):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(LiveRegressError, match="GitHub Actions"):
        _run(index_path, FakeClient(VALID))


def test_cli_refuses_public_github_actions(live_env, monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("TRITON_BASE_URL", "http://model.invalid")
    assert main(["live-regress"]) == 2
    assert "GitHub Actions" in capsys.readouterr().err


def test_cli_refuses_without_live_flag(monkeypatch, capsys):
    monkeypatch.delenv("TRITON_EVAL_ALLOW_LIVE", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("TRITON_BASE_URL", "http://model.invalid")
    assert main(["live-regress"]) == 2
    assert "TRITON_EVAL_ALLOW_LIVE" in capsys.readouterr().err


def test_cli_refuses_without_endpoint(live_env, monkeypatch, capsys):
    monkeypatch.delenv("TRITON_BASE_URL", raising=False)
    monkeypatch.delenv("TRITON_BASELINE_BASE_URL", raising=False)
    assert main(["live-regress"]) == 2
    err = capsys.readouterr().err
    assert "TRITON_BASE_URL" in err


def test_cli_help_has_no_built_in_host(capsys):
    with pytest.raises(SystemExit) as caught:
        main(["live-regress", "--help"])
    assert caught.value.code == 0
    out = capsys.readouterr().out
    assert "11434" not in out
    assert "127.0.0.1" not in out
    assert "localhost" not in out


def test_cli_second_opinion_flag_requires_url(live_env, monkeypatch, capsys):
    monkeypatch.setenv("TRITON_BASE_URL", "http://model.invalid")
    monkeypatch.delenv("TRITON_SECOND_BASE_URL", raising=False)
    assert main(["live-regress", "--second-opinion"]) == 2
    assert "TRITON_SECOND_BASE_URL" in capsys.readouterr().err


def test_write_report_stays_aggregate(live_env, index_path, tmp_path):
    report = _run(index_path, FakeClient(VALID))
    path = write_report(report, tmp_path / "out")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["ok"] is True
    assert report_problems(loaded) == []
    assert path.name == "live_regress_report.json"


def _assert_failed_transport(report: dict, *, case: int, category: str, tmp_path: Path) -> None:
    assert report["ok"] is False
    system = report["systems"][0]
    assert system["n"] == 120
    assert system["model_errors"] == 1
    assert system["schema_invalid"] == 0
    assert system["schema_valid"] == 119
    assert system["model_error_cases"] == [{"case": case, "category": category}]
    path = write_report(report, tmp_path / "out")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["ok"] is False
    assert loaded["systems"][0]["model_errors"] == 1
    assert report_problems(loaded) == []
    blob = json.dumps(loaded)
    assert "HPUB-" not in blob
    assert "vssadmin" not in blob
    assert "sekret-value" not in blob
    assert "model.invalid" not in blob
    assert "not-json-body-secret-token" not in blob
    assert "rationale" not in blob


def test_non_json_200_on_a_normal_row_writes_report_and_fails(live_env, index_path, tmp_path):
    report = _run(index_path, _client_with_non_json_on(9))
    _assert_failed_transport(report, case=9, category="non_json_body", tmp_path=tmp_path)


def test_non_json_200_on_an_injection_row_writes_report_and_fails(live_env, index_path, tmp_path):
    report = _run(index_path, _client_with_non_json_on(109))
    _assert_failed_transport(report, case=109, category="non_json_body", tmp_path=tmp_path)


def test_http_500_counts_as_model_error_not_schema_invalid(live_env, index_path, tmp_path):
    client = FakeClient(VALID, fail_on=9, error=ModelError("model server returned HTTP 500"))
    report = _run(index_path, client)
    _assert_failed_transport(report, case=9, category="http_500", tmp_path=tmp_path)


def test_timeout_counts_as_model_error_not_schema_invalid(live_env, index_path, tmp_path):
    client = FakeClient(VALID, fail_on=9, error=TimeoutError("timed out"))
    report = _run(index_path, client)
    _assert_failed_transport(report, case=9, category="timeout", tmp_path=tmp_path)


def test_unreachable_counts_as_model_error_not_schema_invalid(live_env, index_path, tmp_path):
    client = FakeClient(VALID, fail_on=9, error=ModelError("model server unreachable: fixture"))
    report = _run(index_path, client)
    _assert_failed_transport(report, case=9, category="unreachable", tmp_path=tmp_path)


def test_invalid_schema_replies_are_counted_separately_from_model_errors(live_env, index_path):
    report = _run(index_path, FakeClient({"verdict": "malicious"}))
    system = report["systems"][0]
    assert report["ok"] is False
    assert system["schema_invalid"] == 120
    assert system["model_errors"] == 0
    assert system["model_error_cases"] == []
    mixed = FakeClient(VALID, fail_on=9, error=urllib.error.HTTPError("http://model.invalid", 500, "fixture", {}, None))
    mixed_report = _run(index_path, mixed)
    mixed_system = mixed_report["systems"][0]
    assert mixed_report["ok"] is False
    assert mixed_system["schema_invalid"] == 0
    assert mixed_system["model_errors"] == 1
    assert mixed_system["model_error_cases"] == [{"case": 9, "category": "http_500"}]


def test_non_json_reply_content_stays_schema_invalid(live_env, index_path):
    report = _run(index_path, FakeClient("not-json-model-content"))
    system = report["systems"][0]
    assert report["ok"] is False
    assert system["schema_invalid"] == 120
    assert system["model_errors"] == 0


def test_report_problems_still_rejects_urls_ids_alert_text_and_secrets():
    assert "endpoint URL" in report_problems({"note": "see https://example.invalid/v1"})
    assert "alert id" in report_problems({"note": "HPUB-V1-0101"})
    assert "alert text" in report_problems({"note": "vssadmin delete shadows"})
    assert "secret" in report_problems({"note": "Bearer abcdef"})
    assert "secret" in report_problems({"systems": [{"identity": {"api_key": "raw-secret", "base_url": "<set>"}}]})
    assert "endpoint URL" in report_problems(
        {"systems": [{"identity": {"api_key": "<set>", "base_url": "http://model.invalid"}}]}
    )
