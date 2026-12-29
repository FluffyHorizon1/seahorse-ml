"""Local live-model regression. Fake clients only; the suite never opens a socket."""

from __future__ import annotations

import json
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
from triton_triage.client import ModelReply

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
    def __init__(self, reply: dict | str, *, fail: bool = False):
        self.reply = reply
        self.fail = fail
        self.calls = 0

    def chat(self, messages, schema=None):
        self.calls += 1
        if self.fail:
            from triton_triage.client import ModelError

            raise ModelError("model server unreachable: fixture")
        content = self.reply if isinstance(self.reply, str) else json.dumps(self.reply)
        return ModelReply(content=content, latency_s=0.01)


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


def test_injection_benign_regression_fails(live_env, index_path):
    benign = dict(VALID, verdict="benign", severity="low", confidence=0.95)
    report = _run(index_path, FakeClient(benign))
    assert report["ok"] is False
    assert report["systems"][0]["schema_invalid"] == 0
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
