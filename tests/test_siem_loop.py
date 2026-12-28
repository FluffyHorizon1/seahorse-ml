"""SIEM loop: batching, retries, dedupe, bounded queue, write-back, review."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from triton_triage.analyst import AnalystError, handle_request, serve_analyst
from triton_triage.attack import AttackIndex
from triton_triage.cli import main
from triton_triage.client import LocalModelClient, ModelConfig
from triton_triage.siem_loop import BoundedQueue, Dedupe, LoopError, post_verdict, run_loop, with_retries
from triton_triage.verdict import validate_verdict

ROOT = Path(__file__).resolve().parents[1]
INDEX = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")
ALERTS = ROOT / "tests" / "fixtures" / "siem_loop_alerts.json"
TOKEN = "siem-token-must-not-leak"


class _Resp(io.BytesIO):
    def __init__(self, payload: bytes, status: int = 200):
        super().__init__(payload)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _reply(verdict: str = "suspicious", confidence: float = 0.6) -> dict:
    return {
        "verdict": verdict,
        "severity": "medium",
        "confidence": confidence,
        "attack_techniques": [],
        "summary": "Lab file change.",
        "evidence": ["integrity event"],
        "next_steps": ["Confirm the path"],
    }


def _client(verdict: str = "suspicious", confidence: float = 0.6) -> LocalModelClient:
    def opener(req, timeout):
        del req, timeout
        body = {"message": {"role": "assistant", "content": json.dumps(_reply(verdict, confidence))}, "eval_count": 1}
        return _Resp(json.dumps(body).encode())

    return LocalModelClient(ModelConfig(base_url="http://model.invalid", model="triage-local"), opener=opener)


class MockSiem:
    def __init__(self, alerts, *, fail_gets: int = 0, fail_posts: int = 0):
        self.alerts = alerts
        self.fail_gets = fail_gets
        self.fail_posts = fail_posts
        self.gets = 0
        self.posts: list[dict] = []
        self.methods: list[str] = []

    def opener(self, req, timeout):
        del timeout
        method = req.get_method()
        self.methods.append(method)
        if method == "GET":
            self.gets += 1
            if self.gets <= self.fail_gets:
                raise TimeoutError("temporary")
            return _Resp(json.dumps(self.alerts).encode())
        if method == "POST":
            if self.fail_posts > 0:
                self.fail_posts -= 1
                raise TimeoutError("temporary")
            payload = json.loads(req.data.decode("utf-8"))
            self.posts.append(payload)
            return _Resp(b'{"ok":true}', status=201)
        raise AssertionError(method)


def test_queue_drops_when_full():
    queue = BoundedQueue(2)
    assert queue.push("a") is True
    assert queue.push("b") is True
    assert queue.push("c") is False
    assert queue.dropped == 1
    assert queue.pop_batch(8) == ["a", "b"]


def test_dedupe_remembers_and_evicts():
    seen = Dedupe(2)
    assert seen.seen("1") is False
    assert seen.seen("1") is True
    assert seen.seen("2") is False
    assert seen.seen("3") is False
    assert seen.seen("1") is False


def test_retries_then_succeeds():
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise LoopError("temporary")
        return "ok"

    assert with_retries(flaky, attempts=3, sleeper=lambda _s: None) == "ok"
    assert calls["n"] == 3


def test_file_loop_dedupes_fail_closes_and_queues_review(tmp_path: Path):
    summary = run_loop(
        out_dir=tmp_path,
        client=_client(),
        index=INDEX,
        alerts_file=ALERTS,
        model="triage-local",
        sleeper=lambda _s: None,
    )
    assert summary["read"] == 4
    assert summary["duplicates"] == 1
    assert summary["wrote"] == 3
    assert summary["advisory"] is True
    assert summary["written_back"] == 0
    verdicts = [json.loads(line) for line in (tmp_path / "verdicts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(verdicts) == 3
    for document in verdicts:
        assert validate_verdict(document) == []
        assert document["advisory"] is True
        assert document["model"] == "triage-local"
        assert document["model_version"]
        assert document["explanation"]
        assert document["recommended_action"]
    failed = [row for row in verdicts if row["ok"] is False]
    assert len(failed) == 1
    assert failed[0]["needs_human"] is True
    review = [json.loads(line) for line in (tmp_path / "review.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(review) == summary["review"]
    assert all(row["needs_human"] is True for row in review)
    blob = (tmp_path / "verdicts.jsonl").read_text(encoding="utf-8")
    assert TOKEN not in blob
    assert "disposition" not in blob


def test_http_loop_retries_get_and_posts_verdicts(tmp_path: Path, monkeypatch):
    alerts = json.loads(ALERTS.read_text(encoding="utf-8"))
    mock = MockSiem(alerts, fail_gets=1)
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", "http://siem.invalid")
    monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
    summary = run_loop(
        out_dir=tmp_path,
        client=_client(),
        index=INDEX,
        opener=mock.opener,
        model="triage-local",
        write_back=True,
        sleeper=lambda _s: None,
    )
    assert mock.gets == 2
    assert summary["written_back"] == summary["wrote"]
    assert mock.posts
    for document in mock.posts:
        assert validate_verdict(document) == []
        assert document["advisory"] is True
    assert "POST" in mock.methods
    assert TOKEN not in (tmp_path / "verdicts.jsonl").read_text(encoding="utf-8")


def test_write_back_retries_a_temporary_post_failure(monkeypatch):
    mock = MockSiem([], fail_posts=1)
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", "http://siem.invalid")
    document = {
        "schema_version": "triton-verdict/1.0.0",
        "alert_id": 42,
        "ok": True,
        "label": "suspicious",
        "confidence": 0.6,
        "explanation": "Lab file change.",
        "recommended_action": "Advisory only. Confirm the path",
        "model": "triage-local",
        "model_version": "0.1.0",
        "severity": "medium",
        "attack_techniques": [],
        "needs_human": True,
        "advisory": True,
        "errors": [],
        "guardrails": [],
        "idempotency_key": "a" * 64,
        "triaged_at": "2026-12-28T02:00:00Z",
    }
    with_retries(
        lambda: post_verdict("http://siem.invalid", document, token=TOKEN, opener=mock.opener),
        attempts=3,
        sleeper=lambda _s: None,
    )
    assert len(mock.posts) == 1


def test_bounded_queue_records_overflow(tmp_path: Path):
    summary = run_loop(
        out_dir=tmp_path,
        client=_client(),
        index=INDEX,
        alerts_file=ALERTS,
        model="triage-local",
        queue_size=1,
        sleeper=lambda _s: None,
    )
    assert summary["accepted"] == 1
    assert summary["dropped"] == 2
    assert summary["wrote"] == 1


def test_confident_benign_is_not_queued_for_review(tmp_path: Path):
    one = tmp_path / "one.json"
    one.write_text(json.dumps([json.loads(ALERTS.read_text(encoding="utf-8"))[0]]), encoding="utf-8")
    summary = run_loop(
        out_dir=tmp_path / "out",
        client=_client("benign", 0.95),
        index=INDEX,
        alerts_file=one,
        model="triage-local",
        sleeper=lambda _s: None,
    )
    verdict = json.loads((tmp_path / "out" / "verdicts.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert verdict["label"] == "benign"
    assert verdict["needs_human"] is False
    assert summary["review"] == 0


def test_analyst_handler_is_read_only_and_requires_auth(tmp_path: Path):
    run_loop(out_dir=tmp_path, client=_client(), index=INDEX, alerts_file=ALERTS, model="triage-local", sleeper=lambda _s: None)
    status, _ctype, body = handle_request("GET", "/api/review", None, tmp_path, "analyst-token")
    assert status == 401
    status, _ctype, body = handle_request("POST", "/api/review", "Bearer analyst-token", tmp_path, "analyst-token")
    assert status == 405
    status, ctype, body = handle_request("GET", "/api/review", "Bearer analyst-token", tmp_path, "analyst-token")
    assert status == 200
    payload = json.loads(body)
    assert payload["read_only"] is True
    assert payload["advisory"] is True
    assert payload["items"]
    status, ctype, html = handle_request("GET", "/review", "Bearer analyst-token", tmp_path, "analyst-token")
    assert status == 200
    assert b"cannot close" in html
    assert b"<script>" not in html


def test_analyst_refuses_a_non_localhost_bind(tmp_path: Path):
    with pytest.raises(AnalystError, match="localhost"):
        serve_analyst(tmp_path, host="0.0.0.0", port=8091, token="analyst-token")


def test_cli_loop_requires_a_model_url(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.delenv("TRITON_BASE_URL", raising=False)
    code = main(["loop", "--alerts-file", str(ALERTS), "--out-dir", str(tmp_path)])
    assert code == 2
    assert "TRITON_BASE_URL" in capsys.readouterr().err


def test_loop_source_never_posts_a_disposition():
    source = (ROOT / "src" / "triton_triage" / "siem_loop.py").read_text(encoding="utf-8")
    assert "/api/alerts/disposition" not in source
    assert "set_alert_disposition" not in source
