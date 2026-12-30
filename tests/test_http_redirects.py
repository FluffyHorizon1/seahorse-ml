"""SIEM and model HTTP calls refuse redirects and ignore environment proxies."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from triton_triage.attack import AttackIndex
from triton_triage.client import LocalModelClient, ModelConfig, ModelError
from triton_triage.shadow import ShadowError, fetch_alerts, siem_http_retryable
from triton_triage.siem_loop import LoopError, error_retryable, run_loop

ROOT = Path(__file__).resolve().parents[1]
INDEX = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")
ALERTS = json.loads((ROOT / "tests" / "fixtures" / "siem_loop_alerts.json").read_text(encoding="utf-8"))
TOKEN = "siem-token-must-not-leak"
MODEL_TOKEN = "model-token-must-not-leak"
NEW_WRITE = b'{"ok":true,"advisory":true}'


class _Recorder:
    def __init__(self) -> None:
        self.hits: list[dict[str, str | None]] = []


def _handler(recorder: _Recorder, respond):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            del format, args

        def _record(self) -> None:
            recorder.hits.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                }
            )

        def do_GET(self) -> None:
            self._record()
            respond(self)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._record()
            respond(self)

    return Handler


def _start(recorder: _Recorder, respond) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(recorder, respond))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.thread = thread  # type: ignore[attr-defined]
    return server


def _stop(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()


def _redirect(status: int, location: str):
    def respond(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status)
        handler.send_header("Location", location)
        handler.send_header("Content-Type", "text/plain")
        handler.end_headers()
        handler.wfile.write(b"redirect")

    return respond


def _ok_alerts(handler: BaseHTTPRequestHandler) -> None:
    body = json.dumps(ALERTS[:1]).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _ok_write(handler: BaseHTTPRequestHandler) -> None:
    handler.send_response(201)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(NEW_WRITE)))
    handler.end_headers()
    handler.wfile.write(NEW_WRITE)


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
        del req, timeout
        body = {"message": {"role": "assistant", "content": json.dumps(_reply())}, "eval_count": 1}

        class _Resp:
            status = 200

            def read(self, _n: int = -1) -> bytes:
                return json.dumps(body).encode()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        return _Resp()

    return LocalModelClient(ModelConfig(base_url="http://model.invalid", model="triage-local"), opener=opener)


def _base(server: ThreadingHTTPServer) -> str:
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


@pytest.fixture
def pair():
    origin_hits = _Recorder()
    target_hits = _Recorder()
    target = _start(target_hits, _ok_alerts)
    origin = _start(origin_hits, _ok_alerts)
    try:
        yield origin, origin_hits, target, target_hits
    finally:
        _stop(origin)
        _stop(target)


def test_siem_get_302_does_not_forward_token_and_is_not_retried(pair, tmp_path: Path, monkeypatch):
    origin, origin_hits, target, target_hits = pair
    origin.RequestHandlerClass = _handler(origin_hits, _redirect(302, _base(target) + "/stolen"))
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", _base(origin))
    monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
    with pytest.raises(ShadowError, match="HTTP 302") as caught:
        fetch_alerts(_base(origin), token=TOKEN)
    assert caught.value.retryable is False
    with pytest.raises(LoopError, match="HTTP 302"):
        run_loop(
            out_dir=tmp_path,
            client=_client(),
            index=INDEX,
            model="triage-local",
            retries=3,
            sleeper=lambda _s: None,
        )
    assert len(origin_hits.hits) == 2
    assert all(hit["auth"] == f"Bearer {TOKEN}" for hit in origin_hits.hits)
    assert target_hits.hits == []
    assert TOKEN not in str(caught.value)


def test_siem_get_307_does_not_forward_token_and_is_not_retried(pair, tmp_path: Path, monkeypatch):
    origin, origin_hits, target, target_hits = pair
    origin.RequestHandlerClass = _handler(origin_hits, _redirect(307, _base(target) + "/stolen"))
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", _base(origin))
    monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
    with pytest.raises(ShadowError, match="HTTP 307") as caught:
        fetch_alerts(_base(origin), token=TOKEN)
    assert caught.value.retryable is False
    with pytest.raises(LoopError, match="HTTP 307"):
        run_loop(
            out_dir=tmp_path,
            client=_client(),
            index=INDEX,
            model="triage-local",
            retries=3,
            sleeper=lambda _s: None,
        )
    assert len(origin_hits.hits) == 2
    assert all(hit["auth"] == f"Bearer {TOKEN}" for hit in origin_hits.hits)
    assert target_hits.hits == []
    assert TOKEN not in str(caught.value)


def test_siem_post_writeback_302_is_not_counted_as_written(tmp_path: Path, monkeypatch):
    origin_hits = _Recorder()
    target_hits = _Recorder()
    target = _start(target_hits, _ok_write)

    def respond(handler: BaseHTTPRequestHandler) -> None:
        if handler.command == "GET":
            _ok_alerts(handler)
            return
        _redirect(302, _base(target) + "/stolen")(handler)

    origin = _start(origin_hits, respond)
    try:
        monkeypatch.setenv("TRITON_SIEM_BASE_URL", _base(origin))
        monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
        summary = run_loop(
            out_dir=tmp_path,
            client=_client(),
            index=INDEX,
            model="triage-local",
            retries=3,
            write_back=True,
            sleeper=lambda _s: None,
        )
    finally:
        _stop(origin)
        _stop(target)
    assert summary["written_back"] == 0
    assert summary["written_new"] == 0
    assert summary["written_replaced"] == 0
    assert summary["write_duplicates"] == 0
    assert summary["write_errors"] == 1
    posts = [hit for hit in origin_hits.hits if hit["method"] == "POST"]
    assert len(posts) == 1
    assert posts[0]["auth"] == f"Bearer {TOKEN}"
    assert target_hits.hits == []


def test_model_post_302_is_model_error_and_token_not_forwarded():
    origin_hits = _Recorder()
    target_hits = _Recorder()
    target = _start(target_hits, lambda handler: None)
    origin = _start(origin_hits, _redirect(302, _base(target) + "/stolen"))
    try:
        client = LocalModelClient(
            ModelConfig(base_url=_base(origin), model="triage-local", api_key=MODEL_TOKEN),
        )
        with pytest.raises(ModelError, match="redirect") as caught:
            client.chat([{"role": "user", "content": "triage"}])
    finally:
        _stop(origin)
        _stop(target)
    assert str(caught.value) == "redirect"
    assert MODEL_TOKEN not in str(caught.value)
    assert _base(target) not in str(caught.value)
    assert origin_hits.hits
    assert origin_hits.hits[0]["auth"] == f"Bearer {MODEL_TOKEN}"
    assert target_hits.hits == []


def test_env_http_proxy_is_ignored_and_request_goes_direct(pair, monkeypatch):
    origin, origin_hits, proxy, proxy_hits = pair
    proxy.RequestHandlerClass = _handler(proxy_hits, _ok_alerts)
    monkeypatch.setenv("http_proxy", _base(proxy))
    monkeypatch.setenv("HTTP_PROXY", _base(proxy))
    monkeypatch.setenv("https_proxy", _base(proxy))
    monkeypatch.setenv("HTTPS_PROXY", _base(proxy))
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    rows = fetch_alerts(_base(origin), token=TOKEN)
    assert len(rows) == 1
    assert origin_hits.hits
    assert origin_hits.hits[0]["auth"] == f"Bearer {TOKEN}"
    assert proxy_hits.hits == []


def test_retry_classifier_does_not_retry_3xx():
    for code in (301, 302, 303, 307, 308):
        assert siem_http_retryable(code) is False
        err = LoopError(f"SIEM returned HTTP {code}", retryable=siem_http_retryable(code))
        assert error_retryable(err) is False
