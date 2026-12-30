"""SIEM and model HTTP calls refuse redirects and ignore environment proxies."""

from __future__ import annotations

import http.client
import io
import json
from email.message import Message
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
ORIGIN = "http://siem.invalid"
TARGET = "http://redirect.invalid"
MODEL = "http://model.invalid"
PROXY = "http://proxy.invalid:8080"


class _FakeResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None, reason: str = "OK"):
        self.status = status
        self.code = status
        self.reason = reason
        self.msg = reason
        self._headers = Message()
        for key, value in (headers or {}).items():
            self._headers[key] = value
        self._fp = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._fp.read(n)

    def info(self) -> Message:
        return self._headers

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self._headers.get(name, default)

    def close(self) -> None:
        return None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeConn(http.client.HTTPConnection):
    def __init__(self, host, port=None, timeout=None, **kwargs):
        del kwargs
        super().__init__(host, port=port, timeout=timeout)
        self.sock = None
        self._response: _FakeResponse | None = None

    def connect(self) -> None:
        raise AssertionError("tests must not open a network connection")

    def request(self, method, url, body=None, headers=None, encode_chunked=False) -> None:
        del encode_chunked
        record = {
            "host": self.host,
            "method": method,
            "url": url,
            "headers": {str(key): str(value) for key, value in dict(headers or {}).items()},
            "body": body,
        }
        _FakeConn.hits.append(record)
        self._response = _FakeConn.router(record)

    def getresponse(self) -> _FakeResponse:
        assert self._response is not None
        return self._response

    hits: list[dict] = []
    router = staticmethod(lambda record: _FakeResponse(500, b"unconfigured"))


def _header(record: dict, name: str) -> str | None:
    wanted = name.lower()
    for key, value in record["headers"].items():
        if key.lower() == wanted:
            return value
    return None


def _install(monkeypatch, router) -> None:
    _FakeConn.hits = []
    _FakeConn.router = staticmethod(router)
    monkeypatch.setattr(http.client, "HTTPConnection", _FakeConn)
    monkeypatch.setattr(http.client, "HTTPSConnection", _FakeConn)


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

    return LocalModelClient(ModelConfig(base_url=MODEL, model="triage-local"), opener=opener)


def _alerts_ok() -> _FakeResponse:
    return _FakeResponse(200, json.dumps(ALERTS[:1]).encode("utf-8"), {"Content-Type": "application/json"})


def _redirect(status: int) -> _FakeResponse:
    return _FakeResponse(status, b"redirect", {"Location": TARGET + "/stolen"}, reason="Found")


def _target_hits() -> list[dict]:
    return [hit for hit in _FakeConn.hits if "redirect.invalid" in hit["host"] or "proxy.invalid" in hit["host"]]


def test_siem_get_302_does_not_forward_token_and_is_not_retried(tmp_path: Path, monkeypatch):
    def router(record):
        if "redirect.invalid" in record["host"]:
            return _alerts_ok()
        return _redirect(302)

    _install(monkeypatch, router)
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", ORIGIN)
    monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
    with pytest.raises(ShadowError, match="HTTP 302") as caught:
        fetch_alerts(ORIGIN, token=TOKEN)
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
    origin_hits = [hit for hit in _FakeConn.hits if hit["host"].startswith("siem.invalid")]
    assert len(origin_hits) == 2
    assert all(_header(hit, "Authorization") == f"Bearer {TOKEN}" for hit in origin_hits)
    assert _target_hits() == []
    assert TOKEN not in str(caught.value)


def test_siem_get_307_does_not_forward_token_and_is_not_retried(tmp_path: Path, monkeypatch):
    def router(record):
        if "redirect.invalid" in record["host"]:
            return _alerts_ok()
        return _redirect(307)

    _install(monkeypatch, router)
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", ORIGIN)
    monkeypatch.setenv("TRITON_SIEM_TOKEN", TOKEN)
    with pytest.raises(ShadowError, match="HTTP 307") as caught:
        fetch_alerts(ORIGIN, token=TOKEN)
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
    origin_hits = [hit for hit in _FakeConn.hits if hit["host"].startswith("siem.invalid")]
    assert len(origin_hits) == 2
    assert all(_header(hit, "Authorization") == f"Bearer {TOKEN}" for hit in origin_hits)
    assert _target_hits() == []
    assert TOKEN not in str(caught.value)


def test_siem_post_writeback_302_is_not_counted_as_written(tmp_path: Path, monkeypatch):
    def router(record):
        if "redirect.invalid" in record["host"]:
            return _FakeResponse(201, NEW_WRITE, {"Content-Type": "application/json"})
        if record["method"] == "GET":
            return _alerts_ok()
        return _redirect(302)

    _install(monkeypatch, router)
    monkeypatch.setenv("TRITON_SIEM_BASE_URL", ORIGIN)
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
    assert summary["written_back"] == 0
    assert summary["written_new"] == 0
    assert summary["written_replaced"] == 0
    assert summary["write_duplicates"] == 0
    assert summary["write_errors"] == 1
    posts = [hit for hit in _FakeConn.hits if hit["method"] == "POST"]
    assert len(posts) == 1
    assert _header(posts[0], "Authorization") == f"Bearer {TOKEN}"
    assert _target_hits() == []


def test_model_post_302_is_model_error_and_token_not_forwarded(monkeypatch):
    def router(record):
        if "redirect.invalid" in record["host"]:
            return _FakeResponse(200, b"{}")
        return _redirect(302)

    _install(monkeypatch, router)
    client = LocalModelClient(ModelConfig(base_url=MODEL, model="triage-local", api_key=MODEL_TOKEN))
    with pytest.raises(ModelError, match="redirect") as caught:
        client.chat([{"role": "user", "content": "triage"}])
    assert str(caught.value) == "redirect"
    assert caught.value.category == "redirect"
    assert MODEL_TOKEN not in str(caught.value)
    assert TARGET not in str(caught.value)
    origin_hits = [hit for hit in _FakeConn.hits if hit["host"].startswith("model.invalid")]
    assert origin_hits
    assert _header(origin_hits[0], "Authorization") == f"Bearer {MODEL_TOKEN}"
    assert _target_hits() == []


def test_env_http_proxy_is_ignored_and_request_goes_direct(monkeypatch):
    def router(record):
        if "proxy.invalid" in record["host"]:
            return _alerts_ok()
        return _alerts_ok()

    _install(monkeypatch, router)
    monkeypatch.setenv("http_proxy", PROXY)
    monkeypatch.setenv("HTTP_PROXY", PROXY)
    monkeypatch.setenv("https_proxy", PROXY)
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    rows = fetch_alerts(ORIGIN, token=TOKEN)
    assert len(rows) == 1
    origin_hits = [hit for hit in _FakeConn.hits if hit["host"].startswith("siem.invalid")]
    assert origin_hits
    assert _header(origin_hits[0], "Authorization") == f"Bearer {TOKEN}"
    assert _target_hits() == []


def test_retry_classifier_does_not_retry_3xx():
    for code in (301, 302, 303, 307, 308):
        assert siem_http_retryable(code) is False
        err = LoopError(f"SIEM returned HTTP {code}", retryable=siem_http_retryable(code))
        assert error_retryable(err) is False
