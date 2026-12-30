"""Model client transport failures stay categorised and never echo a response body."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from triton_triage.client import LocalModelClient, ModelConfig, ModelError


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _client(opener) -> LocalModelClient:
    return LocalModelClient(ModelConfig(base_url="http://model.invalid", model="local-fixture"), opener=opener)


def test_non_json_200_is_a_model_error_without_the_body():
    secret = "not-json-body-secret-token"

    def opener(req, timeout):
        return _Resp(secret.encode("utf-8"))

    with pytest.raises(ModelError, match="non-JSON") as caught:
        _client(opener).chat([{"role": "user", "content": "fixture"}])
    assert caught.value.category == "non_json_body"
    assert secret not in str(caught.value)


def test_http_500_keeps_the_status_and_drops_the_body():
    def opener(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 500, "fixture", {}, io.BytesIO(b"alert-body-must-not-leak"))

    with pytest.raises(ModelError, match="HTTP 500") as caught:
        _client(opener).chat([{"role": "user", "content": "fixture"}])
    assert caught.value.category == "http_500"
    assert "alert-body-must-not-leak" not in str(caught.value)
    assert "model.invalid" not in str(caught.value)


def test_timeout_is_categorised():
    def opener(req, timeout):
        raise TimeoutError("timed out")

    with pytest.raises(ModelError, match="timed out") as caught:
        _client(opener).chat([{"role": "user", "content": "fixture"}])
    assert caught.value.category == "timeout"


def test_valid_json_envelope_still_returns_content():
    def opener(req, timeout):
        body = {"message": {"role": "assistant", "content": json.dumps({"verdict": "malicious"})}, "eval_count": 1}
        return _Resp(json.dumps(body).encode("utf-8"))

    reply = _client(opener).chat([{"role": "user", "content": "fixture"}])
    assert "malicious" in reply.content
