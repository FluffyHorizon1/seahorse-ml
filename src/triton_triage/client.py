"""Generic client for a locally hosted model server.

Two wire protocols are supported, both widely implemented by local inference servers:
- "ollama": the local model runtime, POST {base_url}/api/chat
- "openai": standard chat-completions API, POST {base_url}/v1/chat/completions

The model name is configuration ("local model"); nothing here is tied to a specific model.
Standard library only.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .http import is_redirect, open_url


class ModelError(RuntimeError):
    pass


@dataclass
class ModelConfig:
    # No built-in host or port. Callers pass TRITON_BASE_URL or --base-url.
    base_url: str
    model: str = "triton-triage"
    protocol: str = "ollama"  # "ollama" (local model runtime) | "openai" (standard chat-completions API)
    timeout_s: float = 120.0
    temperature: float = 0.1
    max_tokens: int = 700
    think: bool | str | None = False  # passed through when not None (servers that support reasoning control)
    keep_alive: str | int | None = None  # local model runtime protocol only
    api_key: str | None = None  # sent as Bearer token if set (e.g. a gateway in front of the server)
    extra_headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ModelReply:
    content: str
    latency_s: float
    completion_tokens: int | None = None
    raw: dict[str, Any] | None = None


class LocalModelClient:
    def __init__(self, cfg: ModelConfig, opener=None):
        if "://" not in (cfg.base_url or "").strip():
            raise ValueError("base_url must be an absolute URL from TRITON_BASE_URL or --base-url")
        cfg.base_url = cfg.base_url.strip()
        if cfg.protocol not in ("ollama", "openai"):
            raise ValueError("protocol must be 'ollama' (local model runtime) or 'openai' (standard chat-completions API)")
        self.cfg = cfg
        self._open = opener or open_url

    def build_request(self, messages: list[dict[str, str]], schema: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
        c = self.cfg
        if c.protocol == "ollama":
            body: dict[str, Any] = {
                "model": c.model,
                "messages": messages,
                "stream": False,
                "options": {"temperature": c.temperature, "num_predict": c.max_tokens},
            }
            if schema is not None:
                body["format"] = schema
            if c.think is not None:
                body["think"] = c.think
            if c.keep_alive is not None:
                body["keep_alive"] = c.keep_alive
            return c.base_url.rstrip("/") + "/api/chat", body
        body = {"model": c.model, "messages": messages, "temperature": c.temperature, "max_tokens": c.max_tokens}
        if schema is not None:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "triage", "strict": True, "schema": schema}}
        if c.think is not None:
            body["think"] = c.think
        return c.base_url.rstrip("/") + "/v1/chat/completions", body

    def chat(self, messages: list[dict[str, str]], schema: dict[str, Any] | None = None) -> ModelReply:
        url, body = self.build_request(messages, schema)
        headers = {"Content-Type": "application/json", **self.cfg.extra_headers}
        if self.cfg.api_key:
            headers["Authorization"] = f"Bearer {self.cfg.api_key}"
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        t0 = time.monotonic()
        try:
            with self._open(req, timeout=self.cfg.timeout_s) as resp:
                status = getattr(resp, "status", None)
                if status is None:
                    status = getattr(resp, "code", 200)
                if is_redirect(int(status)):
                    raise ModelError("redirect")
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if is_redirect(e.code):
                raise ModelError("redirect") from e
            raise ModelError(f"model server returned HTTP {e.code}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ModelError(f"model server unreachable: {e}") from e
        dt = time.monotonic() - t0
        if self.cfg.protocol == "ollama":
            content = (data.get("message") or {}).get("content", "")
            toks = data.get("eval_count")
        else:
            choices = data.get("choices") or [{}]
            content = (choices[0].get("message") or {}).get("content", "")
            toks = (data.get("usage") or {}).get("completion_tokens")
        return ModelReply(content=content or "", latency_s=round(dt, 3), completion_tokens=toks, raw=data)
