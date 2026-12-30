"""Read-only shadow-mode SIEM reader.

Reads alerts from a local export or from a configured SIEM URL with HTTP GET,
maps each row with ``to_triage_alert``, runs the existing triage pipeline, and
appends one JSON object per alert to a local JSONL file.

This module never writes to the SIEM, never closes or disposes an alert, and
never logs credentials. The SIEM base URL and token come from the environment
(or from the caller). There is no built-in host.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .alert_json import AlertShapeError
from .attack import AttackIndex
from .client import LocalModelClient
from .http import is_redirect, open_url
from .siem_map import to_triage_alert
from .triage import TriageResult, triage

DEFAULT_ALERTS_PATH = "/api/alerts"
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
_TOKEN_ENV = "TRITON_SIEM_TOKEN"
_BASE_ENV = "TRITON_SIEM_BASE_URL"
_PATH_ENV = "TRITON_SIEM_ALERTS_PATH"
_LIMIT_ENV = "TRITON_SIEM_LIMIT"
_MAP_FAILED = "alert could not be mapped"
_READ_FAILED = "alerts could not be read"
_TRIAGE_FAILED = "triage failed"
_SAFE_ID = re.compile(r"^(?:[1-9][0-9]{0,18}|[A-Za-z0-9][A-Za-z0-9._:-]{0,63})$")


def siem_http_retryable(code: int) -> bool:
    """True for HTTP statuses the loop may retry: 408, 429, and 5xx."""
    if is_redirect(code):
        return False
    return code in {408, 429} or 500 <= code <= 599


class ShadowError(ValueError):
    """The shadow run cannot start. The message does not contain a credential."""

    def __init__(self, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fail_closed(alert_id: Any, errors: list[str]) -> dict[str, Any]:
    return {
        "at": _utc_now(),
        "alert_id": _safe_id(alert_id),
        "ok": False,
        "needs_human": True,
        "errors": errors,
        "result": None,
        "advisory": True,
    }


def _safe_id(value: Any) -> int | str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if _SAFE_ID.fullmatch(str(value)) else None
    if isinstance(value, str) and _SAFE_ID.fullmatch(value):
        return value
    return None


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    out = text
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[redacted]")
    return out


def load_exported_alerts(path: str | Path) -> list[Any]:
    """Read a local JSON array, one JSON object, or JSON Lines export."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ShadowError("alerts file is missing")
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise ShadowError("alerts file could not be read") from exc
    if size > MAX_FILE_BYTES:
        raise ShadowError("alerts file is larger than the read cap")
    try:
        text = file_path.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise ShadowError("alerts file is not valid UTF-8") from exc
    except OSError as exc:
        raise ShadowError("alerts file could not be read") from exc
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] == "[":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ShadowError("alerts file is not JSON") from exc
        if not isinstance(data, list):
            raise ShadowError("alerts file is not a JSON array")
        return data
    if stripped[0] == "{":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            if isinstance(data.get("alerts"), list):
                return data["alerts"]
            return [data]
    rows: list[Any] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ShadowError(f"alerts file line {line_no} is not JSON") from exc
    return rows


def _alerts_url(base_url: str, path: str, limit: int) -> str:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ShadowError("TRITON_SIEM_BASE_URL must be an http or https URL")
    if parsed.username or parsed.password:
        raise ShadowError("put SIEM credentials in TRITON_SIEM_TOKEN, not in the URL")
    clean_path = path.strip() or DEFAULT_ALERTS_PATH
    if not clean_path.startswith("/"):
        raise ShadowError("TRITON_SIEM_ALERTS_PATH must start with /")
    query = urllib.parse.urlencode({"limit": str(limit)})
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, clean_path, "", query, ""))


def fetch_alerts(
    base_url: str,
    *,
    token: str | None = None,
    path: str = DEFAULT_ALERTS_PATH,
    limit: int = DEFAULT_LIMIT,
    timeout_s: float = 30.0,
    opener: Callable[..., Any] | None = None,
) -> list[Any]:
    """HTTP GET the alert list. Read-only: no write to the SIEM."""
    if limit < 1 or limit > MAX_LIMIT:
        raise ShadowError(f"limit must be from 1 to {MAX_LIMIT}")
    url = _alerts_url(base_url, path, limit)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    open_request = opener or open_url
    secrets = tuple(item for item in (token, base_url) if item)
    try:
        with open_request(request, timeout=timeout_s) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            status = getattr(response, "status", None)
            if status is None:
                status = getattr(response, "code", 200)
    except urllib.error.HTTPError as exc:
        raise ShadowError(
            _redact(f"SIEM returned HTTP {exc.code}", secrets),
            retryable=siem_http_retryable(exc.code),
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ShadowError("SIEM is unreachable", retryable=True) from None
    if is_redirect(int(status)):
        raise ShadowError(f"SIEM returned HTTP {int(status)}", retryable=False)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ShadowError("SIEM response is larger than the read cap")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ShadowError("SIEM response is not JSON") from None
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("alerts"), list):
        return payload["alerts"]
    raise ShadowError("SIEM response is not an alert list")


def _limit_from_env() -> int:
    raw = os.environ.get(_LIMIT_ENV)
    if raw is None or raw == "":
        return DEFAULT_LIMIT
    try:
        value = int(raw)
    except ValueError as exc:
        raise ShadowError("TRITON_SIEM_LIMIT must be an integer") from exc
    if value < 1 or value > MAX_LIMIT:
        raise ShadowError(f"TRITON_SIEM_LIMIT must be from 1 to {MAX_LIMIT}")
    return value


def read_alerts(*, alerts_file: str | Path | None = None, opener: Callable[..., Any] | None = None) -> list[Any]:
    """Load alerts from a local export, or GET them from the configured SIEM URL."""
    if alerts_file is not None:
        return load_exported_alerts(alerts_file)
    base_url = os.environ.get(_BASE_ENV, "").strip()
    if not base_url:
        raise ShadowError("set --alerts-file or TRITON_SIEM_BASE_URL")
    token = os.environ.get(_TOKEN_ENV) or None
    path = os.environ.get(_PATH_ENV, DEFAULT_ALERTS_PATH)
    return fetch_alerts(base_url, token=token, path=path, limit=_limit_from_env(), opener=opener)


def _triage_one(
    raw: Any,
    client: LocalModelClient | None,
    index: AttackIndex | None,
    decoy_sources: tuple[str, ...],
) -> dict[str, Any]:
    alert_id = raw.get("id") if isinstance(raw, dict) else None
    try:
        alert = to_triage_alert(raw)
    except (AlertShapeError, TypeError, ValueError):
        return _fail_closed(alert_id, [_MAP_FAILED])
    if client is None:
        return _fail_closed(alert.get("id"), ["local model is not configured"])
    try:
        outcome: TriageResult = triage(alert, client, index, decoy_sources=decoy_sources)
        body = outcome.to_dict()
    except Exception:
        return _fail_closed(alert.get("id"), [_TRIAGE_FAILED])
    return {
        "at": _utc_now(),
        "alert_id": _safe_id(alert.get("id")),
        "ok": bool(body.get("ok")),
        "needs_human": bool(body.get("needs_human", True)),
        "errors": list(body.get("errors") or []),
        "result": body.get("result"),
        "attack_report": body.get("attack_report"),
        "attack_index_version": body.get("attack_index_version"),
        "guardrails": body.get("guardrails"),
        "advisory": True,
    }


def write_jsonl(path: str | Path, records: list[dict[str, Any]]) -> None:
    """Append records to a local JSONL file. Refuses a URL or a non-file path."""
    text = str(path)
    if "://" in text:
        raise ShadowError("shadow results must be written to a local file")
    out = Path(path)
    if out.exists() and not out.is_file():
        raise ShadowError("shadow output path is not a file")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")


def run_shadow(
    *,
    out_path: str | Path,
    client: LocalModelClient | None,
    index: AttackIndex | None,
    alerts_file: str | Path | None = None,
    opener: Callable[..., Any] | None = None,
    decoy_sources: tuple[str, ...] = ("decoy", "deception"),
) -> list[dict[str, Any]]:
    """Map, triage, and append local JSONL. Never writes to the SIEM."""
    try:
        rows = read_alerts(alerts_file=alerts_file, opener=opener)
    except ShadowError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ShadowError(_READ_FAILED) from None
    records = [_triage_one(row, client, index, decoy_sources) for row in rows]
    write_jsonl(out_path, records)
    return records
