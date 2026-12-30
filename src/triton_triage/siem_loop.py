"""SIEM to Triton to SIEM loop.

Reads SecureSeaHorse alerts, maps them with the existing alert contract,
runs the triage pipeline, and writes advisory verdicts. The connector
batches reads, retries transient failures, drops duplicates, and keeps a
bounded in-memory queue. Write-back stores a verdict. It never changes a
SIEM disposition, never closes an alert, and never runs a response action.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict, deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .alert_json import AlertShapeError, _coerce_id
from .attack import AttackIndex
from .client import LocalModelClient
from .http import is_redirect, open_url
from .shadow import (
    DEFAULT_ALERTS_PATH,
    DEFAULT_LIMIT,
    MAX_LIMIT,
    MAX_RESPONSE_BYTES,
    ShadowError,
    fetch_alerts,
    load_exported_alerts,
    siem_http_retryable,
)
from .siem_map import to_triage_alert
from .triage import triage
from .verdict import SCHEMA_VERSION, build_verdict, utc_now, validate_verdict

DEFAULT_QUEUE = 256
DEFAULT_DEDUPE = 4096
DEFAULT_BATCH = 32
DEFAULT_RETRIES = 3
DEFAULT_VERDICTS_PATH = "/api/triton/verdicts"
_TOKEN_ENV = "TRITON_SIEM_TOKEN"
_BASE_ENV = "TRITON_SIEM_BASE_URL"
_PATH_ENV = "TRITON_SIEM_ALERTS_PATH"
_WRITE_PATH_ENV = "TRITON_SIEM_VERDICTS_PATH"
_WRITE_ENV = "TRITON_SIEM_WRITEBACK"
_LOG = logging.getLogger(__name__)
_WRITE_NEW = {"ok": True, "advisory": True}
_WRITE_REPLACED = {"ok": True, "advisory": True, "replaced": True}
_WRITE_DUPLICATE = {"ok": True, "advisory": True, "duplicate": True}


class LoopError(ValueError):
    """The loop cannot start. The message does not contain a credential."""

    def __init__(self, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


class BoundedQueue:
    """Fixed-capacity FIFO. A full queue refuses the new item."""

    def __init__(self, maxsize: int = DEFAULT_QUEUE):
        if maxsize < 1:
            raise LoopError("queue size must be at least 1")
        self.maxsize = maxsize
        self._items: deque[Any] = deque()
        self.dropped = 0

    def __len__(self) -> int:
        return len(self._items)

    def push(self, item: Any) -> bool:
        if len(self._items) >= self.maxsize:
            self.dropped += 1
            return False
        self._items.append(item)
        return True

    def pop_batch(self, size: int) -> list[Any]:
        out: list[Any] = []
        while self._items and len(out) < size:
            out.append(self._items.popleft())
        return out


class Dedupe:
    """Remember recent keys. Oldest keys fall out when the set is full."""

    def __init__(self, max_keys: int = DEFAULT_DEDUPE):
        if max_keys < 1:
            raise LoopError("dedupe size must be at least 1")
        self.max_keys = max_keys
        self._seen: OrderedDict[str, None] = OrderedDict()

    def seen(self, key: str) -> bool:
        if key in self._seen:
            self._seen.move_to_end(key)
            return True
        self._seen[key] = None
        if len(self._seen) > self.max_keys:
            self._seen.popitem(last=False)
        return False


def alert_key(raw: Any) -> str | None:
    if not isinstance(raw, dict) or "id" not in raw:
        return None
    value = _coerce_id(raw["id"])
    if isinstance(value, bool) or value is None:
        return None
    return str(value)


def error_retryable(exc: BaseException) -> bool:
    """Retry timeouts, connection errors, and transient HTTP statuses only."""
    if isinstance(exc, urllib.error.HTTPError):
        return siem_http_retryable(exc.code)
    flag = getattr(exc, "retryable", None)
    if flag is not None:
        return bool(flag)
    return isinstance(exc, (TimeoutError, OSError))


def with_retries(
    fn: Callable[[], Any],
    *,
    attempts: int = DEFAULT_RETRIES,
    sleeper: Callable[[float], None] = time.sleep,
    retry_on: tuple[type[BaseException], ...] = (ShadowError, LoopError, OSError, TimeoutError),
) -> Any:
    if attempts < 1:
        raise LoopError("retry attempts must be at least 1")
    last: BaseException | None = None
    for index in range(attempts):
        try:
            return fn()
        except retry_on as exc:
            if not error_retryable(exc):
                raise
            last = exc
            if index + 1 == attempts:
                break
            sleeper(0.05 * (2**index))
    assert last is not None
    raise last


def _siem_url(base_url: str, path: str) -> str:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise LoopError("TRITON_SIEM_BASE_URL must be an http or https URL")
    if parsed.username or parsed.password:
        raise LoopError("put SIEM credentials in TRITON_SIEM_TOKEN, not in the URL")
    clean_path = path.strip() or DEFAULT_VERDICTS_PATH
    if not clean_path.startswith("/"):
        raise LoopError("verdict path must start with /")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, clean_path, "", "", ""))


def classify_write_response(status: int, raw: bytes) -> str:
    """Accept only the three documented write-back responses."""
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise LoopError("SIEM write-back response was not accepted") from None
    if status == 201 and payload == _WRITE_NEW:
        return "new"
    if status == 200 and payload == _WRITE_REPLACED:
        return "replaced"
    if status == 200 and payload == _WRITE_DUPLICATE:
        return "duplicate"
    raise LoopError("SIEM write-back response was not accepted")


def post_verdict(
    base_url: str,
    document: dict[str, Any],
    *,
    token: str | None = None,
    path: str = DEFAULT_VERDICTS_PATH,
    timeout_s: float = 30.0,
    opener: Callable[..., Any] | None = None,
) -> str:
    """POST one advisory verdict. Does not send a disposition or an action."""
    problems = validate_verdict(document)
    if problems:
        raise LoopError("verdict does not match triton-verdict/1.0.0")
    url = _siem_url(base_url, path)
    body = json.dumps(document, ensure_ascii=True).encode("utf-8")
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    open_request = opener or open_url
    try:
        with open_request(request, timeout=timeout_s) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            status = getattr(response, "status", None)
            if status is None:
                status = getattr(response, "code", 200)
    except urllib.error.HTTPError as exc:
        raise LoopError(f"SIEM returned HTTP {exc.code}", retryable=siem_http_retryable(exc.code)) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise LoopError("SIEM is unreachable", retryable=True) from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise LoopError("SIEM response is larger than the read cap")
    if is_redirect(int(status)):
        raise LoopError(f"SIEM returned HTTP {int(status)}", retryable=False)
    if status >= 400:
        raise LoopError(f"SIEM returned HTTP {status}", retryable=siem_http_retryable(status))
    return classify_write_response(status, raw)


def append_jsonl(path: str | Path, records: list[dict[str, Any]]) -> None:
    text = str(path)
    if "://" in text:
        raise LoopError("loop results must be written to a local file")
    out = Path(path)
    if out.exists() and not out.is_file():
        raise LoopError("loop output path is not a file")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    file_path = Path(path)
    if not file_path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in file_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            rows.append(item)
    return rows


def _triage_row(
    raw: Any,
    client: LocalModelClient | None,
    index: AttackIndex | None,
    decoy_sources: tuple[str, ...],
    model: str,
) -> dict[str, Any]:
    alert_id = raw.get("id") if isinstance(raw, dict) else None
    try:
        alert = to_triage_alert(raw)
    except (AlertShapeError, TypeError, ValueError):
        return build_verdict(
            alert_id=alert_id,
            triage_body={"ok": False, "needs_human": True, "errors": ["alert could not be mapped"], "result": None},
            model=model,
            alert=raw if isinstance(raw, dict) else {"id": alert_id},
        )
    if client is None:
        return build_verdict(
            alert_id=alert.get("id"),
            triage_body={"ok": False, "needs_human": True, "errors": ["local model is not configured"], "result": None},
            model=model,
            alert=alert,
        )
    try:
        outcome = triage(alert, client, index, decoy_sources=decoy_sources)
        body = outcome.to_dict()
    except Exception:
        body = {"ok": False, "needs_human": True, "errors": ["triage failed"], "result": None}
    return build_verdict(alert_id=alert.get("id"), triage_body=body, model=model, alert=alert)


def run_loop(
    *,
    out_dir: str | Path,
    client: LocalModelClient | None,
    index: AttackIndex | None,
    alerts_file: str | Path | None = None,
    opener: Callable[..., Any] | None = None,
    decoy_sources: tuple[str, ...] = ("decoy", "deception"),
    model: str = "triton-triage",
    batch_size: int = DEFAULT_BATCH,
    queue_size: int = DEFAULT_QUEUE,
    retries: int = DEFAULT_RETRIES,
    write_back: bool = False,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Read alerts, triage them, store verdicts, and optionally POST them back.

    ``write_back`` is off unless the caller asks for it. A write stores the
    advisory verdict. It does not change the SIEM alert.
    """
    if batch_size < 1 or batch_size > MAX_LIMIT:
        raise LoopError(f"batch size must be from 1 to {MAX_LIMIT}")
    out = Path(out_dir)
    verdict_path = out / "verdicts.jsonl"
    review_path = out / "review.jsonl"
    queue = BoundedQueue(queue_size)
    dedupe = Dedupe()

    def _read() -> list[Any]:
        if alerts_file is not None:
            return load_exported_alerts(alerts_file)
        base_url = os.environ.get(_BASE_ENV, "").strip()
        if not base_url:
            raise LoopError("set --alerts-file or TRITON_SIEM_BASE_URL")
        token = os.environ.get(_TOKEN_ENV) or None
        path = os.environ.get(_PATH_ENV, DEFAULT_ALERTS_PATH)
        limit = min(DEFAULT_LIMIT, max(batch_size, 1), MAX_LIMIT)
        return fetch_alerts(base_url, token=token, path=path, limit=limit, opener=opener)

    try:
        rows = with_retries(_read, attempts=retries, sleeper=sleeper, retry_on=(ShadowError, LoopError, OSError))
    except ShadowError as exc:
        raise LoopError(str(exc), retryable=bool(getattr(exc, "retryable", False))) from None
    except (json.JSONDecodeError, UnicodeError, OSError):
        raise LoopError("alerts could not be read") from None

    accepted = 0
    duplicates = 0
    for row in rows:
        key = alert_key(row)
        if key is not None and dedupe.seen(key):
            duplicates += 1
            continue
        if queue.push(row):
            accepted += 1

    verdicts: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    written_new = 0
    written_replaced = 0
    write_duplicates = 0
    write_errors = 0
    while len(queue):
        for raw in queue.pop_batch(batch_size):
            document = _triage_row(raw, client, index, decoy_sources, model)
            problems = validate_verdict(document)
            if problems:
                document = build_verdict(
                    alert_id=document.get("alert_id"),
                    triage_body={"ok": False, "needs_human": True, "errors": ["verdict failed validation"], "result": None},
                    model=model,
                    alert=raw if isinstance(raw, dict) else {},
                )
            verdicts.append(document)
            if document["needs_human"]:
                review.append(
                    {
                        "queued_at": utc_now(),
                        "alert_id": document["alert_id"],
                        "label": document["label"],
                        "confidence": document["confidence"],
                        "explanation": document["explanation"],
                        "recommended_action": document["recommended_action"],
                        "needs_human": True,
                        "advisory": True,
                        "schema_version": SCHEMA_VERSION,
                    }
                )
            if write_back:
                try:
                    outcome = with_retries(
                        lambda doc=document: _write_one(doc, opener),
                        attempts=retries,
                        sleeper=sleeper,
                        retry_on=(LoopError, OSError),
                    )
                except LoopError as exc:
                    write_errors += 1
                    _LOG.info("write-back failed category=%s", _write_error_category(exc))
                    continue
                if outcome == "new":
                    written_new += 1
                elif outcome == "replaced":
                    written_replaced += 1
                elif outcome == "duplicate":
                    write_duplicates += 1
                else:
                    write_errors += 1
                    _LOG.info("write-back failed category=unexpected_response")

    append_jsonl(verdict_path, verdicts)
    append_jsonl(review_path, review)
    written_back = written_new + written_replaced + write_duplicates
    if write_back:
        _LOG.info(
            "write-back new=%s replaced=%s duplicate=%s errors=%s",
            written_new,
            written_replaced,
            write_duplicates,
            write_errors,
        )
    return {
        "read": len(rows),
        "accepted": accepted,
        "duplicates": duplicates,
        "dropped": queue.dropped,
        "wrote": len(verdicts),
        "review": len(review),
        "written_back": written_back,
        "written_new": written_new,
        "written_replaced": written_replaced,
        "write_duplicates": write_duplicates,
        "write_errors": write_errors,
        "advisory": True,
        "out": str(out),
    }


def _write_error_category(exc: LoopError) -> str:
    text = str(exc)
    if text.startswith("SIEM returned HTTP "):
        return "http_" + text.rsplit(" ", 1)[-1]
    if text == "SIEM is unreachable":
        return "unreachable"
    if text == "SIEM write-back response was not accepted":
        return "unexpected_response"
    return "write_failed"


def _write_one(document: dict[str, Any], opener: Callable[..., Any] | None) -> str:
    base_url = os.environ.get(_BASE_ENV, "").strip()
    if not base_url:
        raise LoopError("write-back needs TRITON_SIEM_BASE_URL")
    token = os.environ.get(_TOKEN_ENV) or None
    path = os.environ.get(_WRITE_PATH_ENV, DEFAULT_VERDICTS_PATH)
    return post_verdict(base_url, document, token=token, path=path, opener=opener)


def writeback_enabled(flag: bool) -> bool:
    if flag:
        return True
    raw = os.environ.get(_WRITE_ENV, "").strip().lower()
    return raw in {"1", "true", "yes"}
