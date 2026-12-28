"""Read-only analyst view of the human-review queue.

The HTTP server binds to localhost by default and requires a bearer token
from ``TRITON_ANALYST_TOKEN``. It lists queued verdicts. It does not accept
a disposition, a close, or any other write.
"""

from __future__ import annotations

import hmac
import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .siem_loop import load_jsonl

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8091
_TOKEN_ENV = "TRITON_ANALYST_TOKEN"
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


class AnalystError(ValueError):
    """The analyst view cannot start. The message does not contain a credential."""


def _token() -> str:
    token = os.environ.get(_TOKEN_ENV, "")
    if not token:
        raise AnalystError("set TRITON_ANALYST_TOKEN")
    return token


def authorized(header: str | None, token: str) -> bool:
    if not header or not header.startswith("Bearer "):
        return False
    presented = header[7:]
    return hmac.compare_digest(presented, token)


def review_rows(store: str | Path) -> list[dict[str, Any]]:
    path = Path(store)
    review = path / "review.jsonl" if path.is_dir() or not path.suffix else path
    rows = []
    for item in load_jsonl(review):
        if item.get("needs_human") is True:
            rows.append(item)
    return rows


def render_html(rows: list[dict[str, Any]]) -> str:
    items = []
    for row in rows:
        items.append(
            "<tr>"
            f"<td>{html.escape(str(row.get('alert_id')))}</td>"
            f"<td>{html.escape(str(row.get('label')))}</td>"
            f"<td>{html.escape(str(row.get('confidence')))}</td>"
            f"<td>{html.escape(str(row.get('explanation') or ''))}</td>"
            f"<td>{html.escape(str(row.get('recommended_action') or ''))}</td>"
            "</tr>"
        )
    body = "".join(items) or "<tr><td colspan='5'>No verdicts waiting for review.</td></tr>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Triton review</title></head>"
        "<body><h1>Triton review queue</h1>"
        "<p>Advisory only. This view cannot close, label, or otherwise act on an alert.</p>"
        "<table border='1'><thead><tr><th>Alert</th><th>Label</th><th>Confidence</th>"
        "<th>Explanation</th><th>Recommended action</th></tr></thead>"
        f"<tbody>{body}</tbody></table></body></html>"
    )


def handle_request(method: str, path: str, authorization: str | None, store: str | Path, token: str) -> tuple[int, str, bytes]:
    """Pure request handler. GET only. No socket."""
    if method != "GET":
        return 405, "application/json", b'{"error":"read-only"}'
    if not authorized(authorization, token):
        return 401, "application/json", b'{"error":"unauthorized"}'
    parsed = urlparse(path)
    rows = review_rows(store)
    if parsed.path in {"/", "/review"}:
        return 200, "text/html; charset=utf-8", render_html(rows).encode("utf-8")
    if parsed.path == "/api/review":
        payload = {"advisory": True, "read_only": True, "items": rows}
        return 200, "application/json", json.dumps(payload, ensure_ascii=True).encode("utf-8")
    return 404, "application/json", b'{"error":"not found"}'


def serve_analyst(
    store: str | Path,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    token: str | None = None,
) -> ThreadingHTTPServer:
    if host not in _LOOPBACK:
        raise AnalystError("analyst view binds to localhost by default")
    secret = token if token is not None else _token()
    if not secret:
        raise AnalystError("set TRITON_ANALYST_TOKEN")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def do_GET(self) -> None:  # noqa: N802
            self._reply("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._reply("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._reply("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._reply("DELETE")

        def _reply(self, method: str) -> None:
            status, content_type, body = handle_request(method, self.path, self.headers.get("Authorization"), store, secret)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((host, port), Handler)
    return server
