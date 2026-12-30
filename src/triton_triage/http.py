"""HTTP opener for SIEM and model calls.

Redirects are refused so a bearer token is not sent to a new target.
Environment proxy variables are ignored; requests go to the configured URL.
"""

from __future__ import annotations

import urllib.request
from typing import Any


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Do not follow 3xx responses. urllib then raises HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl
        return None


_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _RefuseRedirects(),
)


def is_redirect(status: int) -> bool:
    return 300 <= int(status) <= 399


def open_url(request: urllib.request.Request, timeout: float | None = None) -> Any:
    """Open ``request`` without following redirects or using environment proxies."""
    return _OPENER.open(request, timeout=timeout)
