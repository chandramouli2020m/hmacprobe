"""HTTP request runner with strict timeouts and redirect blocking."""

from __future__ import annotations

import contextlib
import http.client
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from typing import IO, Any
from urllib.parse import urlsplit

from hmacprobe.models import HttpResponse
from hmacprobe.security import is_loopback_host, redact_secrets, validate_target_url

MAX_RESPONSE_BYTES = 65_536
DEFAULT_TIMEOUT_SECONDS = 10.0
USER_AGENT = "hmacprobe/0.1.0"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse to follow any HTTP redirect so targets cannot bounce off-host."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _build_opener(*, bypass_proxy: bool = False) -> urllib.request.OpenerDirector:
    if bypass_proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )
    return urllib.request.build_opener(_NoRedirectHandler())


def _headers_to_dict(headers: Any) -> dict[str, str]:
    if headers is None:
        return {}
    return {str(key): str(value) for key, value in headers.items()}


def _read_bounded(stream: IO[bytes] | None, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    if stream is None:
        return b""
    try:
        return stream.read(limit)
    except OSError:
        return b""


def send_webhook_request(
    url: str,
    body: bytes,
    headers: dict[str, str],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    allow_remote: bool = False,
    secrets_to_redact: Iterable[str | None] = (),
) -> HttpResponse:
    """Send a single POST request with strict timeout and no redirect following.

    Validates `url` against loopback safety rules on every request.
    """
    validated_url = validate_target_url(url, allow_remote=allow_remote)

    request_headers = {
        "User-Agent": USER_AGENT,
        "Connection": "close",
        **headers,
    }
    request = urllib.request.Request(
        validated_url,
        data=body,
        headers=request_headers,
        method="POST",
    )

    hostname = urlsplit(validated_url).hostname or ""
    opener = _build_opener(bypass_proxy=is_loopback_host(hostname))
    start = time.perf_counter()

    try:
        with opener.open(request, timeout=timeout) as resp:
            status_code = int(resp.status)
            resp_headers = _headers_to_dict(resp.headers)
            resp_body = _read_bounded(resp)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return HttpResponse(
                status_code=status_code,
                headers=resp_headers,
                body=resp_body,
                elapsed_ms=elapsed_ms,
            )
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        resp_body = _read_bounded(exc.fp)
        resp_headers = _headers_to_dict(exc.headers)
        with contextlib.suppress(OSError):
            exc.close()
        return HttpResponse(
            status_code=int(exc.code),
            headers=resp_headers,
            body=resp_body,
            elapsed_ms=elapsed_ms,
        )
    except (
        urllib.error.URLError,
        TimeoutError,
        ssl.SSLError,
        http.client.HTTPException,
        OSError,
    ) as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        reason = redact_secrets(str(exc), secrets_to_redact)
        return HttpResponse(
            status_code=None,
            elapsed_ms=elapsed_ms,
            error=f"Transport error: {reason}",
        )
