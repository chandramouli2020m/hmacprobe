"""Integration tests against the built-in hardened & vulnerable fixture servers."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from hmacprobe.demo_server import create_demo_server
from hmacprobe.models import Status
from hmacprobe.probes import run_conformance_suite
from hmacprobe.providers import get_provider
from hmacprobe.runner import send_webhook_request

SECRET = "whsec_integration_secret_987"
PREVIOUS_SECRET = "whsec_integration_previous_654"


def _start_server(
    *, mode: str, secret: str = SECRET, previous_secret: str | None = None
) -> Iterator[str]:
    server = create_demo_server(
        host="127.0.0.1",
        port=0,
        mode=mode,
        secret=secret,
        previous_secret=previous_secret,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize(
    "provider_name",
    ["generic-hmac", "stripe", "github", "shopify", "razorpay"],
)
def test_hardened_demo_server_passes_all_providers(provider_name: str) -> None:
    provider = get_provider(provider_name)
    for base_url in _start_server(mode="hardened", previous_secret=PREVIOUS_SECRET):
        report = run_conformance_suite(
            url=f"{base_url}/webhooks/{provider_name}",
            provider=provider,
            secret=SECRET,
            previous_secret=PREVIOUS_SECRET,
        )
        summary = report.summary
        assert summary["failed"] == 0, report.to_dict()
        assert summary["warned"] == 0, report.to_dict()
        assert report.exit_code() == 0

        by_id = {f.probe_id: f for f in report.findings}
        assert by_id["valid-baseline"].status is Status.PASS
        assert by_id["raw-body-whitespace-mutation"].status is Status.PASS
        assert by_id["replay-delivery"].status is Status.PASS
        assert by_id["dual-secret-rotation"].status is Status.PASS

        if provider.supports_timestamp:
            assert by_id["stale-timestamp"].status is Status.PASS
            assert by_id["future-timestamp-skew"].status is Status.PASS
        else:
            assert by_id["stale-timestamp"].status is Status.SKIP
            assert by_id["future-timestamp-skew"].status is Status.SKIP


@pytest.mark.parametrize(
    "provider_name",
    ["generic-hmac", "stripe", "github", "shopify", "razorpay"],
)
def test_vulnerable_demo_server_fails_all_providers(provider_name: str) -> None:
    provider = get_provider(provider_name)
    for base_url in _start_server(mode="vulnerable"):
        report = run_conformance_suite(
            url=f"{base_url}/webhooks/{provider_name}",
            provider=provider,
            secret=SECRET,
        )
        assert report.exit_code() == 1
        by_id = {f.probe_id: f for f in report.findings}
        assert by_id["raw-body-whitespace-mutation"].status is Status.FAIL
        assert by_id["replay-delivery"].status is Status.WARN
        if provider.supports_timestamp:
            assert by_id["stale-timestamp"].status is Status.FAIL
            assert by_id["future-timestamp-skew"].status is Status.FAIL


def test_dual_secret_fails_when_server_does_not_accept_previous_secret() -> None:
    provider = get_provider("stripe")
    for base_url in _start_server(mode="hardened", previous_secret=None):
        report = run_conformance_suite(
            url=f"{base_url}/webhooks/stripe",
            provider=provider,
            secret=SECRET,
            previous_secret="whsec_not_configured_on_server",
        )
        by_id = {f.probe_id: f for f in report.findings}
        assert by_id["dual-secret-rotation"].status is Status.FAIL
        assert report.exit_code() == 1


def test_runner_does_not_follow_redirects() -> None:
    redirect_hit = {"secondary": False}

    class _RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            if self.path == "/start":
                self.send_response(307)
                self.send_header("Location", "/secondary")
                self.end_headers()
                return
            redirect_hit["secondary"] = True
            self.send_response(200)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        resp = send_webhook_request(
            f"http://{host}:{port}/start",
            b"{}",
            {"Content-Type": "application/json"},
            timeout=5.0,
        )
        assert resp.status_code == 307
        assert redirect_hit["secondary"] is False
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
