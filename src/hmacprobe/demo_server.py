"""Built-in loopback-only vulnerable and hardened webhook fixture servers."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from hmacprobe.providers import PROVIDERS
from hmacprobe.security import is_loopback_host, mask_secret

DEFAULT_DEMO_HOST = "127.0.0.1"
DEFAULT_DEMO_PORT = 8000
DEFAULT_DEMO_SECRET = "whsec_test_123"
DEFAULT_TOLERANCE_SECONDS = 300
_MAX_SEEN_IDS = 10_000


def _hmac_hex(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _hmac_b64(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def _parse_stripe_header(header: str) -> tuple[int | None, list[str]]:
    timestamp: int | None = None
    signatures: list[str] = []
    for part in header.split(","):
        piece = part.strip()
        if "=" not in piece:
            return None, []
        key, value = piece.split("=", 1)
        if key == "t":
            if not value.isdigit() or timestamp is not None:
                return None, []
            timestamp = int(value)
        elif key == "v1":
            if len(value) != 64:
                return None, []
            try:
                bytes.fromhex(value)
            except ValueError:
                return None, []
            signatures.append(value.lower())
        else:
            # Reject unknown schemes strictly.
            return None, []
    return timestamp, signatures


def _is_valid_hex_sha256(value: str) -> bool:
    if len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _is_valid_b64_sha256(value: str) -> bool:
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        return False
    return len(decoded) == 32


def _verify_hardened(
    *,
    provider: str,
    raw_body: bytes,
    headers: dict[str, str],
    secrets: list[str],
    now: int,
    tolerance_seconds: int,
) -> tuple[bool, int, str, str]:
    """Return `(ok, status_code, error_message, delivery_key)`."""
    lower = {k.lower(): v for k, v in headers.items()}

    if provider == "stripe":
        sig_header = lower.get("stripe-signature")
        if not sig_header:
            return False, 400, "Missing Stripe-Signature header", ""
        ts, sigs = _parse_stripe_header(sig_header)
        if ts is None or not sigs:
            return False, 400, "Malformed Stripe-Signature header", ""
        if abs(now - ts) > tolerance_seconds:
            return False, 400, "Stripe timestamp outside tolerance window", ""
        signed_payload = f"{ts}.".encode() + raw_body
        matched = any(
            hmac.compare_digest(_hmac_hex(secret, signed_payload), provided)
            for secret in secrets
            for provided in sigs
        )
        if not matched:
            return False, 401, "Invalid Stripe signature", ""
        delivery_key = lower.get("x-request-id") or f"stripe:{sigs[0]}"
        return True, 200, "", delivery_key

    if provider == "generic-hmac":
        sig_header = lower.get("x-webhook-signature")
        ts_header = lower.get("x-webhook-timestamp")
        if not sig_header or not ts_header:
            return False, 400, "Missing signature or timestamp header", ""
        if not ts_header.isdigit():
            return False, 400, "Malformed timestamp header", ""
        ts = int(ts_header)
        if abs(now - ts) > tolerance_seconds:
            return False, 400, "Timestamp outside tolerance window", ""
        if not sig_header.startswith("sha256="):
            return False, 400, "Unsupported signature scheme", ""
        provided = sig_header.removeprefix("sha256=")
        if not _is_valid_hex_sha256(provided):
            return False, 400, "Malformed signature digest", ""
        signed_payload = f"{ts}.".encode() + raw_body
        matched = any(
            hmac.compare_digest(_hmac_hex(secret, signed_payload), provided.lower())
            for secret in secrets
        )
        if not matched:
            return False, 401, "Invalid HMAC signature", ""
        delivery_key = lower.get("x-webhook-id") or f"generic:{provided}"
        return True, 200, "", delivery_key

    if provider == "github":
        sig_header = lower.get("x-hub-signature-256")
        if not sig_header:
            return False, 400, "Missing X-Hub-Signature-256 header", ""
        if not sig_header.startswith("sha256="):
            return False, 400, "Unsupported signature scheme", ""
        provided = sig_header.removeprefix("sha256=")
        if not _is_valid_hex_sha256(provided):
            return False, 400, "Malformed signature digest", ""
        matched = any(
            hmac.compare_digest(_hmac_hex(secret, raw_body), provided.lower()) for secret in secrets
        )
        if not matched:
            return False, 401, "Invalid GitHub signature", ""
        delivery_key = lower.get("x-github-delivery") or f"github:{provided}"
        return True, 200, "", delivery_key

    if provider == "shopify":
        sig_header = lower.get("x-shopify-hmac-sha256")
        if not sig_header:
            return False, 400, "Missing X-Shopify-Hmac-Sha256 header", ""
        if not _is_valid_b64_sha256(sig_header):
            return False, 400, "Malformed Shopify base64 signature", ""
        matched = any(
            hmac.compare_digest(_hmac_b64(secret, raw_body), sig_header) for secret in secrets
        )
        if not matched:
            return False, 401, "Invalid Shopify signature", ""
        delivery_key = lower.get("x-shopify-webhook-id") or f"shopify:{sig_header}"
        return True, 200, "", delivery_key

    if provider == "razorpay":
        sig_header = lower.get("x-razorpay-signature")
        if not sig_header:
            return False, 400, "Missing X-Razorpay-Signature header", ""
        if not _is_valid_hex_sha256(sig_header):
            return False, 400, "Malformed Razorpay signature", ""
        matched = any(
            hmac.compare_digest(_hmac_hex(secret, raw_body), sig_header.lower())
            for secret in secrets
        )
        if not matched:
            return False, 401, "Invalid Razorpay signature", ""
        delivery_key = lower.get("x-razorpay-event-id") or f"razorpay:{sig_header}"
        return True, 200, "", delivery_key

    return False, 404, "Unknown provider route", ""


def _verify_vulnerable(
    *,
    provider: str,
    raw_body: bytes,
    headers: dict[str, str],
    secrets: list[str],
) -> tuple[bool, int, str]:
    """Deliberately flawed verifier for demos and regression testing.

    Bugs intentionally modeled:
    1. Re-serializes parsed JSON before HMAC verification (fails whitespace mutation probe).
    2. Omits timestamp tolerance checks (fails stale/future timestamp probes).
    3. Does not deduplicate repeated deliveries (warns on replay probe).
    """
    lower = {k.lower(): v for k, v in headers.items()}
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
        reserialized = json.dumps(parsed, separators=(",", ":"), sort_keys=False).encode("utf-8")
    except (UnicodeDecodeError, json.JSONDecodeError):
        reserialized = raw_body

    if provider == "stripe":
        sig_header = lower.get("stripe-signature")
        if not sig_header:
            return False, 401, "Missing signature"
        ts, sigs = _parse_stripe_header(sig_header)
        if ts is None or not sigs:
            return False, 400, "Malformed signature"
        signed_payload = f"{ts}.".encode() + reserialized
        ok = any(
            hmac.compare_digest(_hmac_hex(secret, signed_payload), provided)
            for secret in secrets
            for provided in sigs
        )
        return (True, 200, "") if ok else (False, 401, "Invalid signature")

    if provider == "generic-hmac":
        sig_header = lower.get("x-webhook-signature")
        ts_header = lower.get("x-webhook-timestamp")
        if not sig_header or not ts_header or not ts_header.isdigit():
            return False, 400, "Missing or malformed header"
        if not sig_header.startswith("sha256="):
            return False, 400, "Unsupported scheme"
        provided = sig_header.removeprefix("sha256=")
        if not _is_valid_hex_sha256(provided):
            return False, 400, "Malformed digest"
        signed_payload = f"{ts_header}.".encode() + reserialized
        ok = any(
            hmac.compare_digest(_hmac_hex(secret, signed_payload), provided.lower())
            for secret in secrets
        )
        return (True, 200, "") if ok else (False, 401, "Invalid signature")

    if provider == "github":
        sig_header = lower.get("x-hub-signature-256")
        if not sig_header:
            return False, 401, "Missing signature"
        if not sig_header.startswith("sha256="):
            return False, 400, "Unsupported scheme"
        provided = sig_header.removeprefix("sha256=")
        if not _is_valid_hex_sha256(provided):
            return False, 400, "Malformed digest"
        ok = any(
            hmac.compare_digest(_hmac_hex(secret, reserialized), provided.lower())
            for secret in secrets
        )
        return (True, 200, "") if ok else (False, 401, "Invalid signature")

    if provider == "shopify":
        sig_header = lower.get("x-shopify-hmac-sha256")
        if not sig_header:
            return False, 401, "Missing signature"
        if not _is_valid_b64_sha256(sig_header):
            return False, 400, "Malformed base64 signature"
        ok = any(
            hmac.compare_digest(_hmac_b64(secret, reserialized), sig_header) for secret in secrets
        )
        return (True, 200, "") if ok else (False, 401, "Invalid signature")

    if provider == "razorpay":
        sig_header = lower.get("x-razorpay-signature")
        if not sig_header:
            return False, 401, "Missing signature"
        if not _is_valid_hex_sha256(sig_header):
            return False, 400, "Malformed digest"
        ok = any(
            hmac.compare_digest(_hmac_hex(secret, reserialized), sig_header.lower())
            for secret in secrets
        )
        return (True, 200, "") if ok else (False, 401, "Invalid signature")

    return False, 404, "Unknown provider route"


class DemoWebhookServer(ThreadingHTTPServer):
    """Loopback-only HTTP fixture server for hmacprobe testing and demos."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        mode: str,
        secret: str,
        previous_secret: str | None = None,
        tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
        clock: Callable[[], int] | None = None,
    ) -> None:
        super().__init__(server_address, handler_class)
        self.mode = mode
        self.secrets = [secret]
        if previous_secret:
            self.secrets.append(previous_secret)
        self.tolerance_seconds = tolerance_seconds
        self.clock = clock if clock is not None else lambda: int(time.time())
        self._lock = threading.Lock()
        self._seen_deliveries: dict[str, None] = {}

    def record_delivery(self, key: str) -> bool:
        """Record `key` and return True if it was already seen (duplicate)."""
        if not key:
            return False
        with self._lock:
            if key in self._seen_deliveries:
                return True
            if len(self._seen_deliveries) >= _MAX_SEEN_IDS:
                oldest = next(iter(self._seen_deliveries))
                del self._seen_deliveries[oldest]
            self._seen_deliveries[key] = None
            return False


class _DemoHandler(BaseHTTPRequestHandler):
    server: DemoWebhookServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy stdlib request logging during test runs.
        return

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "mode": self.server.mode,
                    "providers": sorted(PROVIDERS),
                },
            )
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        prefix = "/webhooks/"
        if not path.startswith(prefix):
            self._send_json(404, {"error": "Expected /webhooks/<provider>"})
            return

        provider = path.removeprefix(prefix).strip("/").lower()
        if provider not in PROVIDERS:
            self._send_json(404, {"error": f"Unknown provider {provider!r}"})
            return

        content_length_raw = self.headers.get("Content-Length", "0")
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return
        raw_body = self.rfile.read(max(content_length, 0))
        headers = {k: v for k, v in self.headers.items()}

        if self.server.mode == "hardened":
            ok, status, err, delivery_key = _verify_hardened(
                provider=provider,
                raw_body=raw_body,
                headers=headers,
                secrets=self.server.secrets,
                now=self.server.clock(),
                tolerance_seconds=self.server.tolerance_seconds,
            )
            if not ok:
                self._send_json(status, {"error": err})
                return
            is_duplicate = self.server.record_delivery(delivery_key)
            if is_duplicate:
                self._send_json(
                    200,
                    {"status": "duplicate", "deduplicated": True},
                    extra_headers={"X-Webhook-Deduplicated": "true"},
                )
                return
            self._send_json(200, {"status": "accepted"})
            return

        ok, status, err = _verify_vulnerable(
            provider=provider,
            raw_body=raw_body,
            headers=headers,
            secrets=self.server.secrets,
        )
        if not ok:
            self._send_json(status, {"error": err})
            return
        self._send_json(200, {"status": "ok"})


def create_demo_server(
    *,
    host: str = DEFAULT_DEMO_HOST,
    port: int = DEFAULT_DEMO_PORT,
    mode: str = "hardened",
    secret: str = DEFAULT_DEMO_SECRET,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    clock: Callable[[], int] | None = None,
) -> DemoWebhookServer:
    """Create a loopback-only demo webhook server instance."""
    if not is_loopback_host(host):
        raise ValueError(f"Demo server may only bind to loopback hosts, refusing {host!r}.")
    if mode not in {"hardened", "vulnerable"}:
        raise ValueError(f"Invalid demo server mode {mode!r}; expected 'hardened' or 'vulnerable'.")
    return DemoWebhookServer(
        (host, port),
        _DemoHandler,
        mode=mode,
        secret=secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        clock=clock,
    )


def serve_demo_server(
    *,
    host: str = DEFAULT_DEMO_HOST,
    port: int = DEFAULT_DEMO_PORT,
    mode: str = "hardened",
    secret: str = DEFAULT_DEMO_SECRET,
    previous_secret: str | None = None,
) -> int:
    """Run the demo fixture server until interrupted."""
    server = create_demo_server(
        host=host,
        port=port,
        mode=mode,
        secret=secret,
        previous_secret=previous_secret,
    )
    bound_host, bound_port = server.server_address[:2]
    display_host = (
        bound_host.decode("ascii", errors="replace")
        if isinstance(bound_host, (bytes, bytearray))
        else bound_host
    )
    print(
        f"hmacprobe demo server ({mode}) listening on "
        f"http://{display_host}:{bound_port}/webhooks/<provider> "
        f"[secret={mask_secret(secret)}]",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run local hmacprobe demo webhook server.")
    parser.add_argument("--mode", choices=("hardened", "vulnerable"), default="hardened")
    parser.add_argument("--host", default=DEFAULT_DEMO_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_DEMO_PORT)
    parser.add_argument("--secret", default=DEFAULT_DEMO_SECRET)
    parser.add_argument("--previous-secret", default=None)
    args = parser.parse_args(argv)
    try:
        return serve_demo_server(
            host=args.host,
            port=args.port,
            mode=args.mode,
            secret=args.secret,
            previous_secret=args.previous_secret,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(_cli_main())
