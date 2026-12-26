"""Hardened Stripe-style webhook verification snippet for FastAPI.

Copy this module into your FastAPI project and ensure `fastapi` is installed:
    pip install fastapi uvicorn
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from collections import OrderedDict
from typing import Any

TOLERANCE_SECONDS = 300
MAX_SEEN_EVENTS = 10_000
_SEEN_EVENTS: OrderedDict[str, None] = OrderedDict()


def _parse_stripe_signature(header: str) -> tuple[int | None, list[str]]:
    timestamp: int | None = None
    signatures: list[str] = []
    for part in header.split(","):
        item = part.strip()
        if "=" not in item:
            return None, []
        key, value = item.split("=", 1)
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
            return None, []
    return timestamp, signatures


def verify_stripe_webhook(
    raw_body: bytes,
    signature_header: str | None,
    *,
    secrets: list[str],
    tolerance_seconds: int = TOLERANCE_SECONDS,
    now: int | None = None,
) -> tuple[bool, int, str]:
    """Verify raw bytes, timestamp skew, header syntax, and dual-secret rotation."""
    if not signature_header:
        return False, 400, "Missing Stripe-Signature header"

    timestamp, signatures = _parse_stripe_signature(signature_header)
    if timestamp is None or not signatures:
        return False, 400, "Malformed Stripe-Signature header"

    current_time = int(time.time()) if now is None else now
    if abs(current_time - timestamp) > tolerance_seconds:
        return False, 400, "Signature timestamp outside tolerance window"

    signed_payload = f"{timestamp}.".encode() + raw_body
    valid = any(
        hmac.compare_digest(
            hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest(),
            provided,
        )
        for secret in secrets
        for provided in signatures
    )
    if not valid:
        return False, 401, "Invalid webhook signature"
    return True, 200, ""


def _record_event_id(event_id: str) -> bool:
    """Return True if this event ID was already processed (replace with Redis/DB in prod)."""
    if event_id in _SEEN_EVENTS:
        return True
    if len(_SEEN_EVENTS) >= MAX_SEEN_EVENTS:
        _SEEN_EVENTS.popitem(last=False)
    _SEEN_EVENTS[event_id] = None
    return False


def create_app() -> Any:
    """Build a FastAPI application exposing POST /webhooks/stripe."""
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title="Hardened Stripe Webhook Example")

    @app.post("/webhooks/stripe")
    async def stripe_webhook(request: Request) -> JSONResponse:
        # Read raw bytes BEFORE calling json.loads().
        raw_body = await request.body()
        sig_header = request.headers.get("stripe-signature")

        secrets = [
            s
            for s in (
                os.environ.get("STRIPE_WEBHOOK_SECRET", ""),
                os.environ.get("STRIPE_WEBHOOK_PREVIOUS_SECRET", ""),
            )
            if s
        ]
        if not secrets:
            return JSONResponse({"error": "Webhook secret not configured"}, status_code=500)

        ok, status_code, error = verify_stripe_webhook(
            raw_body,
            sig_header,
            secrets=secrets,
        )
        if not ok:
            return JSONResponse({"error": error}, status_code=status_code)

        event = json.loads(raw_body.decode("utf-8"))
        event_id = str(event.get("id", ""))
        if event_id and _record_event_id(event_id):
            return JSONResponse(
                {"status": "duplicate", "deduplicated": True},
                status_code=200,
                headers={"X-Webhook-Deduplicated": "true"},
            )

        # Process the verified event idempotently here.
        return JSONResponse({"status": "accepted"}, status_code=200)

    return app
