"""Hardened GitHub webhook verification view snippet for Django.

Wire `github_webhook` into your `urls.py`:
    path("webhooks/github", github_webhook, name="github-webhook"),
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections import OrderedDict
from typing import Any

MAX_SEEN_DELIVERIES = 10_000
_SEEN_DELIVERIES: OrderedDict[str, None] = OrderedDict()


def verify_github_signature(
    raw_body: bytes,
    signature_header: str | None,
    *,
    secrets: list[str],
) -> tuple[bool, int, str]:
    """Verify `X-Hub-Signature-256` against unmodified raw request bytes."""
    if not signature_header:
        return False, 400, "Missing X-Hub-Signature-256 header"

    if not signature_header.startswith("sha256="):
        return False, 400, "Unsupported signature scheme"

    provided_hex = signature_header.removeprefix("sha256=").lower()
    if len(provided_hex) != 64:
        return False, 400, "Malformed signature digest length"

    try:
        bytes.fromhex(provided_hex)
    except ValueError:
        return False, 400, "Malformed hexadecimal signature"

    matched = any(
        hmac.compare_digest(
            hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest(),
            provided_hex,
        )
        for secret in secrets
    )
    if not matched:
        return False, 401, "Invalid GitHub webhook signature"

    return True, 200, ""


def _record_delivery(delivery_id: str) -> bool:
    """Return True if delivery was already seen (replace with DB/Redis in production)."""
    if delivery_id in _SEEN_DELIVERIES:
        return True
    if len(_SEEN_DELIVERIES) >= MAX_SEEN_DELIVERIES:
        _SEEN_DELIVERIES.popitem(last=False)
    _SEEN_DELIVERIES[delivery_id] = None
    return False


def github_webhook(request: Any) -> Any:
    """Django view enforcing raw-body HMAC-SHA256 verification and deduplication."""
    from django.http import JsonResponse

    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed"}, status=405)

    secrets = [
        s
        for s in (
            os.environ.get("GITHUB_WEBHOOK_SECRET", ""),
            os.environ.get("GITHUB_WEBHOOK_PREVIOUS_SECRET", ""),
        )
        if s
    ]
    if not secrets:
        return JsonResponse({"error": "Webhook secret not configured"}, status=500)

    # Read raw bytes BEFORE JSON parsing.
    raw_body: bytes = request.body
    sig_header: str | None = request.headers.get("X-Hub-Signature-256")
    ok, status_code, error = verify_github_signature(raw_body, sig_header, secrets=secrets)
    if not ok:
        return JsonResponse({"error": error}, status=status_code)

    delivery_id = str(request.headers.get("X-GitHub-Delivery", ""))
    if delivery_id and _record_delivery(delivery_id):
        response = JsonResponse({"status": "duplicate", "deduplicated": True}, status=200)
        response["X-Webhook-Deduplicated"] = "true"
        return response

    _payload = json.loads(raw_body.decode("utf-8"))
    # Handle verified webhook event idempotently here.
    return JsonResponse({"status": "accepted"}, status=200)
