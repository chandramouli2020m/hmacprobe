"""Razorpay webhook signing preset (`X-Razorpay-Signature`)."""

from __future__ import annotations

from typing import Any

from hmacprobe.providers.base import WebhookProvider, hmac_sha256_hex


class RazorpayProvider(WebhookProvider):
    """Razorpay hex HMAC-SHA256 webhook signature scheme."""

    name = "razorpay"
    display_name = "Razorpay"
    signature_header = "X-Razorpay-Signature"
    supports_timestamp = False
    description = "Razorpay lowercase hex HMAC-SHA256 digest in `X-Razorpay-Signature`."
    remediation_hint = (
        "Compute HMAC-SHA256 hex digest over the raw request body bytes and compare against "
        "`X-Razorpay-Signature` using `hmac.compare_digest`. Deduplicate using "
        "`X-Razorpay-Event-Id`."
    )

    def build_sample_payload(self, *, event_id: str, amount: int = 1000) -> dict[str, Any]:
        return {
            "entity": "event",
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": f"pay_{event_id}",
                        "amount": amount,
                        "currency": "INR",
                    }
                }
            },
        }

    def sign_headers(
        self,
        body: bytes,
        secret: str,
        *,
        timestamp: int,
        event_id: str,
    ) -> dict[str, str]:
        _ = timestamp
        digest = hmac_sha256_hex(secret, body)
        return {
            "Content-Type": "application/json",
            "X-Razorpay-Event-Id": event_id,
            self.signature_header: digest,
        }

    def invalid_signature_headers(
        self,
        body: bytes,
        *,
        timestamp: int,
        event_id: str,
    ) -> dict[str, str]:
        return self.sign_headers(
            body,
            "hmacprobe_intentionally_wrong_secret",
            timestamp=timestamp,
            event_id=event_id,
        )

    def malformed_signature_variants(
        self,
        body: bytes,
        secret: str,
        *,
        timestamp: int,
        event_id: str,
    ) -> list[tuple[str, dict[str, str]]]:
        base = self.sign_headers(body, secret, timestamp=timestamp, event_id=event_id)
        valid_sig = hmac_sha256_hex(secret, body)
        return [
            ("truncated-signature", {**base, self.signature_header: valid_sig[:16]}),
            ("unknown-scheme", {**base, self.signature_header: f"v2={valid_sig}"}),
            ("non-hex-signature", {**base, self.signature_header: "z" * 64}),
        ]
