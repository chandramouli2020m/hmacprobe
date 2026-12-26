"""Stripe webhook signing preset (`Stripe-Signature: t=...,v1=...`)."""

from __future__ import annotations

from typing import Any

from hmacprobe.providers.base import WebhookProvider, hmac_sha256_hex


class StripeProvider(WebhookProvider):
    """Stripe webhook signature scheme."""

    name = "stripe"
    display_name = "Stripe"
    signature_header = "Stripe-Signature"
    supports_timestamp = True
    default_tolerance_seconds = 300
    description = "Stripe `Stripe-Signature` header (`t=<ts>,v1=<hex>`) with replay tolerance."
    remediation_hint = (
        "Verify `Stripe-Signature` using `stripe.Webhook.construct_event(raw_body, sig, secret)` "
        "or compute HMAC-SHA256 over `t + '.' + raw_body` with `hmac.compare_digest`."
    )

    def build_sample_payload(self, *, event_id: str, amount: int = 1000) -> dict[str, Any]:
        return {
            "id": f"evt_{event_id}",
            "object": "event",
            "api_version": "2024-06-20",
            "type": "payment_intent.succeeded",
            "data": {
                "object": {
                    "id": f"pi_{event_id}",
                    "amount": amount,
                    "currency": "usd",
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
        signed_payload = f"{timestamp}.".encode() + body
        digest = hmac_sha256_hex(secret, signed_payload)
        return {
            "Content-Type": "application/json",
            self.signature_header: f"t={timestamp},v1={digest}",
            "X-Request-Id": f"req_{event_id}",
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
            "whsec_hmacprobe_intentionally_wrong",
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
        signed_payload = f"{timestamp}.".encode() + body
        valid_sig = hmac_sha256_hex(secret, signed_payload)
        return [
            ("truncated-timestamp", {**base, self.signature_header: f"t=123,v1={valid_sig}"}),
            ("truncated-signature", {**base, self.signature_header: f"t={timestamp},v1=deadbeef"}),
            ("unknown-scheme", {**base, self.signature_header: f"t={timestamp},v9={valid_sig}"}),
        ]
