"""Shopify webhook signing preset (`X-Shopify-Hmac-Sha256`)."""

from __future__ import annotations

from typing import Any

from hmacprobe.providers.base import WebhookProvider, hmac_sha256_b64


class ShopifyProvider(WebhookProvider):
    """Shopify Base64 HMAC-SHA256 webhook signature scheme."""

    name = "shopify"
    display_name = "Shopify"
    signature_header = "X-Shopify-Hmac-Sha256"
    supports_timestamp = False
    description = "Shopify Base64-encoded HMAC-SHA256 digest in `X-Shopify-Hmac-Sha256`."
    remediation_hint = (
        "Compute Base64(HMAC-SHA256(secret, raw_body)) and compare against "
        "`X-Shopify-Hmac-Sha256` using `hmac.compare_digest`. Deduplicate using "
        "`X-Shopify-Webhook-Id`."
    )

    def build_sample_payload(self, *, event_id: str, amount: int = 1000) -> dict[str, Any]:
        return {
            "id": amount,
            "order_number": amount,
            "webhook_event_id": event_id,
            "currency": "USD",
            "total_price": "10.00",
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
        digest_b64 = hmac_sha256_b64(secret, body)
        return {
            "Content-Type": "application/json",
            "X-Shopify-Topic": "orders/create",
            "X-Shopify-Webhook-Id": event_id,
            "X-Shopify-Shop-Domain": "fixture.myshopify.local",
            self.signature_header: digest_b64,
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
        valid_b64 = hmac_sha256_b64(secret, body)
        return [
            ("truncated-signature", {**base, self.signature_header: valid_b64[:12]}),
            ("invalid-base64", {**base, self.signature_header: "%%%not-base64%%%"}),
            ("unknown-scheme", {**base, self.signature_header: f"sha256={valid_b64}"}),
        ]
