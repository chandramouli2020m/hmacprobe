"""Generic timestamped HMAC-SHA256 webhook provider preset."""

from __future__ import annotations

from typing import Any

from hmacprobe.providers.base import WebhookProvider, hmac_sha256_hex


class GenericHmacProvider(WebhookProvider):
    """Standard HMAC-SHA256 scheme signing `<timestamp>.<raw_body>`."""

    name = "generic-hmac"
    display_name = "Generic HMAC-SHA256"
    signature_header = "X-Webhook-Signature"
    supports_timestamp = True
    default_tolerance_seconds = 300
    description = "Timestamped HMAC-SHA256 hex digest over `<timestamp>.<raw_body>`."
    remediation_hint = (
        "Compute HMAC-SHA256 over `f'{timestamp}.'.encode() + raw_body`, compare with "
        "`hmac.compare_digest`, and enforce a timestamp tolerance window (e.g. 300s)."
    )

    def build_sample_payload(self, *, event_id: str, amount: int = 1000) -> dict[str, Any]:
        return {
            "id": event_id,
            "type": "webhook.test",
            "data": {"amount": amount, "currency": "USD"},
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
            "X-Webhook-Id": event_id,
            "X-Webhook-Timestamp": str(timestamp),
            self.signature_header: f"sha256={digest}",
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
        valid_sig = base[self.signature_header].removeprefix("sha256=")
        return [
            ("truncated-signature", {**base, self.signature_header: f"sha256={valid_sig[:12]}"}),
            ("unknown-scheme", {**base, self.signature_header: f"sha999={valid_sig}"}),
            ("truncated-timestamp", {**base, "X-Webhook-Timestamp": "not-a-timestamp"}),
        ]
