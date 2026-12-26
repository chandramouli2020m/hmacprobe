"""GitHub webhook signing preset (`X-Hub-Signature-256`)."""

from __future__ import annotations

from typing import Any

from hmacprobe.providers.base import WebhookProvider, hmac_sha256_hex


class GitHubProvider(WebhookProvider):
    """GitHub webhook signature scheme."""

    name = "github"
    display_name = "GitHub"
    signature_header = "X-Hub-Signature-256"
    supports_timestamp = False
    description = "GitHub `X-Hub-Signature-256` header (`sha256=<hex>`) over raw request bytes."
    remediation_hint = (
        "Compute HMAC-SHA256 over the raw request body bytes, prefix with `sha256=`, "
        "and compare with `hmac.compare_digest`. Deduplicate using `X-GitHub-Delivery`."
    )

    def build_sample_payload(self, *, event_id: str, amount: int = 1000) -> dict[str, Any]:
        return {
            "zen": "Non-blocking is better than blocking.",
            "hook_id": amount,
            "delivery": event_id,
            "repository": {"full_name": "example/hmacprobe-fixture"},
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
            "X-GitHub-Event": "ping",
            "X-GitHub-Delivery": event_id,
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
        valid_sig = hmac_sha256_hex(secret, body)
        return [
            ("truncated-signature", {**base, self.signature_header: f"sha256={valid_sig[:10]}"}),
            ("unknown-scheme", {**base, self.signature_header: f"md5={valid_sig[:32]}"}),
            ("missing-prefix", {**base, self.signature_header: valid_sig}),
        ]
