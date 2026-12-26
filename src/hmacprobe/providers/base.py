"""Base interface for pluggable webhook signing providers."""

from __future__ import annotations

import base64
import hashlib
import hmac
from abc import ABC, abstractmethod
from typing import Any


def hmac_sha256_hex(secret: str, message: bytes) -> str:
    """Compute lowercase hexadecimal HMAC-SHA256 digest."""
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def hmac_sha256_b64(secret: str, message: bytes) -> str:
    """Compute standard Base64-encoded HMAC-SHA256 digest."""
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_constant_time(expected: str, provided: str) -> bool:
    """Compare two signature strings in constant time."""
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


class WebhookProvider(ABC):
    """Abstract base class defining a webhook signing specification."""

    name: str
    display_name: str
    signature_header: str
    supports_timestamp: bool
    supports_dual_secret: bool = True
    default_tolerance_seconds: int = 300
    description: str
    remediation_hint: str

    @abstractmethod
    def build_sample_payload(self, *, event_id: str, amount: int = 1000) -> dict[str, Any]:
        """Return a deterministic sample JSON event object."""

    @abstractmethod
    def sign_headers(
        self,
        body: bytes,
        secret: str,
        *,
        timestamp: int,
        event_id: str,
    ) -> dict[str, str]:
        """Return full HTTP headers for a validly signed request."""

    @abstractmethod
    def invalid_signature_headers(
        self,
        body: bytes,
        *,
        timestamp: int,
        event_id: str,
    ) -> dict[str, str]:
        """Return headers with a syntactically valid but cryptographically wrong signature."""

    @abstractmethod
    def malformed_signature_variants(
        self,
        body: bytes,
        secret: str,
        *,
        timestamp: int,
        event_id: str,
    ) -> list[tuple[str, dict[str, str]]]:
        """Return `(label, headers)` pairs testing malformed signature header parsing."""

    def missing_signature_headers(
        self,
        body: bytes,
        secret: str,
        *,
        timestamp: int,
        event_id: str,
    ) -> dict[str, str]:
        """Return valid request headers with the signature header omitted."""
        headers = self.sign_headers(body, secret, timestamp=timestamp, event_id=event_id)
        return {k: v for k, v in headers.items() if k.lower() != self.signature_header.lower()}

    def dual_secret_headers(
        self,
        body: bytes,
        previous_secret: str,
        *,
        timestamp: int,
        event_id: str,
    ) -> dict[str, str]:
        """Return headers signed with the previous secret to verify key rotation."""
        return self.sign_headers(body, previous_secret, timestamp=timestamp, event_id=event_id)

    def metadata(self) -> dict[str, Any]:
        """Return JSON-serializable metadata describing this provider."""
        return {
            "name": self.name,
            "display_name": self.display_name,
            "signature_header": self.signature_header,
            "supports_timestamp": self.supports_timestamp,
            "supports_dual_secret": self.supports_dual_secret,
            "default_tolerance_seconds": (
                self.default_tolerance_seconds if self.supports_timestamp else None
            ),
            "description": self.description,
        }
