"""Tests for loopback safety guardrails and secret redaction."""

from __future__ import annotations

import pytest

from hmacprobe.models import UnsafeTargetError
from hmacprobe.security import is_loopback_host, mask_secret, redact_secrets, validate_target_url


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "127.0.0.2", "localhost", "LOCALHOST", "::1"],
)
def test_loopback_hosts_allowed(host: str) -> None:
    assert is_loopback_host(host) is True


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "example.com", "localhost.evil.com", "10.0.0.1", "192.168.1.10", ""],
)
def test_non_loopback_hosts_rejected(host: str) -> None:
    assert is_loopback_host(host) is False


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/webhooks/stripe",
        "http://localhost:8000/webhooks/github",
        "http://[::1]:8000/webhooks/shopify",
        "https://127.0.0.1/webhooks/razorpay",
    ],
)
def test_validate_target_url_allows_loopback(url: str) -> None:
    assert validate_target_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/webhooks/stripe",
        "http://10.0.0.5:8000/webhooks/stripe",
        "http://0.0.0.0:8000/webhooks/stripe",
        "http://localhost.evil.com/webhooks/stripe",
        "ftp://127.0.0.1/webhooks/stripe",
        "http://user:pass@127.0.0.1:8000/webhooks/stripe",
        "",
    ],
)
def test_validate_target_url_blocks_unsafe_targets(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        validate_target_url(url, allow_remote=False)


def test_validate_target_url_allows_remote_when_explicit() -> None:
    url = "https://staging.example.com/webhooks/stripe"
    assert validate_target_url(url, allow_remote=True) == url


def test_secret_mask_and_redaction() -> None:
    assert mask_secret("whsec_super_secret_value") == "***"
    assert mask_secret(None) == "***"

    secret = "whsec_super_secret_value"
    prev = "whsec_prev"
    text = f"error sending with {secret} or {prev}"
    redacted = redact_secrets(text, (secret, prev))
    assert secret not in redacted
    assert prev not in redacted
    assert redacted == "error sending with *** or ***"
