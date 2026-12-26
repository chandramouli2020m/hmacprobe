"""Unit tests for all built-in webhook provider signers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from hmacprobe.models import ConfigError
from hmacprobe.providers import get_provider, list_providers

FIXED_TS = 1_700_000_000
FIXED_EVENT_ID = "evt1234567890"
SECRET = "whsec_unit_test_secret"
PREVIOUS_SECRET = "whsec_previous_secret"


def _body(provider_name: str) -> bytes:
    provider = get_provider(provider_name)
    return json.dumps(
        provider.build_sample_payload(event_id=FIXED_EVENT_ID),
        separators=(",", ":"),
    ).encode("utf-8")


def test_list_providers_contains_expected_presets() -> None:
    names = [p.name for p in list_providers()]
    assert names == ["generic-hmac", "github", "razorpay", "shopify", "stripe"]


def test_unknown_provider_raises_config_error() -> None:
    with pytest.raises(ConfigError, match="Unknown provider"):
        get_provider("does-not-exist")


def test_generic_hmac_signature_vector() -> None:
    provider = get_provider("generic-hmac")
    body = _body("generic-hmac")
    headers = provider.sign_headers(body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    expected = hmac.new(SECRET.encode(), f"{FIXED_TS}.".encode() + body, hashlib.sha256).hexdigest()
    assert headers["X-Webhook-Signature"] == f"sha256={expected}"
    assert headers["X-Webhook-Timestamp"] == str(FIXED_TS)
    assert headers["X-Webhook-Id"] == FIXED_EVENT_ID


def test_stripe_signature_vector() -> None:
    provider = get_provider("stripe")
    body = _body("stripe")
    headers = provider.sign_headers(body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    expected = hmac.new(SECRET.encode(), f"{FIXED_TS}.".encode() + body, hashlib.sha256).hexdigest()
    assert headers["Stripe-Signature"] == f"t={FIXED_TS},v1={expected}"


def test_github_signature_vector() -> None:
    provider = get_provider("github")
    body = _body("github")
    headers = provider.sign_headers(body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    expected = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert headers["X-Hub-Signature-256"] == f"sha256={expected}"
    assert headers["X-GitHub-Delivery"] == FIXED_EVENT_ID
    assert provider.supports_timestamp is False


def test_shopify_signature_vector() -> None:
    provider = get_provider("shopify")
    body = _body("shopify")
    headers = provider.sign_headers(body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    expected = base64.b64encode(hmac.new(SECRET.encode(), body, hashlib.sha256).digest()).decode(
        "ascii"
    )
    assert headers["X-Shopify-Hmac-Sha256"] == expected
    assert headers["X-Shopify-Webhook-Id"] == FIXED_EVENT_ID
    assert provider.supports_timestamp is False


def test_razorpay_signature_vector() -> None:
    provider = get_provider("razorpay")
    body = _body("razorpay")
    headers = provider.sign_headers(body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    expected = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert headers["X-Razorpay-Signature"] == expected
    assert headers["X-Razorpay-Event-Id"] == FIXED_EVENT_ID
    assert provider.supports_timestamp is False


@pytest.mark.parametrize(
    "provider_name", ["generic-hmac", "stripe", "github", "shopify", "razorpay"]
)
def test_provider_negative_and_dual_secret_helpers(provider_name: str) -> None:
    provider = get_provider(provider_name)
    body = _body(provider_name)

    valid = provider.sign_headers(body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    missing = provider.missing_signature_headers(
        body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID
    )
    assert provider.signature_header not in missing

    invalid = provider.invalid_signature_headers(body, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID)
    assert invalid[provider.signature_header] != valid[provider.signature_header]

    dual = provider.dual_secret_headers(
        body, PREVIOUS_SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID
    )
    assert dual[provider.signature_header] != valid[provider.signature_header]

    variants = provider.malformed_signature_variants(
        body, SECRET, timestamp=FIXED_TS, event_id=FIXED_EVENT_ID
    )
    assert len(variants) >= 3
    for label, hdrs in variants:
        assert label
        assert hdrs != valid
