"""Registry of built-in webhook signature providers."""

from __future__ import annotations

from hmacprobe.models import ConfigError
from hmacprobe.providers.base import WebhookProvider
from hmacprobe.providers.generic_hmac import GenericHmacProvider
from hmacprobe.providers.github import GitHubProvider
from hmacprobe.providers.razorpay import RazorpayProvider
from hmacprobe.providers.shopify import ShopifyProvider
from hmacprobe.providers.stripe import StripeProvider

PROVIDERS: dict[str, WebhookProvider] = {
    "generic-hmac": GenericHmacProvider(),
    "stripe": StripeProvider(),
    "github": GitHubProvider(),
    "shopify": ShopifyProvider(),
    "razorpay": RazorpayProvider(),
}


def get_provider(name: str) -> WebhookProvider:
    """Look up a webhook provider preset by name (case-insensitive)."""
    key = name.strip().lower()
    provider = PROVIDERS.get(key)
    if provider is None:
        supported = ", ".join(sorted(PROVIDERS))
        raise ConfigError(f"Unknown provider {name!r}. Supported providers: {supported}.")
    return provider


def list_providers() -> list[WebhookProvider]:
    """Return all registered provider presets in deterministic order."""
    return [PROVIDERS[key] for key in sorted(PROVIDERS)]


__all__ = [
    "PROVIDERS",
    "GenericHmacProvider",
    "GitHubProvider",
    "RazorpayProvider",
    "ShopifyProvider",
    "StripeProvider",
    "WebhookProvider",
    "get_provider",
    "list_providers",
]
