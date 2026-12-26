"""Safety guardrails: loopback URL enforcement and secret redaction."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit

from hmacprobe.models import UnsafeTargetError

SECRET_MASK = "***"
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_LOOPBACK_HOSTNAMES = frozenset({"localhost"})


def mask_secret(_secret: str | None = None) -> str:
    """Always mask a secret value as `***` without leaking length or affixes."""
    return SECRET_MASK


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Replace any occurrence of non-empty secret values in `text` with `***`."""
    result = text
    # Sort longest-first so overlapping secrets do not leave partial fragments.
    unique = sorted({s for s in secrets if s}, key=len, reverse=True)
    for secret in unique:
        result = result.replace(secret, SECRET_MASK)
    return result


def is_loopback_host(hostname: str) -> bool:
    """Return True if `hostname` strictly refers to a loopback address."""
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized in _LOOPBACK_HOSTNAMES:
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    return ip.is_loopback


def validate_target_url(url: str, *, allow_remote: bool = False) -> str:
    """Validate that a target URL is safe to probe.

    Rejects non-HTTP(S) schemes, missing hostnames, embedded userinfo credentials,
    and any non-loopback host unless `allow_remote=True`.
    """
    cleaned = url.strip()
    if not cleaned:
        raise UnsafeTargetError("Target URL must not be empty.")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeTargetError(
            f"Unsupported URL scheme {scheme!r}; only http and https are allowed."
        )

    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("Target URL must not contain embedded credentials.")

    hostname = parts.hostname
    if not hostname:
        raise UnsafeTargetError("Target URL must include a valid hostname.")

    # Reject invalid explicit ports eagerly.
    try:
        _ = parts.port
    except ValueError as exc:
        raise UnsafeTargetError(f"Target URL has an invalid port: {exc}") from exc

    if not allow_remote and not is_loopback_host(hostname):
        raise UnsafeTargetError(
            f"Refusing non-loopback target host {hostname!r}. "
            "Only 127.0.0.1, localhost, and ::1 are allowed by default. "
            "Pass --allow-remote only for staging endpoints you own or are "
            "explicitly authorized to test."
        )

    return cleaned


def sanitize_url_for_display(url: str, secrets: Iterable[str | None] = ()) -> str:
    """Return a display-safe URL with query secrets redacted."""
    return redact_secrets(url.strip(), secrets)
