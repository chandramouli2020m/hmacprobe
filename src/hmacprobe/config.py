"""TOML configuration loader and starter config generator."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from hmacprobe.models import ConfigError

DEFAULT_CONFIG_FILENAME = ".hmacprobe.toml"

STARTER_CONFIG = """\
# hmacprobe configuration file
# Never commit plaintext webhook secrets to version control.
# Reference environment variable names via `secret_env` / `previous_secret_env`.

url = "http://127.0.0.1:8000/webhooks/stripe"
provider = "stripe"
secret_env = "WEBHOOK_SECRET"
# previous_secret_env = "WEBHOOK_PREVIOUS_SECRET"
format = "table"
timeout = 10.0
skew_seconds = 900
fail_on_warn = false
# allow_remote = false
"""


@dataclass(frozen=True, slots=True)
class ProbeConfig:
    """Parsed values loaded from a `.hmacprobe.toml` file."""

    url: str | None = None
    provider: str | None = None
    secret_env: str | None = None
    previous_secret_env: str | None = None
    output_format: str | None = None
    timeout: float | None = None
    skew_seconds: int | None = None
    fail_on_warn: bool | None = None
    allow_remote: bool | None = None


_ALLOWED_KEYS = frozenset(
    {
        "url",
        "provider",
        "secret_env",
        "previous_secret_env",
        "format",
        "timeout",
        "skew_seconds",
        "fail_on_warn",
        "allow_remote",
    }
)


def _as_optional_str(data: dict[str, object], key: str) -> str | None:
    if key not in data:
        return None
    val = data[key]
    if not isinstance(val, str):
        raise ConfigError(f"Config key {key!r} must be a string.")
    return val


def _as_optional_bool(data: dict[str, object], key: str) -> bool | None:
    if key not in data:
        return None
    val = data[key]
    if not isinstance(val, bool):
        raise ConfigError(f"Config key {key!r} must be a boolean.")
    return val


def _as_optional_float(data: dict[str, object], key: str) -> float | None:
    if key not in data:
        return None
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"Config key {key!r} must be a number.")
    return float(val)


def _as_optional_int(data: dict[str, object], key: str) -> int | None:
    if key not in data:
        return None
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"Config key {key!r} must be an integer.")
    return val


def load_config(path: Path) -> ProbeConfig:
    """Load and validate a `.hmacprobe.toml` configuration file."""
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = tomllib.loads(raw_text)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse config file {path}: {exc}") from exc

    if "secret" in data or "previous_secret" in data:
        raise ConfigError(
            "Plaintext `secret` / `previous_secret` keys are disallowed in config files. "
            "Use `secret_env` / `previous_secret_env` instead."
        )

    unknown = sorted(set(data) - _ALLOWED_KEYS)
    if unknown:
        raise ConfigError(f"Unknown config key(s) in {path}: {', '.join(unknown)}.")

    return ProbeConfig(
        url=_as_optional_str(data, "url"),
        provider=_as_optional_str(data, "provider"),
        secret_env=_as_optional_str(data, "secret_env"),
        previous_secret_env=_as_optional_str(data, "previous_secret_env"),
        output_format=_as_optional_str(data, "format"),
        timeout=_as_optional_float(data, "timeout"),
        skew_seconds=_as_optional_int(data, "skew_seconds"),
        fail_on_warn=_as_optional_bool(data, "fail_on_warn"),
        allow_remote=_as_optional_bool(data, "allow_remote"),
    )


def write_starter_config(path: Path, *, force: bool = False) -> Path:
    """Write a safe starter `.hmacprobe.toml` file."""
    if path.exists() and not force:
        raise ConfigError(f"Config file already exists: {path}. Pass --force to overwrite.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(STARTER_CONFIG, encoding="utf-8")
    return path
