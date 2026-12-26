"""Command-line interface for hmacprobe."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

from hmacprobe import __version__
from hmacprobe.config import (
    DEFAULT_CONFIG_FILENAME,
    ProbeConfig,
    load_config,
    write_starter_config,
)
from hmacprobe.demo_server import (
    DEFAULT_DEMO_HOST,
    DEFAULT_DEMO_PORT,
    DEFAULT_DEMO_SECRET,
    serve_demo_server,
)
from hmacprobe.models import ConfigError, UnsafeTargetError
from hmacprobe.probes import DEFAULT_SKEW_SECONDS, run_conformance_suite
from hmacprobe.providers import get_provider, list_providers
from hmacprobe.reporters import format_json, format_sarif, format_table
from hmacprobe.runner import DEFAULT_TIMEOUT_SECONDS
from hmacprobe.security import is_loopback_host, redact_secrets, validate_target_url

_SUPPORTED_FORMATS = ("table", "json", "sarif")


def _configure_stdio_utf8() -> None:
    """Best-effort UTF-8 reconfiguration for Windows PowerShell compatibility."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hmacprobe",
        description=(
            "Black-box webhook signature, tampering, and replay-protection conformance tester."
        ),
    )
    parser.add_argument("--version", action="version", version=f"hmacprobe {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # `hmacprobe test`
    test_parser = subparsers.add_parser(
        "test",
        help="Run webhook conformance probes against a target endpoint.",
    )
    test_parser.add_argument("--url", help="Target webhook endpoint URL.")
    test_parser.add_argument(
        "--provider",
        help="Webhook signing preset (default: generic-hmac).",
    )
    test_parser.add_argument(
        "--secret",
        help="Signing secret (prefer --secret-env to avoid shell history exposure).",
    )
    test_parser.add_argument(
        "--secret-env",
        help="Environment variable name holding the signing secret.",
    )
    test_parser.add_argument(
        "--previous-secret",
        help="Previous signing secret for dual-secret key rotation check.",
    )
    test_parser.add_argument(
        "--previous-secret-env",
        help="Environment variable name holding the previous signing secret.",
    )
    test_parser.add_argument(
        "--format",
        dest="output_format",
        choices=_SUPPORTED_FORMATS,
        help="Output report format (default: table).",
    )
    test_parser.add_argument(
        "--output",
        type=Path,
        help="Optional file path to write the rendered report.",
    )
    test_parser.add_argument(
        "--timeout",
        type=float,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    test_parser.add_argument(
        "--skew-seconds",
        type=int,
        help=(
            f"Timestamp skew for stale/future probes in seconds (default: {DEFAULT_SKEW_SECONDS})."
        ),
    )
    test_parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        default=None,
        help="Exit with code 1 when any WARN finding is reported.",
    )
    test_parser.add_argument(
        "--allow-remote",
        action="store_true",
        default=None,
        help=(
            "Allow non-loopback target URLs. Use ONLY against staging endpoints you own "
            "or are explicitly authorized to test."
        ),
    )
    test_parser.add_argument(
        "--config",
        type=Path,
        help=f"Path to TOML configuration file (e.g. {DEFAULT_CONFIG_FILENAME}).",
    )
    test_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in table output.",
    )

    # `hmacprobe providers`
    providers_parser = subparsers.add_parser(
        "providers",
        help="List built-in webhook signature provider presets.",
    )
    providers_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )

    # `hmacprobe init-config`
    init_parser = subparsers.add_parser(
        "init-config",
        help="Write a starter .hmacprobe.toml configuration file.",
    )
    init_parser.add_argument(
        "--output",
        type=Path,
        default=Path(DEFAULT_CONFIG_FILENAME),
        help=f"Output file path (default: {DEFAULT_CONFIG_FILENAME}).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing configuration file.",
    )

    # `hmacprobe demo-server`
    demo_parser = subparsers.add_parser(
        "demo-server",
        help="Start a loopback-only vulnerable or hardened webhook fixture server.",
    )
    demo_parser.add_argument(
        "--mode",
        choices=("hardened", "vulnerable"),
        default="hardened",
        help="Fixture verification behavior (default: hardened).",
    )
    demo_parser.add_argument(
        "--host",
        default=DEFAULT_DEMO_HOST,
        help=f"Loopback bind address (default: {DEFAULT_DEMO_HOST}).",
    )
    demo_parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_DEMO_PORT,
        help=f"Bind port (default: {DEFAULT_DEMO_PORT}).",
    )
    demo_parser.add_argument(
        "--secret",
        default=DEFAULT_DEMO_SECRET,
        help="Signing secret for the local demo server.",
    )
    demo_parser.add_argument(
        "--previous-secret",
        default=None,
        help="Optional previous secret accepted by the demo server.",
    )

    return parser


def _resolve_secret(
    direct_value: str | None,
    env_var: str | None,
    *,
    label: str,
    required: bool,
) -> str | None:
    if direct_value and env_var:
        raise ConfigError(f"Specify either --{label} or --{label}-env, not both.")
    if env_var:
        env_val = os.environ.get(env_var)
        if not env_val:
            raise ConfigError(f"Environment variable {env_var!r} for {label} is not set or empty.")
        return env_val
    if direct_value is not None:
        if not direct_value:
            raise ConfigError(f"--{label} must not be empty.")
        return direct_value
    if required:
        raise ConfigError(f"Missing signing secret. Pass --{label} or --{label}-env.")
    return None


def _cmd_providers(args: argparse.Namespace) -> int:
    providers = list_providers()
    if args.output_format == "json":
        print(json.dumps([p.metadata() for p in providers], indent=2))
        return 0

    name_w = max(len("PROVIDER"), *(len(p.name) for p in providers))
    hdr_w = max(len("SIGNATURE HEADER"), *(len(p.signature_header) for p in providers))
    header = f"{'PROVIDER':<{name_w}}  {'SIGNATURE HEADER':<{hdr_w}}  {'TIMESTAMP':<9}  DESCRIPTION"
    print(header)
    print("-" * len(header))
    for p in providers:
        ts = "yes" if p.supports_timestamp else "no"
        print(f"{p.name:<{name_w}}  {p.signature_header:<{hdr_w}}  {ts:<9}  {p.description}")
    return 0


def _cmd_init_config(args: argparse.Namespace) -> int:
    path = write_starter_config(args.output, force=args.force)
    print(f"Wrote starter config to {path}")
    return 0


def _cmd_demo_server(args: argparse.Namespace) -> int:
    try:
        return serve_demo_server(
            host=args.host,
            port=args.port,
            mode=args.mode,
            secret=args.secret,
            previous_secret=args.previous_secret,
        )
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _cmd_test(args: argparse.Namespace) -> int:
    cfg = load_config(args.config) if args.config is not None else ProbeConfig()

    url = args.url if args.url is not None else cfg.url
    if not url:
        raise ConfigError("Missing target URL. Pass --url or set `url` in config.")

    provider_name = args.provider or cfg.provider or "generic-hmac"
    provider = get_provider(provider_name)

    secret_env = (
        args.secret_env
        if args.secret_env is not None
        else (None if args.secret is not None else cfg.secret_env)
    )
    prev_secret_env = (
        args.previous_secret_env
        if args.previous_secret_env is not None
        else (None if args.previous_secret is not None else cfg.previous_secret_env)
    )

    secret = _resolve_secret(args.secret, secret_env, label="secret", required=True)
    assert secret is not None
    previous_secret = _resolve_secret(
        args.previous_secret, prev_secret_env, label="previous-secret", required=False
    )

    output_format = args.output_format or cfg.output_format or "table"
    if output_format not in _SUPPORTED_FORMATS:
        raise ConfigError(
            f"Unsupported format {output_format!r}. Choose one of: {', '.join(_SUPPORTED_FORMATS)}."
        )

    timeout = (
        args.timeout
        if args.timeout is not None
        else (cfg.timeout if cfg.timeout is not None else DEFAULT_TIMEOUT_SECONDS)
    )
    if timeout <= 0:
        raise ConfigError("--timeout must be greater than 0.")

    skew_seconds = (
        args.skew_seconds
        if args.skew_seconds is not None
        else (cfg.skew_seconds if cfg.skew_seconds is not None else DEFAULT_SKEW_SECONDS)
    )
    if skew_seconds <= 0:
        raise ConfigError("--skew-seconds must be greater than 0.")

    fail_on_warn = (
        args.fail_on_warn
        if args.fail_on_warn is not None
        else (cfg.fail_on_warn if cfg.fail_on_warn is not None else False)
    )
    allow_remote = (
        args.allow_remote
        if args.allow_remote is not None
        else (cfg.allow_remote if cfg.allow_remote is not None else False)
    )

    validated_url = validate_target_url(url, allow_remote=allow_remote)
    hostname = urlsplit(validated_url).hostname or ""
    if allow_remote and not is_loopback_host(hostname):
        print(
            "NOTICE: --allow-remote enabled for non-loopback target. "
            "Proceeding strictly under the assertion that you own or are explicitly "
            "authorized to test this endpoint.",
            file=sys.stderr,
        )

    report = run_conformance_suite(
        url=validated_url,
        provider=provider,
        secret=secret,
        previous_secret=previous_secret,
        timeout=timeout,
        skew_seconds=skew_seconds,
        allow_remote=allow_remote,
    )

    if output_format == "json":
        rendered = format_json(report)
    elif output_format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_table(report, use_color=False if args.no_color else None)

    # Final defense-in-depth redaction pass before writing anywhere.
    rendered = redact_secrets(rendered, (secret, previous_secret))

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return report.exit_code(fail_on_warn=fail_on_warn)


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for the `hmacprobe` CLI."""
    _configure_stdio_utf8()
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.command == "providers":
            return _cmd_providers(args)
        if args.command == "init-config":
            return _cmd_init_config(args)
        if args.command == "demo-server":
            return _cmd_demo_server(args)
        if args.command == "test":
            return _cmd_test(args)
        raise ConfigError(f"Unknown command: {args.command}")
    except (ConfigError, UnsafeTargetError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
