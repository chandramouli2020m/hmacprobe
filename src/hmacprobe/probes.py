"""Deterministic webhook signature, tampering, and replay conformance probes."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from typing import Any

from hmacprobe.models import Finding, HttpResponse, ProbeReport, Severity, Status
from hmacprobe.providers.base import WebhookProvider
from hmacprobe.runner import DEFAULT_TIMEOUT_SECONDS, send_webhook_request
from hmacprobe.security import redact_secrets, sanitize_url_for_display, validate_target_url

TOOL_NAME = "hmacprobe"
TOOL_VERSION = "1.0.0"
DEFAULT_SKEW_SECONDS = 900  # 15 minutes

_DEDUP_HEADER_NAMES = (
    "x-webhook-deduplicated",
    "x-idempotent-replayed",
    "x-idempotency-replayed",
    "x-duplicate-delivery",
)
_DEDUP_BODY_MARKERS = (
    "duplicate",
    "already_processed",
    "already processed",
    "deduplicated",
    "idempotent",
    "replayed",
    "ignored",
)

SenderFunc = Callable[[str, bytes, dict[str, str]], HttpResponse]


def _is_2xx(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def _is_4xx(status: int | None) -> bool:
    return status is not None and 400 <= status < 500


def _is_3xx(status: int | None) -> bool:
    return status is not None and 300 <= status < 400


def _is_5xx(status: int | None) -> bool:
    return status is not None and 500 <= status < 600


def _serialize_compact(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=False).encode("utf-8")


def _serialize_reformatted(payload: dict[str, Any]) -> bytes:
    """Produce semantically identical JSON with different whitespace/formatting."""
    return json.dumps(payload, indent=2, sort_keys=False).encode("utf-8")


def _has_deduplication_signal(response: HttpResponse) -> bool:
    for header_name in _DEDUP_HEADER_NAMES:
        value = response.get_header(header_name)
        if value and value.strip().lower() in {"1", "true", "yes", "duplicate", "replayed"}:
            return True

    if not response.body:
        return False

    try:
        text = response.body.decode("utf-8", errors="ignore").lower()
    except Exception:
        return False

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return any(marker in text for marker in _DEDUP_BODY_MARKERS)

    if isinstance(parsed, dict):
        for key in ("duplicate", "deduplicated", "replayed", "already_processed", "idempotent"):
            if parsed.get(key) is True:
                return True
        status_value = str(parsed.get("status", "")).lower()
        message_value = str(parsed.get("message", "")).lower()
        if any(marker in status_value or marker in message_value for marker in _DEDUP_BODY_MARKERS):
            return True
    return any(marker in text for marker in _DEDUP_BODY_MARKERS)


def _evaluate_expect_4xx(
    *,
    probe_id: str,
    severity: Severity,
    response: HttpResponse,
    remediation: str,
    secrets: list[str | None],
    context: str | None = None,
) -> Finding:
    status = response.status_code
    if response.error:
        return Finding(
            probe_id=probe_id,
            severity=severity,
            status=Status.FAIL,
            expected="4xx",
            observed_status=None,
            remediation=remediation,
            detail=redact_secrets(response.error, secrets),
        )
    if _is_4xx(status):
        return Finding(
            probe_id=probe_id,
            severity=severity,
            status=Status.PASS,
            expected="4xx",
            observed_status=status,
            remediation=remediation,
            detail=context,
        )
    if _is_3xx(status):
        detail = f"Unexpected redirect (HTTP {status}); redirects are not followed."
    elif _is_5xx(status):
        detail = f"Server returned HTTP {status} instead of rejecting cleanly with 4xx."
    else:
        detail = f"Accepted invalid request with HTTP {status}."
    if context:
        detail = f"{context}: {detail}"
    return Finding(
        probe_id=probe_id,
        severity=severity,
        status=Status.FAIL,
        expected="4xx",
        observed_status=status,
        remediation=remediation,
        detail=redact_secrets(detail, secrets),
    )


def _new_event_id(id_factory: Callable[[], str]) -> str:
    return id_factory()


def run_conformance_suite(
    *,
    url: str,
    provider: WebhookProvider,
    secret: str,
    previous_secret: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    skew_seconds: int = DEFAULT_SKEW_SECONDS,
    allow_remote: bool = False,
    sender: SenderFunc | None = None,
    clock: Callable[[], int] | None = None,
    id_factory: Callable[[], str] | None = None,
) -> ProbeReport:
    """Execute the full black-box webhook conformance test suite."""
    validated_url = validate_target_url(url, allow_remote=allow_remote)
    secrets: list[str | None] = [secret, previous_secret]

    now_fn = clock if clock is not None else lambda: int(time.time())
    gen_id = id_factory if id_factory is not None else lambda: uuid.uuid4().hex[:16]

    def _send(body: bytes, headers: dict[str, str]) -> HttpResponse:
        if sender is not None:
            return sender(validated_url, body, headers)
        return send_webhook_request(
            validated_url,
            body,
            headers,
            timeout=timeout,
            allow_remote=allow_remote,
            secrets_to_redact=secrets,
        )

    findings: list[Finding] = []
    safe_target = sanitize_url_for_display(validated_url, secrets)

    # 1. Valid baseline request (expects 2xx).
    base_event_id = _new_event_id(gen_id)
    base_ts = now_fn()
    base_payload = provider.build_sample_payload(event_id=base_event_id, amount=1000)
    base_body = _serialize_compact(base_payload)
    base_headers = provider.sign_headers(
        base_body,
        secret,
        timestamp=base_ts,
        event_id=base_event_id,
    )
    baseline_resp = _send(base_body, base_headers)
    if baseline_resp.error:
        findings.append(
            Finding(
                probe_id="valid-baseline",
                severity=Severity.CRITICAL,
                status=Status.FAIL,
                expected="2xx",
                observed_status=None,
                remediation="Ensure the target endpoint is reachable and accepts HTTPS/HTTP POST.",
                detail=redact_secrets(baseline_resp.error, secrets),
            )
        )
        # Skip remaining probes rather than compounding repeated transport timeouts.
        for skip_id, skip_sev, skip_expected, skip_rem in (
            ("missing-signature", Severity.CRITICAL, "4xx", provider.remediation_hint),
            ("invalid-signature", Severity.CRITICAL, "4xx", provider.remediation_hint),
            ("single-byte-body-tamper", Severity.CRITICAL, "4xx", provider.remediation_hint),
            (
                "raw-body-whitespace-mutation",
                Severity.HIGH,
                "4xx",
                "Verify HMAC against the raw request body bytes before parsing JSON.",
            ),
            (
                "stale-timestamp",
                Severity.HIGH,
                "4xx",
                "Reject webhook timestamps older than your replay tolerance window.",
            ),
            (
                "future-timestamp-skew",
                Severity.MEDIUM,
                "4xx",
                "Reject webhook timestamps skewed too far into the future.",
            ),
            (
                "replay-delivery",
                Severity.MEDIUM,
                "4xx or deduplicated 2xx",
                "Track processed delivery IDs to safely deduplicate retried webhooks.",
            ),
            (
                "malformed-signature-header",
                Severity.HIGH,
                "4xx",
                "Strictly parse signature headers and return 400/401 on malformed values.",
            ),
            (
                "dual-secret-rotation",
                Severity.MEDIUM,
                "2xx",
                "Accept signatures generated with the previous secret during rotation.",
            ),
        ):
            findings.append(
                Finding(
                    probe_id=skip_id,
                    severity=skip_sev,
                    status=Status.SKIP,
                    expected=skip_expected,
                    observed_status=None,
                    remediation=skip_rem,
                    detail="Skipped because valid-baseline failed with a transport error.",
                )
            )
        return ProbeReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            target=safe_target,
            provider=provider.name,
            findings=findings,
        )

    baseline_status = baseline_resp.status_code
    if _is_2xx(baseline_status):
        findings.append(
            Finding(
                probe_id="valid-baseline",
                severity=Severity.INFO,
                status=Status.PASS,
                expected="2xx",
                observed_status=baseline_status,
                remediation="Valid signed baseline request accepted.",
            )
        )
    else:
        detail = (
            f"Valid signed request was rejected or redirected with HTTP {baseline_status}. "
            "Check provider preset, signing secret, and server clock."
        )
        findings.append(
            Finding(
                probe_id="valid-baseline",
                severity=Severity.CRITICAL,
                status=Status.FAIL,
                expected="2xx",
                observed_status=baseline_status,
                remediation=provider.remediation_hint,
                detail=redact_secrets(detail, secrets),
            )
        )

    # 2. Missing signature header (expects 4xx).
    missing_event_id = _new_event_id(gen_id)
    missing_body = _serialize_compact(provider.build_sample_payload(event_id=missing_event_id))
    missing_headers = provider.missing_signature_headers(
        missing_body, secret, timestamp=now_fn(), event_id=missing_event_id
    )
    findings.append(
        _evaluate_expect_4xx(
            probe_id="missing-signature",
            severity=Severity.CRITICAL,
            response=_send(missing_body, missing_headers),
            remediation=(
                f"Require the `{provider.signature_header}` header on every request "
                "and return 400 or 401 when missing."
            ),
            secrets=secrets,
        )
    )

    # 3. Wrong secret / invalid signature (expects 4xx).
    invalid_event_id = _new_event_id(gen_id)
    invalid_body = _serialize_compact(provider.build_sample_payload(event_id=invalid_event_id))
    invalid_headers = provider.invalid_signature_headers(
        invalid_body, timestamp=now_fn(), event_id=invalid_event_id
    )
    findings.append(
        _evaluate_expect_4xx(
            probe_id="invalid-signature",
            severity=Severity.CRITICAL,
            response=_send(invalid_body, invalid_headers),
            remediation=provider.remediation_hint,
            secrets=secrets,
        )
    )

    # 4. Single-byte body tamper after signing (expects 4xx).
    tamper_event_id = _new_event_id(gen_id)
    tamper_ts = now_fn()
    tamper_original = _serialize_compact(
        provider.build_sample_payload(event_id=tamper_event_id, amount=1000)
    )
    tamper_headers = provider.sign_headers(
        tamper_original, secret, timestamp=tamper_ts, event_id=tamper_event_id
    )
    # Keep valid JSON while mutating exactly one byte (`1000` -> `1001`).
    tamper_body = tamper_original.replace(b"1000", b"1001", 1)
    if tamper_body == tamper_original:
        tamper_body = _serialize_compact(
            provider.build_sample_payload(event_id=tamper_event_id, amount=1001)
        )
    findings.append(
        _evaluate_expect_4xx(
            probe_id="single-byte-body-tamper",
            severity=Severity.CRITICAL,
            response=_send(tamper_body, tamper_headers),
            remediation="Verify HMAC over the unmodified raw request bytes before processing.",
            secrets=secrets,
        )
    )

    # 5. JSON whitespace/reformatting mutation after signing (expects 4xx).
    ws_event_id = _new_event_id(gen_id)
    ws_ts = now_fn()
    ws_payload = provider.build_sample_payload(event_id=ws_event_id, amount=1000)
    ws_signed_body = _serialize_compact(ws_payload)
    ws_headers = provider.sign_headers(
        ws_signed_body, secret, timestamp=ws_ts, event_id=ws_event_id
    )
    ws_mutated_body = _serialize_reformatted(ws_payload)
    findings.append(
        _evaluate_expect_4xx(
            probe_id="raw-body-whitespace-mutation",
            severity=Severity.HIGH,
            response=_send(ws_mutated_body, ws_headers),
            remediation="Verify HMAC against the raw request body bytes before parsing JSON.",
            secrets=secrets,
        )
    )

    # 6. Stale timestamp outside tolerance window (timestamped providers only).
    if provider.supports_timestamp:
        stale_event_id = _new_event_id(gen_id)
        stale_ts = now_fn() - skew_seconds
        stale_body = _serialize_compact(provider.build_sample_payload(event_id=stale_event_id))
        stale_headers = provider.sign_headers(
            stale_body, secret, timestamp=stale_ts, event_id=stale_event_id
        )
        findings.append(
            _evaluate_expect_4xx(
                probe_id="stale-timestamp",
                severity=Severity.HIGH,
                response=_send(stale_body, stale_headers),
                remediation=(
                    f"Reject timestamps older than the replay tolerance window "
                    f"(default {provider.default_tolerance_seconds}s) with HTTP 400 or 401."
                ),
                secrets=secrets,
            )
        )
    else:
        findings.append(
            Finding(
                probe_id="stale-timestamp",
                severity=Severity.INFO,
                status=Status.SKIP,
                expected="4xx",
                observed_status=None,
                remediation=(
                    f"Provider `{provider.name}` does not include a signed timestamp header; "
                    "rely on delivery ID deduplication instead."
                ),
                detail=f"Not applicable to `{provider.name}`.",
            )
        )

    # 7. Future timestamp skew beyond tolerance window (timestamped providers only).
    if provider.supports_timestamp:
        future_event_id = _new_event_id(gen_id)
        future_ts = now_fn() + skew_seconds
        future_body = _serialize_compact(provider.build_sample_payload(event_id=future_event_id))
        future_headers = provider.sign_headers(
            future_body, secret, timestamp=future_ts, event_id=future_event_id
        )
        findings.append(
            _evaluate_expect_4xx(
                probe_id="future-timestamp-skew",
                severity=Severity.MEDIUM,
                response=_send(future_body, future_headers),
                remediation=(
                    f"Reject timestamps further than {provider.default_tolerance_seconds}s "
                    "in the future using `abs(now - timestamp) > tolerance`."
                ),
                secrets=secrets,
            )
        )
    else:
        findings.append(
            Finding(
                probe_id="future-timestamp-skew",
                severity=Severity.INFO,
                status=Status.SKIP,
                expected="4xx",
                observed_status=None,
                remediation=(
                    f"Provider `{provider.name}` does not include a signed timestamp header."
                ),
                detail=f"Not applicable to `{provider.name}`.",
            )
        )

    # 8. Replay test: exact same valid signed request & delivery ID sent twice.
    replay_event_id = _new_event_id(gen_id)
    replay_ts = now_fn()
    replay_body = _serialize_compact(provider.build_sample_payload(event_id=replay_event_id))
    replay_headers = provider.sign_headers(
        replay_body, secret, timestamp=replay_ts, event_id=replay_event_id
    )
    first_replay = _send(replay_body, replay_headers)
    second_replay = _send(replay_body, replay_headers)
    replay_remediation = (
        "Store processed webhook delivery IDs idempotently and either reject duplicates "
        "with 409 or return 2xx with an explicit deduplication signal without repeating "
        "side effects."
    )
    if first_replay.error or second_replay.error:
        err = second_replay.error or first_replay.error or "Transport error"
        findings.append(
            Finding(
                probe_id="replay-delivery",
                severity=Severity.MEDIUM,
                status=Status.FAIL,
                expected="4xx or deduplicated 2xx",
                observed_status=second_replay.status_code,
                remediation=replay_remediation,
                detail=redact_secrets(err, secrets),
            )
        )
    elif not _is_2xx(first_replay.status_code):
        findings.append(
            Finding(
                probe_id="replay-delivery",
                severity=Severity.MEDIUM,
                status=Status.SKIP,
                expected="4xx or deduplicated 2xx",
                observed_status=first_replay.status_code,
                remediation=replay_remediation,
                detail=(
                    f"Initial delivery returned HTTP {first_replay.status_code}; "
                    "cannot evaluate replay handling."
                ),
            )
        )
    elif _is_4xx(second_replay.status_code):
        findings.append(
            Finding(
                probe_id="replay-delivery",
                severity=Severity.INFO,
                status=Status.PASS,
                expected="4xx or deduplicated 2xx",
                observed_status=second_replay.status_code,
                remediation="Duplicate delivery rejected with HTTP 4xx.",
            )
        )
    elif _is_2xx(second_replay.status_code) and _has_deduplication_signal(second_replay):
        findings.append(
            Finding(
                probe_id="replay-delivery",
                severity=Severity.INFO,
                status=Status.PASS,
                expected="4xx or deduplicated 2xx",
                observed_status=second_replay.status_code,
                remediation="Duplicate delivery acknowledged with an idempotency/dedup signal.",
            )
        )
    elif _is_2xx(second_replay.status_code):
        findings.append(
            Finding(
                probe_id="replay-delivery",
                severity=Severity.MEDIUM,
                status=Status.WARN,
                expected="4xx or deduplicated 2xx",
                observed_status=second_replay.status_code,
                remediation=replay_remediation,
                detail=(
                    "Second identical delivery returned 2xx without an observable "
                    "deduplication header or body marker. Confirm side effects are idempotent."
                ),
            )
        )
    else:
        findings.append(
            Finding(
                probe_id="replay-delivery",
                severity=Severity.MEDIUM,
                status=Status.FAIL,
                expected="4xx or deduplicated 2xx",
                observed_status=second_replay.status_code,
                remediation=replay_remediation,
                detail=(
                    f"Second identical delivery returned unexpected HTTP "
                    f"{second_replay.status_code}."
                ),
            )
        )

    # 9. Malformed header format (truncated timestamp/signature, unknown scheme).
    malformed_event_id = _new_event_id(gen_id)
    malformed_ts = now_fn()
    malformed_body = _serialize_compact(provider.build_sample_payload(event_id=malformed_event_id))
    variants = provider.malformed_signature_variants(
        malformed_body,
        secret,
        timestamp=malformed_ts,
        event_id=malformed_event_id,
    )
    malformed_failures: list[str] = []
    last_observed: int | None = None
    for label, variant_headers in variants:
        resp = _send(malformed_body, variant_headers)
        last_observed = resp.status_code
        if resp.error:
            malformed_failures.append(f"{label} ({redact_secrets(resp.error, secrets)})")
        elif not _is_4xx(resp.status_code):
            malformed_failures.append(f"{label} -> HTTP {resp.status_code}")
    malformed_remediation = (
        f"Strictly parse `{provider.signature_header}` (scheme, timestamp, digest length, "
        "encoding) and return 400 or 401 on any malformed header without raising 5xx errors."
    )
    if malformed_failures:
        findings.append(
            Finding(
                probe_id="malformed-signature-header",
                severity=Severity.HIGH,
                status=Status.FAIL,
                expected="4xx",
                observed_status=last_observed,
                remediation=malformed_remediation,
                detail=f"Unexpected responses for variants: {', '.join(malformed_failures)}.",
            )
        )
    else:
        findings.append(
            Finding(
                probe_id="malformed-signature-header",
                severity=Severity.HIGH,
                status=Status.PASS,
                expected="4xx",
                observed_status=last_observed,
                remediation=malformed_remediation,
                detail=f"All {len(variants)} malformed header variants rejected with 4xx.",
            )
        )

    # 10. Dual-secret / key-rotation check when --previous-secret is supplied.
    if previous_secret is None:
        findings.append(
            Finding(
                probe_id="dual-secret-rotation",
                severity=Severity.INFO,
                status=Status.SKIP,
                expected="2xx",
                observed_status=None,
                remediation="Pass --previous-secret to verify dual-secret key rotation support.",
                detail="No --previous-secret supplied.",
            )
        )
    else:
        rot_event_id = _new_event_id(gen_id)
        rot_ts = now_fn()
        rot_body = _serialize_compact(provider.build_sample_payload(event_id=rot_event_id))
        rot_headers = provider.dual_secret_headers(
            rot_body, previous_secret, timestamp=rot_ts, event_id=rot_event_id
        )
        rot_resp = _send(rot_body, rot_headers)
        if rot_resp.error:
            findings.append(
                Finding(
                    probe_id="dual-secret-rotation",
                    severity=Severity.MEDIUM,
                    status=Status.FAIL,
                    expected="2xx",
                    observed_status=None,
                    remediation=(
                        "Accept signatures generated with either the current or previous "
                        "webhook secret during key rotation windows."
                    ),
                    detail=redact_secrets(rot_resp.error, secrets),
                )
            )
        elif _is_2xx(rot_resp.status_code):
            findings.append(
                Finding(
                    probe_id="dual-secret-rotation",
                    severity=Severity.MEDIUM,
                    status=Status.PASS,
                    expected="2xx",
                    observed_status=rot_resp.status_code,
                    remediation="Previous secret accepted for zero-downtime key rotation.",
                )
            )
        else:
            findings.append(
                Finding(
                    probe_id="dual-secret-rotation",
                    severity=Severity.MEDIUM,
                    status=Status.FAIL,
                    expected="2xx",
                    observed_status=rot_resp.status_code,
                    remediation=(
                        "Accept signatures generated with either the current or previous "
                        "webhook secret during key rotation windows."
                    ),
                    detail=(
                        f"Request signed with previous secret returned HTTP {rot_resp.status_code}."
                    ),
                )
            )

    return ProbeReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        target=safe_target,
        provider=provider.name,
        findings=findings,
    )
