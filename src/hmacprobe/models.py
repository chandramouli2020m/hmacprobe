"""Core data models and exceptions for hmacprobe."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class HmacProbeError(Exception):
    """Base exception for hmacprobe errors."""


class ConfigError(HmacProbeError):
    """Raised when CLI arguments or configuration values are invalid."""


class UnsafeTargetError(HmacProbeError):
    """Raised when a target URL violates loopback safety constraints."""


class Severity(StrEnum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(StrEnum):
    """Outcome status of an individual conformance probe."""

    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Result of a single HTTP request executed by the runner."""

    status_code: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: float = 0.0
    error: str | None = None

    def get_header(self, name: str) -> str | None:
        """Look up a response header case-insensitively."""
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return None


@dataclass(frozen=True, slots=True)
class Finding:
    """Outcome of a single conformance probe."""

    probe_id: str
    severity: Severity
    status: Status
    expected: str
    observed_status: int | None
    remediation: str
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into the documented JSON schema."""
        payload: dict[str, Any] = {
            "probe_id": self.probe_id,
            "severity": self.severity.value,
            "status": self.status.value,
            "expected": self.expected,
            "observed_status": self.observed_status,
            "remediation": self.remediation,
        }
        if self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass(frozen=True, slots=True)
class ProbeReport:
    """Aggregated conformance report across all probes for one target."""

    tool: str
    version: str
    target: str
    provider: str
    findings: list[Finding]

    @property
    def summary(self) -> dict[str, int]:
        """Count findings by status."""
        counts = {"passed": 0, "failed": 0, "warned": 0, "skipped": 0}
        for finding in self.findings:
            if finding.status is Status.PASS:
                counts["passed"] += 1
            elif finding.status is Status.FAIL:
                counts["failed"] += 1
            elif finding.status is Status.WARN:
                counts["warned"] += 1
            elif finding.status is Status.SKIP:
                counts["skipped"] += 1
        return counts

    def exit_code(self, *, fail_on_warn: bool = False) -> int:
        """Compute CLI exit code for this report."""
        summary = self.summary
        if summary["failed"] > 0:
            return 1
        if fail_on_warn and summary["warned"] > 0:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into the documented JSON schema."""
        return {
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
            "provider": self.provider,
            "summary": self.summary,
            "findings": [finding.to_dict() for finding in self.findings],
        }
