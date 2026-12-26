"""Output formatters for table (ANSI-safe), JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from hmacprobe.models import Finding, ProbeReport, Severity, Status

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_GREEN = "\x1b[32m"
_RED = "\x1b[31m"
_YELLOW = "\x1b[33m"
_CYAN = "\x1b[36m"

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_REPO_URL = "https://github.com/chandramouli2020m/hmacprobe"


def should_use_color(*, force_no_color: bool = False) -> bool:
    """Respect NO_COLOR, TERM=dumb, and TTY detection."""
    if force_no_color:
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _colorize(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{code}{text}{_RESET}"


def _status_color(status: Status) -> str:
    if status is Status.PASS:
        return _GREEN
    if status is Status.FAIL:
        return _RED
    if status is Status.WARN:
        return _YELLOW
    return _CYAN


def format_table(report: ProbeReport, *, use_color: bool | None = None) -> str:
    """Render a concise, ASCII-safe terminal table for `report`."""
    color = should_use_color() if use_color is None else use_color

    lines: list[str] = [
        _colorize(f"{report.tool} v{report.version}", _BOLD, color),
        f"Target:   {report.target}",
        f"Provider: {report.provider}",
        "",
    ]

    probe_width = max((len(f.probe_id) for f in report.findings), default=5)
    probe_width = max(probe_width, len("PROBE"))
    sev_width = 8
    status_width = 6
    exp_width = max((len(f.expected) for f in report.findings), default=8)
    exp_width = max(exp_width, len("EXPECTED"))
    obs_width = 8

    header = (
        f"{'PROBE':<{probe_width}}  "
        f"{'STATUS':<{status_width}}  "
        f"{'SEVERITY':<{sev_width}}  "
        f"{'EXPECTED':<{exp_width}}  "
        f"{'OBSERVED':<{obs_width}}"
    )
    divider = "-" * len(header)
    lines.append(_colorize(header, _BOLD, color))
    lines.append(divider)

    for finding in report.findings:
        if finding.observed_status is not None:
            observed = str(finding.observed_status)
        elif finding.status is Status.SKIP:
            observed = "-"
        else:
            observed = "ERR"
        status_raw = f"{finding.status.value:<{status_width}}"
        status_colored = _colorize(status_raw, _status_color(finding.status), color)
        lines.append(
            f"{finding.probe_id:<{probe_width}}  "
            f"{status_colored}  "
            f"{finding.severity.value:<{sev_width}}  "
            f"{finding.expected:<{exp_width}}  "
            f"{observed:<{obs_width}}"
        )

    summary = report.summary
    lines.append(divider)
    lines.append(
        f"Summary: "
        f"{_colorize(str(summary['passed']) + ' passed', _GREEN, color)}, "
        f"{_colorize(str(summary['failed']) + ' failed', _RED, color)}, "
        f"{_colorize(str(summary['warned']) + ' warned', _YELLOW, color)}, "
        f"{_colorize(str(summary['skipped']) + ' skipped', _CYAN, color)}"
    )

    actionable = [f for f in report.findings if f.status in {Status.FAIL, Status.WARN}]
    if actionable:
        lines.append("")
        lines.append(_colorize("Findings:", _BOLD, color))
        for finding in actionable:
            prefix = _colorize(
                f"[{finding.status.value}]",
                _status_color(finding.status),
                color,
            )
            lines.append(f"  {prefix} {finding.probe_id}: {finding.remediation}")
            if finding.detail:
                lines.append(f"         Detail: {finding.detail}")

    return "\n".join(lines)


def format_json(report: ProbeReport) -> str:
    """Render report as formatted JSON matching the documented schema."""
    return json.dumps(report.to_dict(), indent=2)


def _sarif_level(finding: Finding) -> str:
    if finding.status is Status.FAIL:
        if finding.severity in {Severity.CRITICAL, Severity.HIGH}:
            return "error"
        return "warning"
    if finding.status is Status.WARN:
        return "warning"
    return "note"


def _sarif_security_severity(severity: Severity) -> str:
    mapping = {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }
    return mapping[severity]


def format_sarif(report: ProbeReport) -> str:
    """Render report as valid SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.status not in {Status.FAIL, Status.WARN}:
            continue

        rule_id = f"hmacprobe/{finding.probe_id}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": finding.probe_id,
                "shortDescription": {"text": f"Webhook conformance check: {finding.probe_id}"},
                "fullDescription": {"text": finding.remediation},
                "help": {"text": finding.remediation},
                "properties": {
                    "tags": ["security", "webhook", "hmac", report.provider],
                    "security-severity": _sarif_security_severity(finding.severity),
                },
            }

        observed = (
            f"HTTP {finding.observed_status}"
            if finding.observed_status is not None
            else "transport error"
        )
        message_text = (
            f"{finding.probe_id} ({finding.status.value}): expected {finding.expected}, "
            f"observed {observed}. {finding.remediation}"
        )
        if finding.detail:
            message_text = f"{message_text} ({finding.detail})"

        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(finding),
                "message": {"text": message_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": report.target,
                            }
                        },
                        "logicalLocations": [
                            {
                                "name": report.provider,
                                "kind": "endpoint",
                            }
                        ],
                    }
                ],
                "properties": {
                    "probe_id": finding.probe_id,
                    "provider": report.provider,
                    "severity": finding.severity.value,
                    "status": finding.status.value,
                    "expected": finding.expected,
                    "observed_status": finding.observed_status,
                },
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "informationUri": _REPO_URL,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
