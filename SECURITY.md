# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities (such as secret leakage, loopback guardrail bypasses, or redirect-following flaws).

Report vulnerabilities privately using GitHub Private Vulnerability Reporting:

- https://github.com/chandramouli2020m/hmacprobe/security/advisories/new

Include:
1. Affected version and Python/OS environment.
2. Steps to reproduce against a local fixture server.
3. Expected vs. observed behavior.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Authorized-Testing Policy

`hmacprobe` is built exclusively for defensive verification of webhook handlers you own or are explicitly authorized to test:

- Non-loopback targets are blocked by default.
- `--allow-remote` must only be used against explicitly authorized staging environments.
- Never use `hmacprobe` to probe, scan, or enumerate third-party hosts.
