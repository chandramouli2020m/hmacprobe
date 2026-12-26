# Changelog

All notable changes to `hmacprobe` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added

- Initial `src/`-layout Python 3.11+ package with zero runtime dependencies.
- Built-in webhook provider presets: `generic-hmac`, `stripe`, `github`, `shopify`, and `razorpay`.
- Ten deterministic conformance probes covering baseline acceptance, missing/invalid signatures, single-byte body tampering, raw-body JSON whitespace mutation, stale/future timestamp skew, replay deduplication (`WARN` vs `FAIL`), malformed header variants, and dual-secret rotation (`--previous-secret`).
- Safety guardrails: loopback-only target enforcement unless `--allow-remote` is passed, redirect disabling, bounded HTTP responses, and `***` secret masking across outputs and errors.
- Output formatters for `table` (ANSI-safe, `NO_COLOR`-aware), `json`, and SARIF `2.1.0`.
- Built-in loopback `hardened` and `vulnerable` demo servers (`hmacprobe demo-server`).
- Starter TOML config generator (`hmacprobe init-config`) disallowing plaintext secrets.
- Hardened webhook verification snippets for FastAPI and Django under `examples/`.
- Reusable composite GitHub Action (`action.yml`) and CI/release workflows.
