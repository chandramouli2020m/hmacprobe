# Contributing to hmacprobe

Thank you for contributing to `hmacprobe`!

## Local Development Setup

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

## Quality Checks

Run all checks before opening a pull request:

```bash
ruff check src tests examples
ruff format --check src tests examples
mypy src
pytest -q
```

## Adding a New Webhook Provider Preset

1. Create `src/hmacprobe/providers/<provider>.py` subclassing `WebhookProvider` from `hmacprobe.providers.base`.
2. Implement:
   - `build_sample_payload` (deterministic JSON dict containing `amount=1000` or an equivalent single-byte-mutable value)
   - `sign_headers`
   - `invalid_signature_headers`
   - `malformed_signature_variants` (at least 3 variants: truncated signature, unknown scheme, malformed encoding/timestamp)
3. Register the provider in `PROVIDERS` inside `src/hmacprobe/providers/__init__.py`.
4. Add hardened and vulnerable verification branches in `src/hmacprobe/demo_server.py`.
5. Add unit test vectors in `tests/test_providers.py` and parametrize the new provider in `tests/test_probes_integration.py`.
6. Update the provider matrix in `README.md`.

## Safety Requirements

- Keep runtime dependencies at zero (stdlib only) unless explicitly approved.
- Preserve loopback-only default enforcement and no-redirect HTTP handling.
- Never log, print, or store plaintext signing secrets.
- Keep cross-platform compatibility across Windows, Linux, and macOS.
