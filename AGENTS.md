# AGENTS.md

## Commands

```bash
pip install -e ".[dev]"
ruff check src tests examples
ruff format --check src tests examples
mypy src
pytest -q
python -m build
```

Smoke tests (loopback only):

```bash
hmacprobe demo-server --mode vulnerable --port 8000 --secret whsec_test_123
hmacprobe test --url http://127.0.0.1:8000/webhooks/stripe --provider stripe --secret whsec_test_123 --format table
hmacprobe test --url http://127.0.0.1:8000/webhooks/stripe --provider stripe --secret whsec_test_123 --format json
hmacprobe test --url http://127.0.0.1:8000/webhooks/stripe --provider stripe --secret whsec_test_123 --format sarif
```

## Module Map

- `src/hmacprobe/cli.py`: `argparse` CLI (`test`, `providers`, `init-config`, `demo-server`), exit codes `0`/`1`/`2`, UTF-8 stdio handling.
- `src/hmacprobe/config.py`: `tomllib` config loader (disallows plaintext `secret` keys) and starter config writer.
- `src/hmacprobe/models.py`: dataclasses (`Finding`, `ProbeReport`, `HttpResponse`), enums (`Severity`, `Status`), exceptions (`ConfigError`, `UnsafeTargetError`).
- `src/hmacprobe/security.py`: strict loopback host validation (`127.0.0.0/8`, `::1`, `localhost`) and `***` secret redaction.
- `src/hmacprobe/providers/`: pluggable presets (`base.py`, `generic_hmac.py`, `stripe.py`, `github.py`, `shopify.py`, `razorpay.py`, `__init__.py` registry).
- `src/hmacprobe/runner.py`: stdlib `urllib.request` runner with strict timeout and `_NoRedirectHandler`.
- `src/hmacprobe/probes.py`: 10 deterministic conformance probes and replay dedup signal detection.
- `src/hmacprobe/reporters.py`: `table` (`NO_COLOR`-aware), `json`, and SARIF `2.1.0` formatters.
- `src/hmacprobe/demo_server.py`: loopback-only `hardened` and `vulnerable` fixture server for all 5 providers.
- `examples/`: standalone FastAPI and Django hardened verification snippets.
- `tests/`: unit tests (`test_providers.py`, `test_security.py`) and loopback integration/CLI tests (`test_probes_integration.py`, `test_cli.py`).

## Invariants

- Runtime dependencies remain empty (Python 3.11+ stdlib only).
- Non-loopback URLs raise `UnsafeTargetError` (exit code `2`) unless `--allow-remote` is explicitly passed.
- HTTP redirects (`3xx`) are never followed.
- Plaintext secrets are never printed, logged, or persisted; always mask with `***`.
- Replay probe emits `WARN` (not `FAIL`) when a second identical delivery returns `2xx` without a dedup signal.
- Console output remains ASCII-safe and respects `NO_COLOR`.

## Adding a Provider Checklist

1. Add `src/hmacprobe/providers/<name>.py` implementing `WebhookProvider`.
2. Register the instance in `PROVIDERS` in `src/hmacprobe/providers/__init__.py`.
3. Add `hardened` and `vulnerable` verification branches in `src/hmacprobe/demo_server.py`.
4. Add unit vectors to `tests/test_providers.py` and parametrize `tests/test_probes_integration.py`.
5. Update the provider table in `README.md`.
6. Pass `ruff check`, `ruff format --check`, `mypy src`, and `pytest -q`.
