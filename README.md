# hmacprobe

Black-box webhook signature, tampering, and replay-protection conformance tester for your own local or explicitly authorized staging webhook endpoints.

- Zero runtime dependencies (pure Python 3.11+ standard library)
- Built-in presets for `generic-hmac`, `stripe`, `github`, `shopify`, and `razorpay`
- Loopback-safe by default (`127.0.0.1`, `localhost`, `::1`), redirect blocking, and automatic secret masking (`***`)
- Outputs concise terminal tables (`NO_COLOR`-aware), structured JSON, and SARIF 2.1.0 for GitHub Code Scanning

## Visual Guide: How to Download & Use

### 1. How to Download & Install

![How to Download and Install hmacprobe](https://raw.githubusercontent.com/chandramouli2020m/hmacprobe/main/docs/images/how-to-download.svg)

- **Option 1 — Git clone (recommended):**
  ```bash
  git clone https://github.com/chandramouli2020m/hmacprobe.git
  cd hmacprobe
  pip install -e ".[dev]"
  ```
- **Option 2 — Download ZIP (no Git needed):** Click the green **`<> Code`** button above → **Download ZIP**, extract it, open a terminal inside `hmacprobe-main`, and run `pip install .`.
- **Option 3 — Install directly from the `v1.0.0` release tag:**
  ```bash
  pip install git+https://github.com/chandramouli2020m/hmacprobe.git@v1.0.0
  ```

Verify the install with `hmacprobe --version` (prints `hmacprobe 1.0.0`) and `hmacprobe providers`.

### 2. How to Use

![How to Use hmacprobe Step by Step](https://raw.githubusercontent.com/chandramouli2020m/hmacprobe/main/docs/images/how-to-use.svg)

## 30-Second Quickstart

Start the built-in **vulnerable** demo server in one terminal:

```bash
hmacprobe demo-server --mode vulnerable --port 8000 --secret whsec_test_123
```

Run `hmacprobe` against it in another terminal (expects exit code `1`):

```bash
hmacprobe test \
  --url http://127.0.0.1:8000/webhooks/stripe \
  --provider stripe \
  --secret whsec_test_123
```

Restart the demo server in **hardened** mode and re-run (expects exit code `0`):

```bash
hmacprobe demo-server --mode hardened --port 8000 --secret whsec_test_123
hmacprobe test \
  --url http://127.0.0.1:8000/webhooks/stripe \
  --provider stripe \
  --secret whsec_test_123 \
  --format json
```

## Conformance Probe Matrix

| Probe ID | Severity | Expectation | What It Catches |
| --- | --- | --- | --- |
| `valid-baseline` | critical / info | `2xx` | Misconfigured secret, preset, or clock skew |
| `missing-signature` | critical | `4xx` | Endpoints that accept unsigned requests |
| `invalid-signature` | critical | `4xx` | Broken signature comparison or always-true verifier |
| `single-byte-body-tamper` | critical | `4xx` | Missing HMAC integrity check on JSON values |
| `raw-body-whitespace-mutation` | high | `4xx` | Verifying re-serialized parsed JSON instead of raw bytes |
| `stale-timestamp` | high | `4xx` (timestamped) | Missing lower-bound replay tolerance check |
| `future-timestamp-skew` | medium | `4xx` (timestamped) | Missing upper-bound clock skew check |
| `replay-delivery` | medium | `4xx` or dedup `2xx` (`WARN` if ambiguous `2xx`) | Missing delivery ID idempotency / deduplication |
| `malformed-signature-header` | high | `4xx` | Parser crashes (`5xx`) or accepting truncated/unknown schemes |
| `dual-secret-rotation` | medium | `2xx` (when `--previous-secret` supplied) | Broken zero-downtime secret rotation |

## Provider Presets

| Provider | Signature Header | Encoding | Timestamped |
| --- | --- | --- | --- |
| `generic-hmac` | `X-Webhook-Signature` (`sha256=<hex>`) | Hex HMAC-SHA256 over `<ts>.<body>` | Yes |
| `stripe` | `Stripe-Signature` (`t=<ts>,v1=<hex>`) | Hex HMAC-SHA256 over `<ts>.<body>` | Yes |
| `github` | `X-Hub-Signature-256` (`sha256=<hex>`) | Hex HMAC-SHA256 over raw body | No |
| `shopify` | `X-Shopify-Hmac-Sha256` | Base64 HMAC-SHA256 over raw body | No |
| `razorpay` | `X-Razorpay-Signature` | Hex HMAC-SHA256 over raw body | No |

List providers anytime:

```bash
hmacprobe providers
hmacprobe providers --format json
```

## Security & Authorized-Testing Scope

`hmacprobe` is strictly a **defensive QA tool** for testing webhook endpoints that you own or have explicit written authorization to test:

- Refuses any non-loopback URL (anything other than `127.0.0.1`, `localhost`, or `::1`) unless `--allow-remote` is explicitly passed alongside a non-interactive notice.
- Never follows HTTP redirects (`3xx` responses are captured and reported directly).
- Never scans or enumerates third-party hosts.
- Never prints, logs, or persists plaintext signing secrets (masked as `***` everywhere).
- Config files (`.hmacprobe.toml`) disallow plaintext `secret` keys and accept `secret_env` / `previous_secret_env` only.

## CLI Reference

```text
hmacprobe test --url URL [--provider NAME] (--secret VAL | --secret-env ENV)
               [--previous-secret VAL | --previous-secret-env ENV]
               [--format table|json|sarif] [--output FILE]
               [--timeout SECONDS] [--skew-seconds SECONDS]
               [--fail-on-warn] [--allow-remote] [--config FILE] [--no-color]

hmacprobe providers [--format table|json]
hmacprobe init-config [--output FILE] [--force]
hmacprobe demo-server [--mode hardened|vulnerable] [--host 127.0.0.1] [--port 8000]
                      [--secret VAL] [--previous-secret VAL]
```

### Exit Codes

- `0`: Zero `FAIL` findings (and zero `WARN` findings if `--fail-on-warn` is set).
- `1`: One or more `FAIL` findings (or `WARN` findings when `--fail-on-warn` is set).
- `2`: Invalid configuration, missing secret, unknown provider, or blocked unsafe target.

### Example JSON Output

```json
{
  "tool": "hmacprobe",
  "version": "1.0.0",
  "target": "http://127.0.0.1:8000/webhooks/stripe",
  "provider": "stripe",
  "summary": { "passed": 6, "failed": 3, "warned": 1, "skipped": 0 },
  "findings": [
    {
      "probe_id": "raw-body-whitespace-mutation",
      "severity": "high",
      "status": "FAIL",
      "expected": "4xx",
      "observed_status": 200,
      "remediation": "Verify HMAC against the raw request body bytes before parsing JSON."
    }
  ]
}
```

## GitHub Action Example

```yaml
name: Webhook Conformance
on: [pull_request]

jobs:
  hmacprobe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run hmacprobe against local service
        uses: chandramouli2020m/hmacprobe@v1.0.0
        with:
          url: http://127.0.0.1:8000/webhooks/stripe
          provider: stripe
          secret: ${{ secrets.STAGING_WEBHOOK_SECRET }}
          format: sarif
          output: hmacprobe.sarif
      - name: Upload SARIF report
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: hmacprobe.sarif
```

## Hardened Framework Examples

Copy-paste verification snippets are available in:

- [examples/fastapi_webhook.py](https://github.com/chandramouli2020m/hmacprobe/blob/main/examples/fastapi_webhook.py)
- [examples/django_webhook.py](https://github.com/chandramouli2020m/hmacprobe/blob/main/examples/django_webhook.py)

## Roadmap

- Additional presets (Slack, Twilio, Svix, Linear, Paddle)
- Optional custom JSON payload fixture file (`--payload-file`)
- Async / concurrent batch testing for multi-route local test suites
- Configurable provider tolerance overrides via `.hmacprobe.toml`

## License

MIT License — Copyright (c) 2026 Chandra Mouli K A. See [LICENSE](https://github.com/chandramouli2020m/hmacprobe/blob/main/LICENSE).
