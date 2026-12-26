"""CLI, report formatting, and config loader tests."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from hmacprobe.cli import main
from hmacprobe.demo_server import create_demo_server

SECRET = "whsec_cli_secret_never_leak"


def _serve(mode: str) -> Iterator[str]:
    server = create_demo_server(host="127.0.0.1", port=0, mode=mode, secret=SECRET)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield f"http://{host}:{port}/webhooks/stripe"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cli_blocks_remote_without_flag(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(
        [
            "test",
            "--url",
            "https://example.com/webhooks/stripe",
            "--provider",
            "stripe",
            "--secret",
            SECRET,
        ]
    )
    assert exit_code == 2
    err = capsys.readouterr().err
    assert "Refusing non-loopback target" in err
    assert SECRET not in err


def test_cli_json_schema_and_exit_codes_hardened(capsys: pytest.CaptureFixture[str]) -> None:
    for url in _serve("hardened"):
        exit_code = main(
            [
                "test",
                "--url",
                url,
                "--provider",
                "stripe",
                "--secret",
                SECRET,
                "--format",
                "json",
            ]
        )
        assert exit_code == 0
        out = capsys.readouterr().out
        assert SECRET not in out
        doc = json.loads(out)
        assert doc["tool"] == "hmacprobe"
        assert doc["version"] == "1.0.0"
        assert doc["target"] == url
        assert doc["provider"] == "stripe"
        assert doc["summary"]["failed"] == 0
        assert isinstance(doc["findings"], list)
        assert len(doc["findings"]) == 10


def test_cli_vulnerable_sarif_and_table_no_color(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    for url in _serve("vulnerable"):
        exit_code = main(
            [
                "test",
                "--url",
                url,
                "--provider",
                "stripe",
                "--secret",
                SECRET,
                "--format",
                "sarif",
            ]
        )
        assert exit_code == 1
        out = capsys.readouterr().out
        assert SECRET not in out
        sarif = json.loads(out)
        assert sarif["version"] == "2.1.0"
        assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
        results = sarif["runs"][0]["results"]
        rule_ids = {r["ruleId"] for r in results}
        assert "hmacprobe/raw-body-whitespace-mutation" in rule_ids

        table_code = main(
            [
                "test",
                "--url",
                url,
                "--provider",
                "stripe",
                "--secret",
                SECRET,
                "--format",
                "table",
            ]
        )
        assert table_code == 1
        table_out = capsys.readouterr().out
        assert "\x1b[" not in table_out
        assert "raw-body-whitespace-mutation" in table_out
        assert SECRET not in table_out


def test_cli_providers_and_init_config_and_secret_env(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert main(["providers", "--format", "json"]) == 0
    providers_data = json.loads(capsys.readouterr().out)
    assert len(providers_data) == 5

    cfg_path = tmp_path / ".hmacprobe.toml"
    assert main(["init-config", "--output", str(cfg_path)]) == 0
    assert cfg_path.is_file()
    capsys.readouterr()

    # Overwriting without --force fails with exit code 2.
    assert main(["init-config", "--output", str(cfg_path)]) == 2
    capsys.readouterr()

    monkeypatch.setenv("TEST_WEBHOOK_SECRET", SECRET)
    for url in _serve("hardened"):
        code = main(
            [
                "test",
                "--config",
                str(cfg_path),
                "--url",
                url,
                "--secret-env",
                "TEST_WEBHOOK_SECRET",
                "--format",
                "json",
            ]
        )
        assert code == 0
        out = capsys.readouterr().out
        assert SECRET not in out


def test_cli_rejects_plaintext_secret_in_config(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad.toml"
    bad_cfg.write_text('url = "http://127.0.0.1:8000"\nsecret = "nope"\n', encoding="utf-8")
    assert main(["test", "--config", str(bad_cfg)]) == 2
