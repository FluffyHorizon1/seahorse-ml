"""The live model endpoint comes from the environment or a flag, never a built-in host."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_sources_have_no_built_in_endpoint():
    for rel in ("src/triton_triage/client.py", "src/triton_triage/cli.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "127.0.0.1" not in text
        assert "localhost" not in text
        assert "11434" not in text


def test_config_requires_an_absolute_url():
    from triton_triage.client import LocalModelClient, ModelConfig

    with pytest.raises(TypeError):
        ModelConfig()
    with pytest.raises(ValueError):
        LocalModelClient(ModelConfig(base_url=""))


def test_cli_refuses_without_endpoint(tmp_path, monkeypatch):
    from triton_triage.cli import main

    monkeypatch.delenv("TRITON_BASE_URL", raising=False)
    alert = tmp_path / "alert.json"
    alert.write_text('{"id": "a", "fields": {}}', encoding="utf-8")
    assert main(["triage", str(alert)]) == 2


def test_help_does_not_print_a_default_host():
    env = os.environ.copy()
    env.pop("TRITON_BASE_URL", None)
    proc = subprocess.run(
        [sys.executable, "-m", "triton_triage.cli", "triage", "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    assert "11434" not in proc.stdout and "127.0.0.1" not in proc.stdout
