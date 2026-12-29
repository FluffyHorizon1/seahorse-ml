"""The Windows launcher must resolve the checkout from the script path, not the shell cwd."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "live_regress.ps1"


def test_windows_launcher_cds_to_repo_root():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "Split-Path -Parent $PSScriptRoot" in text
    assert "Set-Location -LiteralPath $Repo" in text
    assert "pyproject.toml" in text
    assert "triton_eval live-regress" in text
    assert "TRITON_EVAL_ALLOW_LIVE" in text
    assert "system32" in text.lower()
