# Local live-model regression for Windows. Safe to start from any directory,
# including C:\WINDOWS\system32. The script changes into the repository root
# (the parent of this scripts\ folder) before installing or scoring.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File <checkout>\scripts\live_regress.ps1
#
# First-pass endpoint: TRITON_BASE_URL or TRITON_BASELINE_BASE_URL.
# Optional second opinion: TRITON_SECOND_BASE_URL.
# This script does not start or stop the local model server.

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Repo

if (-not (Test-Path -LiteralPath (Join-Path $Repo "pyproject.toml"))) {
    throw "live-regress: $Repo is not the seahorse-ml checkout (pyproject.toml missing)"
}
if (-not (Test-Path -LiteralPath (Join-Path $Repo "eval\pyproject.toml"))) {
    throw "live-regress: eval\pyproject.toml is missing; this checkout does not contain the eval harness"
}

py -3 -m pip install -e .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
py -3 -m pip install -e eval
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$Index = $env:TRITON_ATTACK_INDEX
if (-not $Index) { $Index = Join-Path $Repo "data\attack_index.json" }
if (-not (Test-Path -LiteralPath $Index)) {
    py -3 (Join-Path $Repo "scripts\fetch_attack.py") --dir (Join-Path $Repo "data")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $Index = Join-Path $Repo "data\attack_index.json"
}

$env:TRITON_EVAL_ALLOW_LIVE = "1"
if (-not $env:TRITON_BASE_URL -and -not $env:TRITON_BASELINE_BASE_URL) {
    throw "live-regress: set TRITON_BASE_URL to the local first-pass model server"
}

$Out = Join-Path $Repo "eval\results\live-regress"
py -3 -m triton_eval live-regress --attack-index $Index --out $Out
exit $LASTEXITCODE
