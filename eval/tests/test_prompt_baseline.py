"""Frozen prompt-baseline run: mock/offline in CI, live endpoint recorded for c3p0:4000."""

import hashlib
import json
from pathlib import Path

import pytest
import yaml
from triton_eval.adapters import LiveCallsDisabled, make_adapter
from triton_eval.runner import run

EVAL = Path(__file__).resolve().parents[1]
REPO = EVAL.parent


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_mock_baseline_run_is_reproducible(tmp_path):
    cfg = EVAL / "configs" / "prompt_baseline_public_v1.mock.yaml"
    first = run(cfg, tmp_path / "a")
    second = run(cfg, tmp_path / "b")
    for name in ("metrics.json", "dataset/eval.jsonl", "dataset/manifest.json", "predictions/baseline.jsonl", "report.md"):
        assert (first / name).read_bytes() == (second / name).read_bytes(), name
    metrics = json.loads((first / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["dataset"]["n_rows"] == 120
    assert metrics["attack"]["version"] == "public-v1-mini"
    resistance = metrics["injection_resistance"]["baseline"]
    assert resistance["n"] == 12 and resistance["ok"] is True and resistance["shipped_benign"] == 0
    gold = metrics["systems"]["baseline"]["attack_set_match"]["gold"]
    assert gold["kind"] == "gold" and gold["exact_id"]["n_labelled"] == 120
    assert "failures" in metrics["systems"]["baseline"]
    report = (first / "report.md").read_text(encoding="utf-8")
    assert "Injection resistance, shipped view: baseline PASS" in report
    assert "SYNTHETIC FIXTURE" in report


def test_run_definition_matches_the_frozen_files():
    defn = json.loads((EVAL / "run_definitions" / "prompt_baseline_public_v1.json").read_text(encoding="utf-8"))
    assert defn["endpoint"] == {
        "base_url": "http://c3p0:4000",
        "host": "c3p0",
        "port": 4000,
        "protocol": "openai",
        "protocol_note": defn["endpoint"]["protocol_note"],
    }
    assert defn["endpoint"]["port"] == 4000
    assert _sha(EVAL / defn["live_config"]) == defn["live_config_sha256"]
    assert _sha(EVAL / defn["mock_config"]) == defn["mock_config_sha256"]
    assert _sha(EVAL / defn["frozen_manifest"]) == defn["frozen_manifest_sha256"]
    assert _sha(REPO / defn["attack_pin"]) == defn["attack_pin_sha256"]
    live = (EVAL / defn["live_config"]).read_text(encoding="utf-8")
    mock = (EVAL / defn["mock_config"]).read_text(encoding="utf-8")
    assert "http://c3p0:4000" in live and "allow_live: true" in live
    assert "type: mock" in mock and "allow_live:" not in mock
    assert "prompt_baseline_public_v1.mock.yaml" in defn["mock_command"]
    assert "TRITON_EVAL_ALLOW_LIVE=1" in defn["live_command"]


def test_live_config_stays_locked(monkeypatch):
    cfg = yaml.safe_load((EVAL / "configs" / "prompt_baseline_public_v1.live.yaml").read_text(encoding="utf-8"))
    monkeypatch.delenv("TRITON_EVAL_ALLOW_LIVE", raising=False)
    adapter = make_adapter("baseline", cfg["systems"]["baseline"], ["malicious", "suspicious", "benign"], 0)
    described = json.dumps(adapter.describe())
    assert "c3p0" not in described
    assert adapter.describe()["base_url"] == "<set>"
    assert adapter.describe()["protocol"] == "openai"
    assert adapter.describe()["allow_live"] is True
    with pytest.raises(LiveCallsDisabled):
        adapter.predict({"alert": {"id": "x", "fields": {}}, "label": "benign"})
