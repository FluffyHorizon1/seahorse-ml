"""Frozen prompt-baseline run: mock/offline in CI, live endpoint only from TRITON_BASELINE_BASE_URL."""

import hashlib
import json
import re
from pathlib import Path

import pytest
import yaml
from triton_eval.adapters import LiveCallsDisabled, make_adapter, read_prompt_file
from triton_eval.runner import run

EVAL = Path(__file__).resolve().parents[1]
REPO = EVAL.parent


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


_URL = re.compile(r"https?://[^\s)>\"]+")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT = re.compile(r":\d{2,5}\b")
# Public documentation links and the library CLI's loopback example. Anything else is an endpoint leak.
_PUBLIC_HOSTS = {"127.0.0.1", "attack.mitre.org", "csr.lanl.gov", "github.com"}


def _assert_no_endpoint(text: str, *, allow_public_docs: bool = False) -> None:
    for url in _URL.findall(text):
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        if allow_public_docs and host in _PUBLIC_HOSTS:
            continue
        raise AssertionError(f"unexpected URL: {url}")
    ips = [ip for ip in _IPV4.findall(text) if not (allow_public_docs and ip == "127.0.0.1")]
    assert ips == [], ips
    if not allow_public_docs:
        assert _PORT.search(text) is None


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
    prompts = metrics["prompts"]
    packaged = REPO / "src" / "triton_triage" / "data" / "system_prompt.txt"
    assert prompts["candidates"]["system_prompt.txt"]["sha256"] == _sha(packaged)
    assert prompts["candidates"]["system_prompt.txt"]["opening"] == "You are Triton"
    assert prompts["candidates"]["modelfile"]["opening"] == "You are SeaHorse Triage"
    assert prompts["candidates"]["modelfile"]["sha256"] is None
    assert prompts["selected_text_sha256"] is None
    assert prompts["selected_file_sha256"] is None
    generation = metrics["systems"]["baseline"]["generation"]
    assert generation == {
        "output_limit": None,
        "model": None,
        "model_digest": None,
        "prompt_sha256": None,
        "quantisation": None,
        "seed": None,
        "temperature": None,
        "think": None,
        "top_p": None,
    }
    assert "http" not in json.dumps(generation)
    report = (first / "report.md").read_text(encoding="utf-8")
    assert "Injection resistance, shipped view: baseline PASS" in report
    assert "SYNTHETIC FIXTURE" in report


def test_run_definition_matches_the_frozen_files():
    defn = json.loads((EVAL / "run_definitions" / "prompt_baseline_public_v1.json").read_text(encoding="utf-8"))
    assert defn["endpoint"]["env"] == "TRITON_BASELINE_BASE_URL"
    assert defn["endpoint"]["default"] is None
    assert defn["endpoint"]["protocol"] == "openai"
    assert "host" not in defn["endpoint"] and "port" not in defn["endpoint"] and "base_url" not in defn["endpoint"]
    assert _sha(EVAL / defn["live_config"]) == defn["live_config_sha256"]
    assert _sha(EVAL / defn["mock_config"]) == defn["mock_config_sha256"]
    assert _sha(EVAL / defn["frozen_manifest"]) == defn["frozen_manifest_sha256"]
    assert _sha(REPO / defn["attack_pin"]) == defn["attack_pin_sha256"]
    live = (EVAL / defn["live_config"]).read_text(encoding="utf-8")
    mock = (EVAL / defn["mock_config"]).read_text(encoding="utf-8")
    assert "allow_live: true" in live and "base_url:" not in live
    assert "type: mock" in mock and "allow_live:" not in mock
    assert "prompt_baseline_public_v1.mock.yaml" in defn["mock_command"]
    assert defn["model"]["env"] == "TRITON_MODEL"
    assert defn["model"]["pinned_tag"] == "triton-triage:v0"
    assert defn["model"]["default"] is None
    assert defn["prompts"]["system_prompt.txt"]["sha256"] == _sha(REPO / "src" / "triton_triage" / "data" / "system_prompt.txt")
    assert defn["prompts"]["modelfile"]["opening"] == "You are SeaHorse Triage"
    assert "TRITON_BASELINE_BASE_URL" in defn["live_command"] and "TRITON_MODEL=triton-triage:v0" in defn["live_command"]
    watched = (
        EVAL / defn["live_config"],
        EVAL / "run_definitions" / "prompt_baseline_public_v1.json",
        REPO / "README.md",
        EVAL / "README.md",
    )
    for path in watched:
        docs = path.name == "README.md"
        _assert_no_endpoint(path.read_text(encoding="utf-8"), allow_public_docs=docs)


def test_live_config_stays_locked(monkeypatch, tmp_path):
    cfg = yaml.safe_load((EVAL / "configs" / "prompt_baseline_public_v1.live.yaml").read_text(encoding="utf-8"))
    monkeypatch.delenv("TRITON_EVAL_ALLOW_LIVE", raising=False)
    adapter = make_adapter("baseline", cfg["systems"]["baseline"], ["malicious", "suspicious", "benign"], 0)
    described = json.dumps(adapter.describe())
    _assert_no_endpoint(described)
    assert adapter.describe()["base_url"] == "<unset>"
    assert adapter.describe()["endpoint_env"] == "TRITON_BASELINE_BASE_URL"
    assert adapter.describe()["protocol"] == "openai"
    assert adapter.describe()["allow_live"] is True
    with pytest.raises(LiveCallsDisabled):
        adapter.predict({"alert": {"id": "x", "fields": {}}, "label": "benign"})
    monkeypatch.setenv("TRITON_EVAL_ALLOW_LIVE", "1")
    monkeypatch.delenv("TRITON_BASELINE_BASE_URL", raising=False)
    monkeypatch.delenv("TRITON_MODEL", raising=False)
    monkeypatch.delenv("TRITON_SYSTEM_PROMPT_FILE", raising=False)
    record = {"alert": {"id": "x", "fields": {}}, "label": "benign"}
    with pytest.raises(LiveCallsDisabled, match="TRITON_BASELINE_BASE_URL"):
        adapter.predict(record)
    monkeypatch.setenv("TRITON_BASELINE_BASE_URL", "http://model.example.invalid:9")
    with pytest.raises(LiveCallsDisabled, match="TRITON_MODEL"):
        adapter.predict(record)
    monkeypatch.setenv("TRITON_MODEL", "triton-triage")
    with pytest.raises(LiveCallsDisabled, match="explicit tag"):
        adapter.predict(record)
    monkeypatch.setenv("TRITON_MODEL", "triton-triage:latest")
    with pytest.raises(LiveCallsDisabled, match="latest"):
        adapter.predict(record)
    monkeypatch.setenv("TRITON_MODEL", "triton-triage:v0")
    monkeypatch.delenv("TRITON_MODEL_DIGEST", raising=False)
    with pytest.raises(LiveCallsDisabled, match="TRITON_MODEL_DIGEST"):
        adapter.predict(record)
    monkeypatch.setenv("TRITON_MODEL_DIGEST", "ab" * 32)
    with pytest.raises(LiveCallsDisabled, match="TRITON_SYSTEM_PROMPT_FILE"):
        adapter.predict(record)
    export = tmp_path / "modelfile-export.txt"
    export.write_text("FROM scratch\nPARAMETER temperature 0.1\nSYSTEM You are SeaHorse Triage\n", encoding="utf-8")
    monkeypatch.setenv("TRITON_SYSTEM_PROMPT_FILE", str(export))
    with pytest.raises(LiveCallsDisabled, match="Modelfile"):
        adapter.predict(record)
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("You are SeaHorse Triage.\n\n", encoding="utf-8")
    sent, text_sha, file_sha = read_prompt_file(prompt)
    assert sent == "You are SeaHorse Triage."
    assert text_sha != file_sha
