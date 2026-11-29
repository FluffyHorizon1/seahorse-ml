import json
import shutil
from pathlib import Path

import pytest
from triton_eval.adapters import FilePredictionsAdapter, FineTunedAdapter, LiveCallsDisabled, MockAdapter, PromptBaselineAdapter
from triton_eval.cli import main
from triton_eval.runner import ConfigError, run

ROOT = Path(__file__).resolve().parents[1]
CL = ["malicious", "suspicious", "benign"]
REC = {"label": "malicious", "weak_techniques": ["T1078"], "alert": {"id": "abc", "fields": {}}}


def test_mock_deterministic_and_noise():
    a = MockAdapter("m", CL, seed=1, label_error_rate=0.5, invalid_id_rate=1.0)
    p1, p2 = a.predict(REC), a.predict(REC)
    assert p1 == p2 and "T9999" in p1.techniques
    perfect = MockAdapter("m", CL, seed=1).predict(REC)
    assert perfect.label == "malicious" and perfect.techniques == ["T1078"]
    fixed = MockAdapter("f", CL, mode="fixed", predictions={"abc": {"label": "benign", "techniques": ["x"]}})
    assert fixed.predict(REC).label == "benign"
    assert fixed.predict({"alert": {"id": "zzz"}}).ok is False


def test_live_adapters_locked(monkeypatch):
    monkeypatch.setenv("TRITON_FT_BASE_URL", "http://example.invalid:1")
    monkeypatch.setenv("TRITON_FT_API_KEY", "sekret-value")
    monkeypatch.delenv("TRITON_EVAL_ALLOW_LIVE", raising=False)
    ft = FineTunedAdapter("ft", allow_live=True)
    with pytest.raises(LiveCallsDisabled):
        ft.predict(REC)
    monkeypatch.setenv("TRITON_EVAL_ALLOW_LIVE", "1")
    with pytest.raises(LiveCallsDisabled):
        PromptBaselineAdapter("b", allow_live=False).predict(REC)
    d = json.dumps(ft.describe()) + repr(ft)
    assert "sekret" not in d and "example.invalid" not in d and "<set>" in d
    assert ft.describe()["base_url_env"] == "TRITON_FT_BASE_URL"


def test_file_adapter(tmp_path):
    p = tmp_path / "p.jsonl"
    p.write_text(json.dumps({"alert_id": "abc", "label": "suspicious", "techniques": ["T1021"]}) + "\n")
    fa = FilePredictionsAdapter("f", p)
    assert fa.predict(REC).label == "suspicious"
    assert fa.predict({"alert": {"id": "nope"}}).ok is False


def _cfg(tmp_path):
    cfg_dir = tmp_path / "configs"
    shutil.copytree(ROOT / "configs", cfg_dir)
    shutil.copytree(ROOT / "fixtures", tmp_path / "fixtures", ignore=shutil.ignore_patterns("lanl_synthetic"))
    (tmp_path / "data" / "attack").mkdir(parents=True)
    return cfg_dir / "mock_fixture.yaml"


def test_end_to_end_reproducible(tmp_path, mini_stix):
    cfgp = _cfg(tmp_path)
    from triton_eval.attack import AttackCatalog

    AttackCatalog.from_stix(mini_stix).to_json(tmp_path / "data" / "attack" / "attack_catalog.json")
    r1 = run(cfgp, tmp_path / "out1")
    r2 = run(cfgp, tmp_path / "out2")
    for f in (
        "metrics.json",
        "report.md",
        "dataset/manifest.json",
        "dataset/eval.jsonl",
        "overlap.json",
        "predictions/baseline.jsonl",
        "predictions/finetuned.jsonl",
        "config.json",
    ):
        assert (r1 / f).read_bytes() == (r2 / f).read_bytes(), f
    i1, i2 = (json.loads((r / "run_info.json").read_text())["file_sha256"] for r in (r1, r2))
    assert i1 == i2
    m = json.loads((r1 / "metrics.json").read_text())
    assert set(m["systems"]) == {"baseline", "finetuned", "finetuned_with_candidates"} and m["classes"] == CL
    for s in m["systems"].values():
        for view in ("raw", "shipped"):
            cm = s["views"][view]["multiclass"]["confusion_matrix"]["matrix"]
            assert sum(map(sum, cm)) == m["dataset"]["n_rows"]
        assert 0 <= s["attack_validity"]["valid_share"] <= 1
        w = s["attack_set_match"]["weak"]
        assert w["kind"] == "weak" and w["exact_id"]["n_labelled"] == m["dataset"]["counts_per_class"]["malicious"]
        assert s["attack_set_match"]["gold"] is None
    assert m["attack"]["version"] == "test-9"
    assert "SYNTHETIC" in (r1 / "report.md").read_text()
    assert m["bootstrap"]["raw"]["differences"] and m["bootstrap"]["shipped"] and m["paired_tests"]


def test_cli_and_guards(tmp_path, mini_stix, capsys):
    cfgp = _cfg(tmp_path)
    from triton_eval.attack import AttackCatalog

    AttackCatalog.from_stix(mini_stix).to_json(tmp_path / "data" / "attack" / "attack_catalog.json")
    assert main(["run", "--config", str(cfgp), "--output-dir", str(tmp_path / "o")]) == 0
    rdir = Path(capsys.readouterr().out.strip())
    assert (
        main(
            [
                "check-overlap",
                "--eval-dir",
                str(rdir / "dataset"),
                "--train-manifest",
                str(tmp_path / "fixtures" / "train_manifest.synthetic.json"),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "check-window",
                "--train-manifest",
                str(tmp_path / "fixtures" / "train_manifest.synthetic.json"),
                "--range",
                "10000",
                "13000",
            ]
        )
        == 1
    )
    # off-limits window is refused before any data is read
    import yaml

    c = yaml.safe_load(cfgp.read_text())
    c["data"]["split"]["time_ranges"] = [[8000, 20000]]
    bad = cfgp.with_name("bad.yaml")
    bad.write_text(yaml.safe_dump(c))
    with pytest.raises(ConfigError, match="off-limits"):
        run(bad, tmp_path / "o2")
    c["data"]["training_manifest"] = None
    bad.write_text(yaml.safe_dump(c))
    with pytest.raises(ConfigError, match="training_manifest is required"):
        run(bad, tmp_path / "o3")


def test_real_template_refuses_until_configured(tmp_path):
    with pytest.raises(Exception, match="time_ranges is unset"):
        run(ROOT / "configs" / "lanl_heldout.template.yaml", tmp_path)
