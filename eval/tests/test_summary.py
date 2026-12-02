"""Dashboard eval summary: schema validity, nulls-not-missing, privacy, atomic latest pointer, index, location."""

import json
import os
import re
import shutil
from pathlib import Path

import pytest
import yaml

jsonschema = pytest.importorskip("jsonschema")

from triton_eval import summary as summ  # noqa: E402
from triton_eval.attack import AttackCatalog  # noqa: E402
from triton_eval.dataset import load_eval  # noqa: E402
from triton_eval.runner import run  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "eval_summary.v1.schema.json").read_text())
INDEX_SCHEMA = json.loads((ROOT / "schemas" / "eval_index.v1.schema.json").read_text())


def _validate(obj, schema):
    jsonschema.Draft202012Validator.check_schema(schema)
    errs = sorted(jsonschema.Draft202012Validator(schema).iter_errors(obj), key=lambda e: list(e.path))
    assert not errs, [(list(e.path), e.message[:200]) for e in errs[:5]]


def _setup(tmp_path, mini_stix):
    shutil.copytree(ROOT / "configs", tmp_path / "configs")
    shutil.copytree(ROOT / "fixtures", tmp_path / "fixtures", ignore=shutil.ignore_patterns("lanl_synthetic"))
    (tmp_path / "data" / "attack").mkdir(parents=True)
    AttackCatalog.from_stix(mini_stix).to_json(tmp_path / "data" / "attack" / "attack_catalog.json")
    p = tmp_path / "configs" / "mock_fixture.yaml"
    return p, yaml.safe_load(p.read_text())


def _write(p, cfg, name):
    q = p.with_name(name)
    q.write_text(yaml.safe_dump(cfg))
    return q


def _strings(o, keys=None):
    if isinstance(o, dict):
        for k, v in o.items():
            if keys is not None:
                keys.append(k)
            yield from _strings(v, keys)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v, keys)
    elif isinstance(o, str):
        yield o


def _shape(o):
    if isinstance(o, dict):
        return {k: _shape(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_shape(o[0])] if o and isinstance(o[0], (dict, list)) else "list"
    return "scalar"


def test_summary_valid_and_complete(tmp_path, mini_stix):
    p, _ = _setup(tmp_path, mini_stix)
    rdir = run(p, tmp_path / "out")
    s = json.loads((rdir / "eval_summary.json").read_text())
    _validate(s, SCHEMA)
    assert s["schema"] == "triton-eval-summary" and s["schema_version"] == summ.SCHEMA_VERSION
    r = s["run"]
    assert r["run_id"] == rdir.name and r["mode"] == "mock" and r["live"] is False and r["synthetic_fixture"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", r["created_at"])
    assert r["created_at"] == json.loads((rdir / "run_info.json").read_text())["created_utc"]
    man = json.loads((rdir / "dataset" / "manifest.json").read_text())
    assert r["dataset"]["eval_sha256"] == man["eval_sha256"] and r["seed"] == man["seed"]
    assert r["training_manifest"]["file"] == "train_manifest.synthetic.json" and len(r["training_manifest"]["sha256"]) == 64
    assert r["attack"]["version"] == "test-9" and r["input_format"]["matches_training"] is True
    roles = {x["name"]: x["role"] for x in s["systems"]}
    assert roles == {"baseline": "baseline", "finetuned": "fine_tune", "finetuned_with_candidates": "ablation"}
    ft = next(x for x in s["systems"] if x["role"] == "fine_tune")
    raw = ft["views"]["raw"]
    m = json.loads((rdir / "metrics.json").read_text())["systems"]["finetuned"]
    assert raw["headline"]["value"] == m["views"]["raw"]["headline"]["macro_f1"] and len(raw["headline"]["ci"]) == 2
    assert [c["label"] for c in raw["multiclass"]["per_class"]] == ["malicious", "suspicious", "benign"]
    cm = raw["multiclass"]["confusion_matrix"]
    assert cm["row_labels"] == ["malicious", "suspicious", "benign"] and cm["col_labels"][-1] == "__invalid__"
    assert raw["scores"]["pr_auc"] is not None and ft["views"]["as_shipped"]["scores"] is None
    assert [x["label_source"] for x in ft["attack_match"]] == ["weak", "gold"]
    assert ft["attack_match"][0]["available"] and ft["attack_match"][1] == {
        "label_source": "gold",
        "available": False,
        "n_labelled": None,
        "exact_match_rate": None,
        "mean_jaccard": None,
        "micro_precision": None,
        "micro_recall": None,
        "micro_f1": None,
        "parent_exact_match_rate": None,
    }
    assert ft["attack_validity"]["measured_on"] == "raw_ids"
    base = next(x for x in s["systems"] if x["role"] == "baseline")
    assert base["views"]["raw"]["scores"]["pr_auc"] is None and base["views"]["raw"]["scores"]["coverage"] == 0.0
    cmp_ = {(c["a"], c["b"]): c for c in s["comparisons"]}
    pc = cmp_[("baseline", "finetuned")]
    assert pc["kind"] == "primary" and cmp_[("finetuned", "finetuned_with_candidates")]["kind"] == "ablation"
    rv = pc["views"]["raw"]
    assert rv["headline_delta"] == pytest.approx(raw["headline"]["value"] - base["views"]["raw"]["headline"]["value"], abs=1e-6)
    lo, hi = rv["headline_delta_ci"]
    assert lo <= rv["headline_delta"] <= hi and 0 <= rv["mcnemar"]["p_exact"] <= 1
    assert pc["views"]["as_shipped"]["available"] is True


def test_nulls_when_data_absent(tmp_path, mini_stix, monkeypatch):
    p, cfg = _setup(tmp_path, mini_stix)
    cfg["data"]["training_manifest"] = None
    cfg["data"]["allow_without_training_manifest"] = True
    cfg["data"]["label_policy"]["technique_labels"] = {}
    cfg["metrics"]["bootstrap"] = 0
    monkeypatch.setattr("triton_eval.guardrails.available", lambda: (False, "guardrails module not installed"))
    rdir = run(_write(p, cfg, "n.yaml"), tmp_path / "out")
    s = json.loads((rdir / "eval_summary.json").read_text())
    _validate(s, SCHEMA)
    r = s["run"]
    assert r["training_manifest"] is None and r["overlap_check"] is None
    assert r["input_format"]["matches_training"] is None and r["input_format"]["training_spec_id"] is None
    assert r["bootstrap"] == {"n_boot": None, "seed": None, "ci_level": None}
    assert r["attack_labels"]["weak"]["available"] is False and r["attack_labels"]["weak"]["labels"] is None
    for x in s["systems"]:
        sh = x["views"]["as_shipped"]
        assert sh["available"] is False and sh["unavailable_reason"]
        assert (
            set(sh) == {"available", "unavailable_reason", "headline", "escalate_vs_benign", "multiclass", "scores", "guardrails"}
            and sh["headline"] is None
        )
        assert x["views"]["raw"]["headline"]["ci"] is None
        assert x["attack_match"][0]["available"] is False and x["attack_match"][0]["exact_match_rate"] is None
    for c in s["comparisons"]:
        assert c["views"]["as_shipped"]["available"] is False and c["views"]["as_shipped"]["headline_delta"] is None
        assert c["views"]["raw"]["headline_delta_ci"] is None


SECRET_KEYS = re.compile(r"secret|token|passw|api_?key|apikey|credential|base_url|authorization", re.I)


def test_privacy(tmp_path, mini_stix, monkeypatch):
    monkeypatch.setenv("TRITON_FT_API_KEY", "sk-very-secret-123")
    monkeypatch.setenv("TRITON_FT_BASE_URL", "http://model.example.invalid:9")
    monkeypatch.setenv("TRITON_BASELINE_API_KEY", "another-secret-456")
    p, cfg = _setup(tmp_path, mini_stix)
    cfg["summary"] = {"output_dir": str(tmp_path / "dash")}
    rdir = run(_write(p, cfg, "priv.yaml"), tmp_path / "out")
    recs = load_eval(rdir / "dataset" / "eval.jsonl")
    for f in (rdir / "eval_summary.json", tmp_path / "dash" / "latest" / "eval_summary.json", tmp_path / "dash" / "index.json"):
        text = f.read_text()
        obj = json.loads(text)
        keys: list[str] = []
        strings = list(_strings(obj, keys))
        for bad in (
            "sk-very-secret-123",
            "another-secret-456",
            "model.example.invalid",
            str(tmp_path),
            "/workspace",
            "/home/",
            "/tmp",
            "/cursor/",
        ):
            assert bad not in text, (f.name, bad)
        for s_ in strings:
            assert not s_.startswith(("/", "~")) and not re.match(r"^[A-Za-z]:[\\/]", s_) and "\\" not in s_, s_
        assert not [k for k in keys if SECRET_KEYS.search(k)]
        for r in recs:  # no raw event lines, no event fields
            assert r["raw_line"] not in text
        assert 'raw_line"' not in text and "src_user" not in text
    for k, v in os.environ.items():  # no environment values at all (beyond trivially short ones)
        if len(v) >= 8 and not v.isdigit():
            assert v not in (rdir / "eval_summary.json").read_text(), k


def test_latest_index_and_location(tmp_path, mini_stix):
    p, cfg = _setup(tmp_path, mini_stix)
    dash = tmp_path / "dash"
    cfg["summary"] = {"output_dir": str(dash)}
    r1 = run(_write(p, cfg, "a.yaml"), tmp_path / "out")
    cfg["run_name"] = "second"
    cfg["seed"] = 99
    import time

    time.sleep(1.1)  # created_at has 1 s resolution
    r2 = run(_write(p, cfg, "b.yaml"), tmp_path / "out")
    idx = json.loads((dash / "index.json").read_text())
    _validate(idx, INDEX_SCHEMA)
    assert [x["run_id"] for x in idx["runs"]] == [r2.name, r1.name] and idx["latest"] == r2.name
    assert (dash / r1.name / "eval_summary.json").exists() and (r1 / "eval_summary.json").exists()
    latest = json.loads((dash / "latest" / "eval_summary.json").read_text())
    assert latest == json.loads((dash / r2.name / "eval_summary.json").read_text())
    assert latest["run"]["seed"] == 99
    for e in idx["runs"]:
        assert (dash / e["path"]).exists()
    time.sleep(1.1)
    run(_write(p, cfg, "b.yaml"), tmp_path / "out")  # rerun same config: upsert, not duplicate
    idx2 = json.loads((dash / "index.json").read_text())
    assert [x["run_id"] for x in idx2["runs"]] == [r2.name, r1.name]
    assert idx2["runs"][0]["created_at"] > idx["runs"][0]["created_at"]
    assert not list(dash.rglob("*.tmp"))
    # default location: the results root
    p2, cfg2 = _setup(tmp_path / "d", mini_stix)
    r3 = run(p2, tmp_path / "d" / "res")
    assert (tmp_path / "d" / "res" / "latest" / "eval_summary.json").exists() and (tmp_path / "d" / "res" / "index.json").exists()
    assert (r3 / "eval_summary.json").exists()


def test_atomic_write_keeps_old_file_on_failure(tmp_path, monkeypatch):
    f = tmp_path / "latest" / "eval_summary.json"
    summ.atomic_write_json(f, {"v": 1})
    assert oct(f.stat().st_mode & 0o777) == "0o644"

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(summ.os, "replace", boom)
    with pytest.raises(OSError):
        summ.atomic_write_json(f, {"v": 2})
    assert json.loads(f.read_text()) == {"v": 1}
    assert not list(f.parent.glob("*.tmp"))


def test_example_file_matches_schema_and_current_shape(tmp_path, mini_stix):
    ex = json.loads((ROOT / "examples" / "eval_summary.example.json").read_text())
    _validate(ex, SCHEMA)
    assert ex["run"]["synthetic_fixture"] is True and ex["run"]["mode"] == "mock"
    p, _ = _setup(tmp_path, mini_stix)
    fresh = json.loads((run(p, tmp_path / "out") / "eval_summary.json").read_text())
    assert _shape(fresh) == _shape(ex), "example is stale: regenerate examples/eval_summary.example.json"
    assert ex["schema_version"] == summ.SCHEMA_VERSION


def test_schema_version_is_semver_and_major_1():
    assert re.fullmatch(r"1\.\d+\.\d+", summ.SCHEMA_VERSION)
    assert SCHEMA["properties"]["schema"]["const"] == summ.SCHEMA_ID
