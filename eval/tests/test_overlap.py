import json

import pytest
from triton_eval.dataset import SplitConfig, build_eval_set, load_eval
from triton_eval.overlap import OverlapError, assert_no_overlap, check_overlap, check_window, load_train_manifest


def _tm(tmp_path, ranges, **extra):
    d = {
        "manifest_schema": "triton-train-manifest/v1",
        "dataset": "lanl-cyber1",
        "key_scheme": "lanl-cyber1-v1",
        "seed": 42,
        "splits": {"train": {"time_ranges": ranges, **extra}},
        "label_classes": ["malicious", "benign"],
        "attack_version": "19.0",
    }
    p = tmp_path / "train.json"
    p.write_text(json.dumps(d))
    return p


@pytest.fixture()
def built(lanl_dir, tmp_path):
    m = build_eval_set(lanl_dir, tmp_path / "ev", 5, SplitConfig(time_ranges=[[12001, 20000]], neg_sample_rate=0.5))
    return m, load_eval(tmp_path / "ev" / "eval.jsonl")


def test_clean(built, tmp_path):
    m, recs = built
    rep = check_overlap(
        m,
        recs,
        load_train_manifest(_tm(tmp_path, [[1, 11000]])),
        guard_s=60,
        expected_classes=["malicious", "suspicious", "benign"],
        attack_version="20.1",
    )
    assert rep["ok"] and rep["key_overlap"] == 0 and rep["time_window_overlap_events"] == 0
    assert any("ATT&CK version differs" in w for w in rep["warnings"])
    assert any("label classes differ" in w for w in rep["warnings"])
    assert_no_overlap(rep)


def test_window_overlap_and_guard(built, tmp_path):
    m, recs = built
    rep = check_overlap(m, recs, load_train_manifest(_tm(tmp_path, [[15000, 16000]])))
    assert not rep["ok"] and rep["time_window_overlap_events"] > 0
    with pytest.raises(OverlapError):
        assert_no_overlap(rep)
    tm = load_train_manifest(_tm(tmp_path, [[1, 11990]]))
    assert check_window([[12001, 20000]], tm) == []
    assert check_window([[12001, 20000]], tm, guard_s=60)  # within guard band


def test_key_overlap_by_file(built, tmp_path):
    m, recs = built
    (tmp_path / "keys.txt").write_text(recs[3]["event_key"] + "\nffff\n")
    (tmp_path / "raw.txt").write_text(recs[4]["raw_line_sha256"] + "\n")
    # train window disjoint in time but keys collide -> still a failure
    rep = check_overlap(
        m, recs, load_train_manifest(_tm(tmp_path, [[1, 100]], event_keys_file="keys.txt", raw_line_sha256_file="raw.txt"))
    )
    assert not rep["ok"] and rep["key_overlap"] == 1 and rep["raw_line_overlap"] == 1


def test_source_hash_mismatch_and_bad_scheme(built, tmp_path):
    m, recs = built
    d = json.loads(_tm(tmp_path, [[1, 100]]).read_text())
    d["sources"] = {"auth": {"sha256": "0" * 64}}
    rep = check_overlap(m, recs, load_train_manifest(d))
    assert not rep["ok"] and any("hash differs" in e for e in rep["errors"])
    d2 = dict(d, key_scheme="other")
    d2["splits"] = {"train": {"time_ranges": [[1, 2]], "event_keys": ["x"]}}
    with pytest.raises(ValueError):
        load_train_manifest(d2)


def test_flat_and_alias_forms():
    tm = load_train_manifest({"dataset": "lanl-cyber1", "time_windows": [[1, 5]]})
    assert tm.ranges == {"train": [(1, 5)]}
    with pytest.raises(ValueError):
        load_train_manifest({"splits": {"train": {}}})
