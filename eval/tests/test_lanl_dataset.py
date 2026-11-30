import json

import pytest
from triton_eval.dataset import LabelPolicy, SplitConfig, SplitNotConfigured, build_eval_set, load_eval
from triton_eval.fixture import make_fixture
from triton_eval.lanl import SCHEMAS, ReadStats, event_key, iter_rows, parse_line
from triton_eval.render import render_all


def test_parse_line_schemas():
    a = parse_line("auth", "1,C625$@DOM1,U147@DOM1,C625,C625,Negotiate,Batch,LogOn,Success")
    assert a["time"] == 1 and a["dst_user"] == "U147@DOM1" and a["outcome"] == "Success"
    assert parse_line("flows", "2,0,C4316,N10199,C5030,443,6,2,92")["dst_port"] == "443"
    assert parse_line("dns", "31,C161,C2109")["resolved_computer"] == "C2109"
    assert parse_line("redteam", "151648,U748@DOM1,C17693,C728")["src_computer"] == "C17693"
    assert parse_line("proc", "1,C553$@DOM1,C553,P16,Start")["action"] == "Start"
    assert parse_line("auth", "1,too,few") is None and parse_line("dns", "x,C1,C2") is None
    assert len(SCHEMAS["auth"]) == 9 and len(SCHEMAS["flows"]) == 9


def test_iter_rows_window_duplicates_and_malformed(tmp_path):
    p = tmp_path / "auth.txt"
    line = "5,U1@DOM1,U1@DOM1,C1,C2,NTLM,Network,LogOn,Success"
    p.write_text("\n".join(["1,U1@DOM1,U1@DOM1,C1,C1,?,?,LogOn,Success", line, line, "bad", "9," + line[2:]]) + "\n")
    st = ReadStats()
    rows = list(iter_rows(p, "auth", 2, 8, st))
    assert [r.time for r in rows] == [5, 5] and [r.occurrence for r in rows] == [0, 1]
    assert rows[0].key != rows[1].key and rows[0].key == event_key("auth", line, 0)
    assert st.malformed == 1 and st.rows == 2


def test_unset_window_refused(lanl_dir, tmp_path):
    with pytest.raises(SplitNotConfigured):
        build_eval_set(lanl_dir, tmp_path, 1, SplitConfig(time_ranges=None))
    with pytest.raises(ValueError):
        build_eval_set(lanl_dir, tmp_path, 1, SplitConfig(time_ranges=[[10, 5]]))


SPLIT = dict(name="t", time_ranges=[[5001, 15000]], neg_sample_rate=0.3, max_negatives=150)


def test_manifest_deterministic(lanl_dir, tmp_path):
    m1 = build_eval_set(lanl_dir, tmp_path / "a", 42, SplitConfig(**SPLIT))
    m2 = build_eval_set(lanl_dir, tmp_path / "b", 42, SplitConfig(**SPLIT))
    assert m1 == m2
    assert (tmp_path / "a" / "eval.jsonl").read_bytes() == (tmp_path / "b" / "eval.jsonl").read_bytes()
    assert (tmp_path / "a" / "manifest.json").read_bytes() == (tmp_path / "b" / "manifest.json").read_bytes()
    m3 = build_eval_set(lanl_dir, tmp_path / "c", 43, SplitConfig(**SPLIT))
    assert m3["eval_sha256"] != m1["eval_sha256"]
    assert m3["counts_per_class"]["malicious"] == m1["counts_per_class"]["malicious"]  # positives seed-independent
    for k in ("seed", "split", "sources", "eval_sha256", "event_keys_sha256", "counts_per_class", "licence"):
        assert k in m1
    assert set(m1["sources"]) == {"auth", "redteam"} and len(m1["sources"]["auth"]["sha256"]) == 64


def test_fixture_bytes_reproducible(tmp_path):
    a, b = make_fixture(tmp_path / "x", seed=7), make_fixture(tmp_path / "y", seed=7)
    for s in SCHEMAS:
        assert (a / f"{s}.txt.gz").read_bytes() == (b / f"{s}.txt.gz").read_bytes()


def test_labels_windows_and_caps(lanl_dir, tmp_path):
    m = build_eval_set(lanl_dir, tmp_path, 42, SplitConfig(**SPLIT), LabelPolicy(technique_labels={"malicious": ["T1078"]}))
    recs = load_eval(tmp_path / "eval.jsonl")
    assert all(5001 <= r["time"] <= 15000 for r in recs)
    assert m["counts_per_class"]["benign"] == 150 and m["n_rows"] == len(recs)
    sel = m["selection"]
    assert sel["redteam_events_in_window"] > 0 and sel["redteam_unmatched_in_window"] == 0
    assert m["counts_per_class"]["malicious"] == sel["redteam_matched_auth_rows"]
    mal = [r for r in recs if r["label"] == "malicious"]
    assert all(r["event"]["src_computer"] == "C17693" and r["weak_techniques"] == ["T1078"] for r in mal)
    assert all(r["weak_techniques"] is None for r in recs if r["label"] == "benign")
    assert m["attack_labels"]["weak_per_class"]["kind"] == "weak" and m["attack_labels"]["gold_subset"] is None
    assert all(r["raw_line"].split(",")[0] == str(r["time"]) for r in recs)
    for name in ("seahorse_alert_v1", "lanl_raw_line"):
        for r in render_all(recs, {"name": name, "params": {}}):  # gold never leaks into the model input
            assert "label" not in json.dumps(r["alert"]) and "malicious" not in json.dumps(r["alert"])
    assert len({r["event_key"] for r in recs}) == len(recs)
    keys = (tmp_path / "eval_keys.txt").read_text().split()
    assert keys == sorted(r["event_key"] for r in recs)


def test_filters_and_context(lanl_dir, tmp_path):
    m = build_eval_set(
        lanl_dir,
        tmp_path,
        1,
        SplitConfig(
            name="f",
            time_ranges=[[1, 20000]],
            neg_sample_rate=1.0,
            max_negatives=None,
            filters={"auth_type": ["Kerberos"]},
            context_window_s=60,
        ),
    )
    recs = load_eval(tmp_path / "eval.jsonl")
    assert recs and all(r["event"]["auth_type"] == "Kerberos" for r in recs)
    assert m["selection"]["positives_dropped_by_filters"] > 0  # fixture red-team events are NTLM
    assert all(set(r["event"]["context"]) == {"proc", "flows", "dns"} for r in recs)
    assert any(sum(r["event"]["context"].values()) > 0 for r in recs)
    assert set(m["sources"]) == {"auth", "redteam", "proc", "flows", "dns"}
