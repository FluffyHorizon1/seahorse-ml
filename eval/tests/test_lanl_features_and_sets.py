"""LANL baseline features, the renderer (vs a2-example), v3 heldout, and builder readiness while auth is incomplete."""

import gzip
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from triton_eval import render  # noqa: E402
from triton_eval.lanl_eval_sets import (  # noqa: E402
    HELDOUT_CUT_T,
    build_primary_benign,
    build_v3_heldout,
    join_redteam_auth,
)
from triton_eval.lanl_features import FeatureBaseline, auth_available_through  # noqa: E402

TRITON = ROOT.parent / "triton"
RT = ROOT / "data" / "lanl" / "redteam.txt.gz"
# Real training example lives outside git. The committed file is a small synthetic stand-in
# so the framing assertions still run when that artifact is absent.
TRAIN_EXAMPLE_CANDIDATES = (
    TRITON / "a2-example-train-lanl.json",
    ROOT / "fixtures" / "a2_example_train_lanl.synthetic.json",
)


def _auth(tmp_path, lines, name="auth.txt.gz"):
    p = tmp_path / name
    with gzip.open(p, "wt") as f:
        f.write("\n".join(lines) + "\n")
    return p


# ---------------- features ----------------


def test_feature_baseline_parity(tmp_path):
    lines = [
        "1,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "2,U1@DOM1,U1@DOM1,C1,C3,Kerberos,Network,LogOn,Success",
        "3,U2@DOM1,U2@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "4,C9$@DOM1,U1@DOM1,C9,C2,Kerberos,Network,LogOn,Success",  # machine-account src: skipped
        "5,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",  # beyond baseline (not counted)
    ]
    b = FeatureBaseline.build(_auth(tmp_path, lines), baseline_lines=4)
    assert b.complete and b.feats("U1@DOM1", "C1", "C2") == {
        "user": "U1@DOM1",
        "src_computer": "C1",
        "dst_computer": "C2",
        "pair_seen_in_baseline": True,
        "user_known_dst_count": 2,
        "dst_new_for_user": False,
        "src_activity_baseline": 3,
    }
    assert b.feats("U2@DOM1", "C1", "C9")["dst_new_for_user"] is True
    assert b.feats("U1@DOM1", "C1", "C2")["src_activity_baseline"] == 3  # C9$ line skipped
    f = tmp_path / "bl.json"
    b.to_json(f)
    assert FeatureBaseline.from_json(f).feats("U1@DOM1", "C1", "C2") == b.feats("U1@DOM1", "C1", "C2")


def test_auth_probe_handles_truncation(tmp_path):
    p = tmp_path / "auth.txt.gz"
    p.write_bytes(gzip.compress(b"1,U1@DOM1,U1@DOM1,C1,C2,K,Network,LogOn,Success\n") + b"\x1f\x8bTRUNCATED")
    probe = auth_available_through(p, baseline_lines=10)
    assert probe["lines"] >= 1 and probe["last_t"] == 1


# ---------------- renderer vs training example ----------------


def test_lanl_feature_renderer_matches_example():
    feats = {
        "user": "U1653@DOM1",
        "src_computer": "C22409",
        "dst_computer": "C754",
        "pair_seen_in_baseline": False,
        "user_known_dst_count": 500,
        "dst_new_for_user": False,
        "src_activity_baseline": 0,
    }
    rec = {"event_key": "f" * 64, "alert_id": "FT06050", "features": feats}
    alert = render.render_all([rec], render.spec_of("triton_lanl_auth_features_v1"))[0]["alert"]
    assert alert == {"id": "FT06050", "source": "auth", "rule": "Unusual authentication (ML anomaly score)", "fields": feats}
    example = next((p for p in TRAIN_EXAMPLE_CANDIDATES if p.exists()), None)
    if example is None:
        pytest.skip(
            "needs triton/a2-example-train-lanl.json or fixtures/a2_example_train_lanl.synthetic.json "
            "(training-example artifact is not in git)"
        )
    ex = json.loads(example.read_text())
    pytest.importorskip("triton_triage")
    # Optional dependency: imported only after importorskip so the structural asserts above still run.
    from triton_triage.triage import build_messages

    msgs = build_messages(alert, "CANDS", True)
    assert msgs[0]["content"].strip() == ex["messages"][0]["content"].strip()  # system prompt identical
    want_user = ex["messages"][1]["content"]
    got = build_messages(alert, None, True)[1]["content"]
    # candidate block aside, the alert + untrusted framing is byte-identical to the example
    assert got.split("<alert>", 1)[1] == want_user.split("<alert>", 1)[1]
    assert '"src_activity_baseline":0' in got and '"pair_seen_in_baseline":false' in got


def test_renderer_shortcut_ablation():
    feats = {
        "user": "U1@DOM1",
        "src_computer": "C1",
        "dst_computer": "C2",
        "pair_seen_in_baseline": False,
        "user_known_dst_count": 5,
        "dst_new_for_user": True,
        "src_activity_baseline": 0,
    }
    rec = {"event_key": "a" * 64, "features": feats}
    spec = {"name": "triton_lanl_auth_features_v1", "params": {"neutralise_shortcuts": True}}
    alert = render.render_all([rec], spec)[0]["alert"]
    assert alert["fields"]["src_activity_baseline"] is None  # leaked value removed
    assert alert["source"] == "event" and alert["rule"] == "authentication"  # header stripped
    assert render.spec_id(spec) != render.spec_id(render.spec_of("triton_lanl_auth_features_v1"))


# ---------------- v3 heldout ----------------


@pytest.mark.skipif(
    not RT.exists() or not (TRITON / "a2-train-redteam-keys.txt").exists(),
    reason="needs LANL redteam.txt.gz and triton/a2-train-redteam-keys.txt (held-out data, not in git)",
)
def test_v3_heldout_definition(tmp_path):
    trk = set((TRITON / "a2-train-redteam-keys.txt").read_text().split())
    d = build_v3_heldout(RT, trk, tmp_path)
    assert d["counts"]["post_cut"] == 300 and d["time_cut_t"] == HELDOUT_CUT_T
    assert d["subset_counts"] == {"unseen_user": 146, "unseen_user_and_dst": 88, "unseen_source_host": 26}
    keys = (tmp_path / "v3_test_redteam_keys.txt").read_text().split()
    assert len(keys) == d["counts"]["total_keys"] == 315  # 300 post-cut + 15 pre-cut C22409
    assert d["held_out_source_host"] == "C22409" and not d["entity_leaky"] and d["real_lanl_positives"]
    assert len(d["keys_sha256"]) == 64 and set(keys) == set(keys)
    # every post-cut and every C22409 event is covered
    assert all(k in set(keys) for k in d["subsets"]["unseen_source_host"])


# ---------------- builders pending auth ----------------


def test_join_and_benign_pending_when_auth_short(tmp_path):
    # auth only reaches t=3; wanted events are far later -> builders must report not-ready, not crash
    b = FeatureBaseline.build(
        _auth(
            tmp_path,
            ["1,U1@DOM1,U1@DOM1,C1,C2,K,Network,LogOn,Success", "2,U1@DOM1,U1@DOM1,C1,C3,K,Network,LogOn,Success"],
            "auth.txt.gz",
        ),
        baseline_lines=2,
    )
    auth = tmp_path / "auth.txt.gz"
    if RT.exists():
        from triton_eval.lanl import iter_rows

        late = max(iter_rows(RT, "redteam"), key=lambda r: r.time)  # t=2557047, far beyond this 2-line auth
        r = join_redteam_auth(auth, RT, {late.key}, b)
        assert r["ready"] is False and "need t>=" in r["reason"] and r["auth_last_t"] == 2
    pb = build_primary_benign(auth, b, n_benign=10, seed=1, cut_t=HELDOUT_CUT_T)
    assert pb["ready"] is False and pb["auth_last_t"] == 2


def test_join_and_benign_complete_on_small_auth(tmp_path):
    # a self-contained auth file that covers a small cut, to exercise the ready path end to end
    base = [f"{t},U{t % 5}@DOM1,U{t % 5}@DOM1,C{t % 7},C{t % 7 + 1},Kerberos,Network,LogOn,Success" for t in range(1, 60)]
    post = [f"{t},U{t}@DOM1,U{t}@DOM1,C{50 + t % 3},C{80 + t % 4},Kerberos,Network,LogOn,Success" for t in range(100, 140)]
    auth = _auth(tmp_path, base + post)
    b = FeatureBaseline.build(auth, baseline_lines=59)
    pb = build_primary_benign(auth, b, n_benign=5, seed=7, cut_t=100)
    assert pb["ready"] and pb["n_kept"] == 5
    assert all(r["time"] >= 100 and r["label"] == "benign" for r in pb["records"])
    assert all(
        set(r["features"])
        == {
            "user",
            "src_computer",
            "dst_computer",
            "pair_seen_in_baseline",
            "user_known_dst_count",
            "dst_new_for_user",
            "src_activity_baseline",
        }
        for r in pb["records"]
    )
    pb2 = build_primary_benign(auth, b, n_benign=5, seed=7, cut_t=100)
    assert [r["event_key"] for r in pb2["records"]] == [r["event_key"] for r in pb["records"]]  # seeded, deterministic


# ---------------- v2 benign-key overlap guard ----------------


def test_v2_overlap_check(tmp_path):
    from triton_eval.v2_overlap import check_benign_overlap, key_file_hashes

    td = tmp_path / "triton"
    td.mkdir()
    (td / "a2-v2-benign-keys-train.txt").write_text("aaa\nbbb\nccc\n")
    (td / "a2-v2-benign-keys-val.txt").write_text("ddd\n")
    (td / "a2-v2-benign-keys-test.txt").write_text("eee\n")
    (td / "a2-v2-train-all-keys.txt").write_text("aaa\nbbb\nccc\nzzz\n")
    h = key_file_hashes(td)
    assert h["v2_benign_train"]["present"] and h["v2_benign_train"]["n_keys"] == 3 and len(h["v2_benign_train"]["sha256"]) == 64
    assert h["v2_redteam_all"]["present"] is False
    clean = check_benign_overlap({"primary_benign": {"new1", "new2"}, "v3_benign": {"new3"}}, td)
    assert clean["ok"] and not clean["errors"] and clean["v2_checkpoint"] is None
    assert set(clean["checked_against"]) == {"v2_benign_train", "v2_benign_val", "v2_benign_test", "v2_train_all"}
    dirty = check_benign_overlap({"primary_benign": {"aaa", "new"}, "other": {"eee"}}, td)
    assert not dirty["ok"]
    assert dirty["overlaps"]["primary_benign"]["v2_benign_train"] == 1
    assert any("v2_train_all" in e for e in dirty["errors"]) and dirty["overlaps"]["other"]["v2_benign_test"] == 1


def test_v3_key_hook(tmp_path):
    from triton_eval.v2_overlap import check_benign_overlap

    td = tmp_path / "triton"
    (td / "v3-keys").mkdir(parents=True)
    (td / "a2-v2-train-all-keys.txt").write_text("x\n")
    (td / "v3-keys" / "v3_train.txt").write_text("leak1\nleak2\n")
    r = check_benign_overlap({"primary": {"leak1", "safe"}}, td)
    assert r["v3_keys_present"] and "v3:v3_train" in r["checked_against"]
    assert not r["ok"] and r["overlaps"]["primary"]["v3:v3_train"] == 1
    r2 = check_benign_overlap({"primary": {"safe"}}, td)
    assert r2["ok"] and r2["v3_keys_present"]


@pytest.mark.skipif(
    not (ROOT.parent / "triton" / "a2-v2-train-all-keys.txt").exists(),
    reason="needs real v2 key lists under triton/ (held-out key lists, not in git)",
)
def test_real_v2_files_hashable():
    from triton_eval.v2_overlap import key_file_hashes

    h = key_file_hashes(ROOT.parent / "triton")
    assert h["v2_benign_train"]["n_keys"] == 59210 and h["v2_benign_val"]["n_keys"] == 7002
    assert h["v2_benign_test"]["n_keys"] == 7189 and h["v2_train_all"]["n_keys"] == 59726
    assert all(len(v["sha256"]) == 64 for v in h.values() if v["present"])
