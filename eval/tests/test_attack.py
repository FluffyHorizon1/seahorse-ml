import pytest
from triton_eval.attack import AttackCatalog, normalise, set_match_report, validity_report


@pytest.fixture(scope="module")
def cat(mini_stix):
    return AttackCatalog.from_stix(mini_stix)


def test_parse(cat, tmp_path):
    assert cat.version == "test-9" and len(cat.sha256) == 64
    t = cat.techniques
    assert set(t) == {"T1059", "T1059.001", "T1086", "T1064", "T1078", "T1021", "T1021.002"}
    assert t["T1086"]["status"] == "revoked" and t["T1086"]["revoked_by"] == "T1059.001"
    assert t["T1064"]["status"] == "deprecated"
    assert t["T1059.001"]["sub"] and not t["T1059"]["sub"]
    assert cat.counts()["active"] == 5 and cat.counts()["subtechniques_active"] == 2
    p = tmp_path / "c.json"
    cat.to_json(p)
    assert AttackCatalog.from_json(p).techniques == t


def test_parity_with_seahorse_ml(mini_stix, cat):
    ai = pytest.importorskip("triton_triage.attack")
    idx = ai.AttackIndex.from_stix(mini_stix)
    assert set(idx.t) == set(cat.techniques)
    for k, v in idx.t.items():
        assert v.revoked == (cat.techniques[k]["status"] == "revoked")
        assert v.revoked_by == cat.techniques[k]["revoked_by"]


@pytest.mark.parametrize(
    "raw,exp",
    [
        ("T1059", ("T1059", "")),
        ("T1059.001", ("T1059.001", "")),
        ("t1059.001", ("T1059.001", "normalised")),
        (" T1078 ", ("T1078", "normalised")),
        ("T1078 - Valid Accounts", ("T1078", "normalised")),
        ("Valid Accounts", (None, "malformed")),
        ("T1059.1", (None, "malformed")),
        ("T105", (None, "malformed")),
        (1059, (None, "malformed")),
        ("", (None, "malformed")),
    ],
)
def test_normalise(raw, exp):
    assert normalise(raw) == exp


def test_validity(cat):
    preds = [["T1059", "t1078"], ["T1086", "T1064", "T9999", "Valid Accounts"], [], ["T1059.001"]]
    r = validity_report(preds, cat)
    c = r["counts"]
    assert r["n_predicted_ids"] == 7 and r["n_alerts_with_ids"] == 3
    assert (c["active"], c["strict_valid"], c["needed_normalisation"]) == (3, 2, 1)
    assert (c["revoked"], c["deprecated"], c["unknown"], c["malformed"]) == (1, 1, 1, 1)
    assert r["valid_share"] == pytest.approx(3 / 7, abs=1e-6)
    assert r["strict_valid_share"] == pytest.approx(2 / 7, abs=1e-6)
    assert r["format_failure_share"] == pytest.approx(1 / 7, abs=1e-6)
    assert validity_report([[]], cat)["valid_share"] is None


def test_set_match():
    preds = [["T1078", "T1021"], ["T1078"], ["T1021.002", "T1078"], ["T1059"]]
    gold = [["T1078", "T1021"], ["T1078", "T1021"], ["T1021", "T1078"], None]
    r = set_match_report(preds, gold)
    e, p = r["exact_id"], r["parent"]
    assert e["n_labelled"] == 3
    assert e["exact_match_rate"] == pytest.approx(1 / 3, abs=1e-6)
    assert e["mean_jaccard"] == pytest.approx((1 + 0.5 + 1 / 3) / 3, abs=1e-6)
    # tp=1+1... row1 tp2; row2 tp1 fn1; row3 tp1 fp1 fn1 -> tp4 fp1 fn2
    assert e["micro_precision"] == 0.8 and e["micro_recall"] == pytest.approx(4 / 6, abs=1e-6)
    assert p["exact_match_rate"] == pytest.approx(2 / 3, abs=1e-6)  # T1021.002 -> T1021 at parent level
    assert set_match_report([[]], [[]])["exact_id"]["n_labelled"] == 0
    assert set_match_report([[]], [[]], include_empty_gold=True)["exact_id"]["exact_match_rate"] == 1.0
