"""v3f scoring mode. Synthetic data only (triton_eval.v3f_fixture). The real key list is not in git."""

import json
import re
from collections import Counter
from pathlib import Path

import pytest
from triton_eval import v3f
from triton_eval.cli import main as cli_main
from triton_eval.v3f_fixture import make_v3f_fixture

ROOT = Path(__file__).resolve().parents[1]
jsonschema = pytest.importorskip("jsonschema")


def _install_pin(tmp_path, monkeypatch, def_path):
    """Point the loader at a pin that matches this synthetic definition and its key file."""
    definition = json.loads(Path(def_path).read_text(encoding="utf-8"))
    keys = v3f.normalise_key_list((Path(def_path).parent / definition["post_cut_keys_file"]).read_text(encoding="utf-8"))
    unr = {str(u["key"]).strip().lower() for u in definition.get("unrenderable") or []}
    pin_path = tmp_path / "pin.json"
    pin_path.write_text(
        json.dumps(
            {
                "keys_sha256": v3f.key_list_sha256(keys),
                "n_keys": len(keys),
                "definition_sha256": v3f.definition_sha256(definition),
                "renderable_expected": len(set(keys) - unr),
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(v3f, "PIN_PATH", pin_path)
    return pin_path


@pytest.fixture()
def fx(tmp_path, monkeypatch):
    p = make_v3f_fixture(tmp_path / "fx")
    p["tmp"] = tmp_path
    _install_pin(tmp_path, monkeypatch, p["heldout"])
    return p


def _rows(path):
    return [json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]


def _write(path, rows):
    Path(path).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _run(fx, pred=None, **kw):
    kw.setdefault("n_boot", 100)
    return v3f.run_v3f(pred or fx["pred"], keys_path=fx["keys"], train_path=fx["train"], heldout_def=fx["heldout"], **kw)


def _status(res, cid):
    return next(c["status"] for c in res["checks"] if c["id"] == cid)


def _pid(p):
    return p.get("id") or p.get("alert_id") or (p.get("alert") or {}).get("id")


def _plabel(p):
    if isinstance(p.get("pred"), dict):
        return p["pred"].get("verdict")
    return p.get("label") or p.get("verdict")


def _set_label(p, lab):
    if isinstance(p.get("pred"), dict):
        p["pred"]["verdict"] = lab
    else:
        p["label"] = lab
    return p


def _lanl_red_ids(fx):
    out = []
    for k in _rows(fx["keys"]):
        meta = k.get("meta") or {}
        if k.get("redteam_key") or meta.get("redteam_key"):
            out.append(k.get("id") or (k.get("alert") or {}).get("id"))
    return out


# ---------------------------------------------------------------- held-out rule


def _fake_keys(n=4):
    """Clearly fake ids. Not digests, and not drawn from the held-out list."""
    return [f"fake-heldout-key-{i:04d}" for i in range(n)]


def _write_fake_def(directory, keys, *, digest=None, unrenderable=None, name="heldout_def.json"):
    listed = list(keys)
    unr = unrenderable if unrenderable is not None else listed[:1]
    body = {
        "post_cut_keys_file": "keys.txt",
        "post_cut_expected": len(listed),
        "renderable_expected": len(listed) - len(unr),
        "footnote": f"excluded {len(unr)} unrenderable (source join gap)",
        "unrenderable": [{"key": k, "reason": "lanl_red_unmatched", "redteam_line": f"fake-line-{i}"} for i, k in enumerate(unr)],
    }
    if digest is not None:
        body["keys_sha256"] = digest
    directory.mkdir(parents=True, exist_ok=True)
    # Unsorted, mixed case, blank lines: the loader must normalise before the pin check.
    raw = ["", listed[0].upper(), "  " + listed[-1] + "  "]
    raw.extend(listed[1:])
    (directory / "keys.txt").write_text("\n".join(raw) + "\n", encoding="utf-8")
    path = directory / name
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def _load_via(path_kind, def_path, directory, monkeypatch):
    monkeypatch.delenv(v3f.ENV_DEF, raising=False)
    monkeypatch.delenv(v3f.ENV_KEYS, raising=False)
    key_file = directory / "keys.txt"
    if path_kind == "default":
        monkeypatch.setattr(v3f, "DEFAULT_DEF", def_path)
        return v3f.load_heldout()
    if path_kind == "env":
        monkeypatch.setenv(v3f.ENV_DEF, str(def_path))
        monkeypatch.setenv(v3f.ENV_KEYS, str(key_file))
        return v3f.load_heldout()
    if path_kind == "heldout_keys":
        return v3f.load_heldout(def_path, keys_path=key_file)
    if path_kind == "heldout_def":
        return v3f.load_heldout(def_path)
    raise AssertionError(path_kind)


@pytest.mark.parametrize("path_kind", ["default", "env", "heldout_keys", "heldout_def"])
@pytest.mark.parametrize("n_keys", [1, 3])
def test_every_load_path_rejects_an_altered_list(tmp_path, monkeypatch, path_kind, n_keys):
    directory = tmp_path / path_kind
    def_path = _write_fake_def(directory, _fake_keys(n_keys), unrenderable=[])
    with pytest.raises(v3f.V3fInputError, match="pinned sha256"):
        _load_via(path_kind, def_path, directory, monkeypatch)


@pytest.mark.parametrize("path_kind", ["default", "env", "heldout_keys", "heldout_def"])
def test_every_load_path_accepts_a_matching_pin(tmp_path, monkeypatch, path_kind):
    directory = tmp_path / path_kind
    keys = _fake_keys(4)
    def_path = _write_fake_def(directory, keys)
    _install_pin(tmp_path, monkeypatch, def_path)
    loaded = _load_via(path_kind, def_path, directory, monkeypatch)
    assert loaded["post_cut_keys"] == set(keys)
    assert loaded["renderable"] == set(keys[1:])


def test_scoring_refuses_the_retired_definition_as_a_gate(fx):
    pin_path = Path(v3f.PIN_PATH)
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    pin["status"] = "retired"
    pin_path.write_text(json.dumps(pin), encoding="utf-8")
    loaded = v3f.load_heldout(fx["heldout"])
    assert loaded["renderable"]
    with pytest.raises(v3f.V3fInputError, match="v3f-heldout-definition") as caught:
        v3f.run_v3f(fx["pred"], keys_path=fx["keys"], heldout_def=fx["heldout"], n_boot=10)
    message = str(caught.value)
    assert message == "refusing retired held-out definition v3f-heldout-definition as a scoring gate"
    assert "/" not in message
    assert not re.search(r"[0-9a-f]{64}", message)
    assert fx["heldout"].name not in message


def test_missing_pin_fails_closed(tmp_path, monkeypatch):
    directory = tmp_path / "local"
    def_path = _write_fake_def(directory, _fake_keys(2), unrenderable=[])
    monkeypatch.setattr(v3f, "PIN_PATH", tmp_path / "missing-pin.json")
    with pytest.raises(v3f.V3fInputError, match="pin not found"):
        v3f.load_heldout(def_path)


def test_empty_unrenderable_list_fails_the_definition_pin(tmp_path, monkeypatch):
    directory = tmp_path / "local"
    keys = _fake_keys(4)
    def_path = _write_fake_def(directory, keys)
    _install_pin(tmp_path, monkeypatch, def_path)
    assert v3f.load_heldout(def_path)["renderable"] == set(keys[1:])
    body = json.loads(def_path.read_text(encoding="utf-8"))
    body["unrenderable"] = []
    body["renderable_expected"] = len(keys)
    def_path.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(v3f.V3fInputError, match="definition does not match the pinned sha256"):
        v3f.load_heldout(def_path)


def test_non_utf8_key_file_is_a_clean_error(tmp_path):
    directory = tmp_path / "local"
    def_path = _write_fake_def(directory, _fake_keys(2), unrenderable=[])
    (directory / "keys.txt").write_bytes(b"\xff\xfe not text")
    with pytest.raises(v3f.V3fInputError, match="not valid UTF-8"):
        v3f.load_heldout(def_path)


def test_non_utf8_definition_is_a_clean_error(tmp_path):
    def_path = tmp_path / "heldout_def.json"
    def_path.write_bytes(b"\xff")
    with pytest.raises(v3f.V3fInputError, match="not valid UTF-8"):
        v3f.load_heldout(def_path)


def test_definition_missing_post_cut_expected_is_a_clean_error(tmp_path):
    def_path = tmp_path / "heldout_def.json"
    def_path.write_text(
        json.dumps({"renderable_expected": 1, "post_cut_keys_file": "keys.txt", "unrenderable": []}),
        encoding="utf-8",
    )
    with pytest.raises(v3f.V3fInputError, match="missing post_cut_expected"):
        v3f.load_heldout(def_path)


def test_missing_key_list_fails_closed(tmp_path):
    defn = tmp_path / "heldout_def.json"
    defn.write_text(
        json.dumps(
            {
                "post_cut_keys_file": "missing.txt",
                "post_cut_expected": 1,
                "renderable_expected": 1,
                "unrenderable": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(v3f.V3fInputError, match="not found"):
        v3f.load_heldout(defn)


def test_default_heldout_missing_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(v3f, "DEFAULT_DEF", tmp_path / "v3f_heldout_definition.json")
    monkeypatch.delenv(v3f.ENV_DEF, raising=False)
    monkeypatch.delenv(v3f.ENV_KEYS, raising=False)
    with pytest.raises(v3f.V3fInputError, match="out of band"):
        v3f.load_heldout()


def test_committed_pin_is_hash_only():
    pin_path = ROOT / "heldout" / "pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    assert pin["n_keys"] == 300
    assert pin["renderable_expected"] == 298
    assert pin["keys_sha256"] == "b732b9cdea240f06b2517754a3143aac159c650df4a1f8d270184aaec1d8605f"
    assert pin["definition_sha256"] == "e053fe93f0f89baaa95078dd491f8e47023df5dc0f08586d50bd04ec4bd8500e"
    assert "keys" not in pin
    hexes = []
    token = ""
    for ch in pin_path.read_text(encoding="utf-8").lower():
        if ch in "0123456789abcdef":
            token += ch
        else:
            if len(token) == 64:
                hexes.append(token)
            token = ""
    if len(token) == 64:
        hexes.append(token)
    assert set(hexes) == {pin["keys_sha256"], pin["definition_sha256"], pin["definition_file_sha256"]}
    assert pin["status"] == "retired"
    assert not (ROOT / "heldout" / "v3f_test_redteam_keys_post_cut.txt").exists()
    assert not (ROOT / "heldout" / "v3f_heldout_definition.json").exists()


def test_oracle_passes_with_footnote_and_headline(fx):
    res = _run(fx)
    assert res["verdict"] == "NOT EVALUABLE"
    assert res["headline"]["id"] == "novel_tuple_recall" and res["headline"]["value"] is None
    h = res["redteam_recall"]
    assert h["id"] == "lanl_redteam_recall_test_auth" and h["value"] == 1.0 and h["n_keys"] == 8 and h["tp"] == 8
    assert res["heldout"]["footnote"] == "excluded 2 unrenderable (source join gap)"
    assert "excluded 2 unrenderable (source join gap)" in v3f.format_report(res)
    assert res["heldout"]["renderable_keys"] == 8 and res["heldout"]["unrenderable_keys"] == 2
    _assert_heldout_report_is_counts_only(res, fx)


def test_missing_renderable_key_fails(fx):
    ids = _lanl_red_ids(fx)
    preds = [p for p in _rows(fx["pred"]) if _pid(p) != ids[0]]
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds))
    assert res["verdict"] == "FAIL" and _status(res, "H1") == "FAIL"
    assert res["heldout"]["missing_keys"] == 1
    detail = next(c["detail"] for c in res["checks"] if c["id"] == "H1")
    assert "missing 1" in detail and "[" not in detail
    assert res["heldout"]["missing_key_examples"] == []
    assert res["redteam_recall"]["value"] == pytest.approx(7 / 8)  # missing counts as a miss, denominator stays 298-style


def _assert_heldout_report_is_counts_only(res, fx):
    blob = json.dumps(res["heldout"])
    assert "redteam_line" not in blob and "src_computer" not in blob and "dst_computer" not in blob
    assert res["heldout"]["unrenderable_present_examples"] == []
    definition = json.loads(Path(fx["heldout"]).read_text(encoding="utf-8"))
    for entry in definition["unrenderable"]:
        assert entry["key"] not in blob
        assert entry["redteam_line"] not in blob


def test_unrenderable_key_in_predictions_fails(fx):
    h = json.loads(Path(fx["heldout"]).read_text())
    bad = h["unrenderable"][0]["key"]
    preds = _rows(fx["pred"]) + [{"alert_id": "x" * 64, "label": "malicious", "redteam_key": bad}]
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds))
    assert res["verdict"] == "FAIL" and _status(res, "H2") == "FAIL"
    assert res["heldout"]["unrenderable_present"] == 1
    _assert_heldout_report_is_counts_only(res, fx)


def test_unrenderable_key_in_keys_file_fails(fx):
    h = json.loads(Path(fx["heldout"]).read_text())
    keys = _rows(fx["keys"])
    keys.append(
        {
            "id": "y" * 64,
            "split": "test",
            "verdict": "malicious",
            "redteam_key": h["unrenderable"][1]["key"],
            "alert": {"source": "auth"},
            "meta": {"source": "lanl-cyber1"},
        }
    )
    _write(fx["keys"], keys)
    res = _run(fx)
    assert _status(res, "H2") == "FAIL" and res["verdict"] == "FAIL"


def test_invalid_label_on_red_key_is_a_miss_not_missing(fx):
    ids = _lanl_red_ids(fx)
    preds = _rows(fx["pred"])
    for p in preds:
        if _pid(p) == ids[0]:
            _set_label(p, "garbage")
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds))
    assert _status(res, "H1") == "PASS" and _status(res, "H5") == "WARN"
    assert res["redteam_recall"]["value"] == pytest.approx(7 / 8)


# ---------------------------------------------------------------- regression gate


def test_regression_fails_even_when_overall_macro_f1_rises(fx):
    ids = set(_lanl_red_ids(fx))
    keys = {k["id"]: k for k in _rows(fx["keys"])}
    oracle = _rows(fx["pred"])
    # baseline: perfect on LANL red-team, wrong on every endpoint/netflow row
    base = []
    for p in oracle:
        k = keys[_pid(p)]
        wrong = k["alert"]["source"] in ("endpoint", "netflow")
        q = json.loads(json.dumps(p))
        if wrong and k["verdict"] != "benign":
            _set_label(q, "benign")
        base.append(q)
    # candidate: perfect on endpoint/netflow, misses one LANL red-team key
    victim = sorted(ids)[0]
    cand = []
    for p in oracle:
        q = json.loads(json.dumps(p))
        if _pid(q) == victim:
            _set_label(q, "benign")
        cand.append(q)
    res = _run(fx, _write(fx["tmp"] / "c.jsonl", cand), baseline_path=_write(fx["tmp"] / "b.jsonl", base))
    reg = res["regression"]
    assert reg["regressed"] and reg["delta"] < 0
    assert reg["overall_macro_f1"]["delta"] > 0 and reg["masked_by_overall_gain"] is True
    assert _status(res, "R1") == "FAIL" and res["verdict"] == "FAIL"
    assert reg["lost_keys"] == 1 and reg["gained_keys"] == 0


def test_no_regression_passes_and_tolerance(fx):
    ids = sorted(_lanl_red_ids(fx))
    oracle = _rows(fx["pred"])
    worse = []
    for p in oracle:
        q = json.loads(json.dumps(p))
        if _pid(q) == ids[0]:
            _set_label(q, "benign")
        worse.append(q)
    bpath = _write(fx["tmp"] / "b.jsonl", worse)
    better = _run(fx, baseline_path=bpath)
    assert better["verdict"] == "NOT EVALUABLE"  # candidate recall is higher; the novel-tuple gate has no val rows
    assert better["regression"]["regressed"] is False
    res = _run(fx, _write(fx["tmp"] / "c.jsonl", worse), baseline_path=fx["pred"], regression_tol=0.2)
    assert res["regression"]["regressed"] is False  # 1/8 = 0.125 drop within tol 0.2
    res = _run(fx, _write(fx["tmp"] / "c.jsonl", worse), baseline_path=fx["pred"], regression_tol=0.1)
    assert res["regression"]["regressed"] is True


# ---------------------------------------------------------------- dummies, lift, probe rule


def test_dummies_fit_per_record_type_on_train_slice(fx):
    res = _run(fx)
    train = _rows(fx["train"])
    for rt in ("auth", "endpoint", "netflow"):
        cnt = Counter(t["verdict"] for t in train if t["alert"]["source"] == rt)
        d = res["slices"][f"record_type={rt}"]["dummy"]["slice_dummy"]
        assert d["fitted_on"][rt]["train_counts"]["benign"] == cnt["benign"]
        assert d["fitted_on"][rt]["majority_class"] == max(cnt, key=cnt.get)
    glob = res["slices"]["all"]["dummy"]["global_dummy"]
    assert glob is not None and set(glob["fitted_on"]) == {"all"}
    auth = res["slices"]["record_type=auth"]
    majority = auth["dummy"]["slice_dummy"]["majority"]["macro_f1"]
    assert auth["lift_over_majority"] == pytest.approx(auth["macro_f1"] - majority, abs=1e-6)


def test_majority_dummy_matches_hand_computation(fx):
    # auth train: 60 rows, 12 malicious / 48 benign -> majority benign. test/auth = 48 LANL + 12 lab
    res = _run(fx)
    s = res["slices"]["record_type=auth"]
    gold = s["gold_counts"]
    n_b, n_m = gold["benign"], gold["malicious"]
    p = n_b / (n_b + n_m)  # benign precision of "always benign"
    rc = 1.0
    f_b = 2 * p * rc / (p + rc)
    assert s["dummy"]["slice_dummy"]["majority"]["macro_f1"] == pytest.approx(f_b / 2, abs=1e-6)  # malicious F1 = 0


def test_probe_rule_lift_at_most_002(fx):
    train = _rows(fx["train"])
    maj = {
        rt: Counter(t["verdict"] for t in train if t["alert"]["source"] == rt).most_common(1)[0][0]
        for rt in ("auth", "endpoint", "netflow")
    }
    keys = _rows(fx["keys"])
    shortcut = [
        {
            "id": k["id"],
            "pred": {
                "verdict": maj[k["alert"]["source"]],
                "severity": "low",
                "confidence": 0.9,
                "attack_techniques": [],
                "summary": "",
                "evidence": [],
                "next_steps": [],
            },
            "gold": {
                "verdict": k["verdict"],
                "severity": "low",
                "confidence": 0.9,
                "attack_techniques": [],
                "summary": "",
                "evidence": [],
                "next_steps": [],
            },
            "source": k["meta"]["source"],
            "record_type": k["alert"]["source"],
            "latency": 1.0,
            "raw": "",
            "lanl_redteam": bool(k["meta"].get("redteam_key")),
            "injection": False,
        }
        for k in keys
    ]
    res = _run(fx, _write(fx["tmp"] / "sc.jsonl", shortcut), probe=True)
    probes = [c for c in res["checks"] if c["id"].startswith("P:")]
    assert len(probes) == 4 and all(c["status"] == "PASS" for c in probes)  # same as the dummy: lift 0
    assert all(abs(res["slices"][n]["lift_over_majority"]) < 1e-9 for n in ("all", "record_type=auth"))
    # the oracle is a shortcut probe that beats the dummy by far -> FAIL
    res = _run(fx, probe=True)
    assert all(c["status"] == "FAIL" for c in res["checks"] if c["id"].startswith("P:")) and res["verdict"] == "FAIL"


def test_probe_without_train_fails_clearly(fx):
    res = v3f.run_v3f(fx["pred"], keys_path=fx["keys"], heldout_def=fx["heldout"], probe=True, n_boot=10)
    assert any(c["id"].startswith("P:") and c["status"] == "FAIL" and "--train" in c["detail"] for c in res["checks"])
    res = v3f.run_v3f(fx["pred"], keys_path=fx["keys"], heldout_def=fx["heldout"], n_boot=10)
    assert _status(res, "D0") == "WARN" and res["slices"]["all"]["lift_over_majority"] is None


# ---------------------------------------------------------------- per-source / per-record-type metrics


def test_slices_cover_sources_and_record_types_with_confusion_and_ci(fx):
    res = _run(fx)
    names = set(res["slices"])
    assert {
        "all",
        "record_type=auth",
        "record_type=endpoint",
        "record_type=netflow",
        "source=lanl-cyber1",
        "source=winsec-splunk-attack-data",
        "source=lanl-cyber1|record_type=auth",
    } <= names
    s = res["slices"]["record_type=endpoint"]
    assert s["confusion_matrix"]["col_labels"][-1] == "__invalid__" and sum(map(sum, s["confusion_matrix"]["matrix"])) == s["n"]
    lo, hi = s["ci"]["macro_f1"]
    assert lo <= s["macro_f1"] <= hi
    assert {"precision", "recall", "f1", "macro_f1"} <= set(s)


def test_known_confusion_and_bootstrap_determinism(fx):
    keys = _rows(fx["keys"])
    ep = [k for k in keys if k["alert"]["source"] == "endpoint"]
    preds = _rows(fx["pred"])
    flip = {ep[0]["id"], ep[1]["id"]}  # ep[0] malicious, ep[1] benign
    for p in preds:
        if _pid(p) in flip:
            _set_label(p, "benign" if _plabel(p) == "malicious" else "malicious")
    pp = _write(fx["tmp"] / "p.jsonl", preds)
    a, b = _run(fx, pp, seed=3), _run(fx, pp, seed=3)
    assert a["slices"]["record_type=endpoint"]["ci"] == b["slices"]["record_type=endpoint"]["ci"]
    m = a["slices"]["record_type=endpoint"]["confusion_matrix"]["matrix"]
    # rows = gold [malicious, suspicious, benign]; cols = pred [malicious, suspicious, benign, invalid]
    assert m[0][0] == 4 and m[0][2] == 1  # 5 malicious: one now predicted benign
    assert m[2][0] == 1  # one gold-benign endpoint row now predicted malicious
    assert a["slices"]["record_type=endpoint"]["recall_malicious"] == pytest.approx(0.8)
    assert a["slices"]["record_type=endpoint"]["precision_malicious"] == pytest.approx(4 / 5)


def test_split_filter_ignores_other_splits(fx):
    keys = _rows(fx["keys"])
    keys.append(
        {
            "id": "z" * 64,
            "split": "val",
            "verdict": "malicious",
            "alert": {"source": "auth"},
            "meta": {"source": "lanl-cyber1"},
        }
    )
    _write(fx["keys"], keys)
    res = _run(fx)
    assert res["info"]["n_eval"] == len(keys) - 1 and res["info"]["split"] == "test"


# ---------------------------------------------------------------- missing fields


def test_missing_source_and_record_type_fail_clearly_without_keys(fx):
    bare = [{"id": _pid(p), "pred": {"verdict": _plabel(p)}} for p in _rows(fx["pred"])]
    with pytest.raises(v3f.V3fInputError) as e:
        v3f.run_v3f(_write(fx["tmp"] / "bare.jsonl", bare), heldout_def=fx["heldout"], n_boot=10)
    msg = str(e.value)
    assert "no source" in msg and "no record_type" in msg and "--keys" in msg


def test_fields_inferred_from_keys_and_conflict_is_fatal(fx):
    ok = _run(fx)  # predictions carry only id+label; everything inferred from keys
    assert ok["info"]["n_eval"] > 0
    preds = _rows(fx["pred"])
    preds[0]["record_type"] = "netflow"  # keys say otherwise
    with pytest.raises(v3f.V3fInputError, match="differs between keys and predictions"):
        _run(fx, _write(fx["tmp"] / "p.jsonl", preds))


def test_flat_prediction_rows_with_embedded_fields(fx):
    keys = {k["id"]: k for k in _rows(fx["keys"])}
    flat = [
        {
            "id": k,
            "verdict": v["verdict"],
            "gold": v["verdict"],
            "source": v["meta"]["source"],
            "record_type": v["alert"]["source"],
            "split": "test",
            "redteam_key": v.get("redteam_key") or (v.get("meta") or {}).get("redteam_key"),
        }
        for k, v in keys.items()
    ]
    res = v3f.run_v3f(_write(fx["tmp"] / "flat.jsonl", flat), train_path=fx["train"], heldout_def=fx["heldout"], n_boot=20)
    assert res["verdict"] == "NOT EVALUABLE" and res["redteam_recall"]["value"] == 1.0


def test_bad_gold_duplicate_ids_and_bad_json(fx):
    preds = _rows(fx["pred"])
    with pytest.raises(v3f.V3fInputError, match="duplicate"):
        _run(fx, _write(fx["tmp"] / "d.jsonl", preds + preds[:1]))
    bad = fx["tmp"] / "bad.jsonl"
    bad.write_text("{not json}\n")
    with pytest.raises(v3f.V3fInputError, match="not valid JSON"):
        _run(fx, bad)
    keys = _rows(fx["keys"])
    keys[0]["verdict"] = "weird"
    _write(fx["keys"], keys)
    with pytest.raises(v3f.V3fInputError, match="gold labels outside"):
        _run(fx)


def test_missing_predictions_for_non_key_rows_warn_only(fx):
    skip = {k["id"] for k in _rows(fx["keys"]) if k["alert"]["source"] == "netflow"}
    preds = [p for p in _rows(fx["pred"]) if _pid(p) not in skip]
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds))
    assert res["verdict"] == "NOT EVALUABLE" and _status(res, "I1") == "WARN"
    assert res["slices"]["record_type=netflow"]["invalid_predictions"] == 16


# ---------------------------------------------------------------- summary 1.2.0 + CLI


def _schemas():
    return (
        json.loads((ROOT / "schemas/eval_summary.v1.schema.json").read_text()),
        json.loads((ROOT / "schemas/eval_summary.v1_2.schema.json").read_text()),
    )


def test_summary_is_1_2_0_and_backward_compatible(fx):
    v1, v12 = _schemas()
    for baseline in (None, fx["pred"]):
        res = _run(fx, baseline_path=baseline)
        s = v3f.build_summary(res, created_at="2026-12-02T22:00:00Z")
        assert s["schema"] == "triton-eval-summary" and s["schema_version"] == "1.2.0" and s["task"] == "v3f-scoring"
        assert not list(jsonschema.Draft202012Validator(v12).iter_errors(s))
        core = {k: v for k, v in s.items() if k not in ("task", "v3f")}  # what a 1.0.0 / 1.1.0 reader sees
        assert not list(jsonschema.Draft202012Validator(v1).iter_errors(core))
        assert s["v3f"]["compatible_with"] == ["1.0.0", "1.1.0"]
        assert s["v3f"]["headline"]["id"] == "novel_tuple_recall"
        assert s["v3f"]["redteam_recall"]["id"] == "lanl_redteam_recall_test_auth"
        assert s["systems"][-1]["views"]["raw"]["headline"]["metric"] == "macro_f1"
    # no absolute paths or secrets in the summary
    blob = json.dumps(s)
    assert "/workspace" not in blob and "auth_url" not in blob.lower() and "http" not in blob.lower()


def test_cli_exit_codes_and_outputs(fx, capsys):
    out = fx["tmp"] / "out"
    base = [
        "v3f-score",
        "--pred",
        str(fx["pred"]),
        "--keys",
        str(fx["keys"]),
        "--train",
        str(fx["train"]),
        "--heldout-def",
        str(fx["heldout"]),
        "--n-boot",
        "50",
        "--out",
        str(out),
    ]
    assert cli_main(base) == 3  # NOT EVALUABLE: LANL rows are present and the novel-tuple gate has no val file
    text = capsys.readouterr().out
    assert "HEADLINE" in text and "excluded 2 unrenderable (source join gap)" in text
    s = json.loads((out / "eval_summary.json").read_text())
    assert s["schema_version"] == "1.2.0" and (out / "report.txt").exists()
    # FAIL -> exit 1
    ids = _lanl_red_ids(fx)
    _write(fx["tmp"] / "p.jsonl", [p for p in _rows(fx["pred"]) if _pid(p) != ids[0]])
    assert (
        cli_main(
            [
                "v3f-score",
                "--pred",
                str(fx["tmp"] / "p.jsonl"),
                "--keys",
                str(fx["keys"]),
                "--train",
                str(fx["train"]),
                "--heldout-def",
                str(fx["heldout"]),
                "--n-boot",
                "10",
            ]
        )
        == 1
    )
    capsys.readouterr()
    # native preds without --keys can be scored (fields are on the row) but the held-out join fails (exit 1)
    assert cli_main(["v3f-score", "--pred", str(fx["pred"]), "--heldout-def", str(fx["heldout"]), "--n-boot", "10"]) == 1
    capsys.readouterr()
    # input error -> exit 2 with a clear message on stderr
    bare = [{"id": "z"}]
    _write(fx["tmp"] / "bare.jsonl", bare)
    assert cli_main(["v3f-score", "--pred", str(fx["tmp"] / "bare.jsonl"), "--heldout-def", str(fx["heldout"])]) == 2
    assert "INPUT ERROR" in capsys.readouterr().err
    # --json prints the summary
    assert cli_main(base[:-2] + ["--json"]) == 3
    assert json.loads(capsys.readouterr().out)["schema_version"] == "1.2.0"


# ---------------------------------------------------------------- native test_eval.jsonl format


def test_native_predictions_join_redteam_key_from_prepared_keys(fx):
    preds = _rows(fx["pred"])
    assert "redteam_key" not in preds[0] and "pred" in preds[0] and "verdict" in preds[0]["pred"]
    assert "label" not in preds[0]
    keys = _rows(fx["keys"])
    assert keys[0]["meta"]["key_scheme"] == "lanl-cyber1-v1"
    assert any(k["meta"].get("redteam_key") for k in keys)
    res = _run(fx)
    assert res["verdict"] == "NOT EVALUABLE" and res["redteam_recall"]["value"] == 1.0
    assert res["heldout"]["n_scored"] == 8


def test_invalid_or_missing_pred_verdict_is_invalid_column(fx):
    preds = _rows(fx["pred"])
    _set_label(preds[0], None)
    _set_label(preds[1], "not-a-class")
    preds[2]["pred"] = {"severity": "low"}  # no verdict
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds))
    assert res["slices"]["all"]["invalid_predictions"] >= 3
    m = res["slices"]["all"]["confusion_matrix"]
    assert m["col_labels"][-1] == "__invalid__" and sum(row[-1] for row in m["matrix"]) >= 3


def test_wrong_key_scheme_is_fatal(fx):
    keys = _rows(fx["keys"])
    keys[0]["meta"]["key_scheme"] = "other-scheme"
    _write(fx["keys"], keys)
    with pytest.raises(v3f.V3fInputError, match="key_scheme"):
        _run(fx)


def test_techniques_jaccard_and_attack_validity(fx, tmp_path):
    # oracle: Jaccard 1.0; all IDs (T1078 / T1021) are active in a tiny catalog (and in v20.1 if present)
    cat = tmp_path / "tiny_attack.json"
    techniques = {
        "T1078": {"name": "Valid Accounts", "status": "active", "revoked_by": None, "sub": False},
        "T1021": {"name": "Remote Services", "status": "active", "revoked_by": None, "sub": False},
        "T9999": {"name": "fake", "status": "unknown", "revoked_by": None, "sub": False},
    }
    catalog = {"version": "20.1", "sha256": "a" * 64, "source": "tiny", "modified": "", "techniques": techniques}
    cat.write_text(json.dumps(catalog), encoding="utf-8")
    res = _run(fx, attack_path=cat)
    aux = res["slices"]["all"]["aux"]
    assert aux["attack_techniques"]["mean_jaccard"] == 1.0
    assert aux["attack_techniques"]["validity"]["valid_share"] == 1.0
    assert aux["attack_techniques"]["attack_version"] == "20.1"
    # flip techniques on one malicious row: Jaccard drops; inject an unknown ID
    preds = _rows(fx["pred"])
    for p in preds:
        if p["gold"]["verdict"] == "malicious":
            p["pred"]["attack_techniques"] = ["T9999", "T1078"]
            break
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds), attack_path=cat)
    aux = res["slices"]["all"]["aux"]
    assert 0 < aux["attack_techniques"]["mean_jaccard"] < 1.0
    assert aux["attack_techniques"]["validity"]["unknown_share"] > 0
    # per-source block exists
    assert "source=lanl-cyber1" in res["slices"]
    assert res["slices"]["source=lanl-cyber1"]["aux"]["attack_techniques"]["mean_jaccard"] is not None


def test_severity_accuracy_and_latency_percentiles(fx):
    res = _run(fx)
    aux = res["slices"]["all"]["aux"]
    assert aux["severity"]["accuracy"] == 1.0 and aux["severity"]["n_compared"] == res["slices"]["all"]["n"]
    lat = aux["latency"]
    assert lat["n"] == res["slices"]["all"]["n"] and lat["n_missing"] == 0
    assert lat["p50"] <= lat["p95"] and lat["p50"] >= 1.0
    preds = _rows(fx["pred"])
    preds[0]["pred"]["severity"] = "critical"
    preds[1]["latency"] = 100.0
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds))
    aux = res["slices"]["all"]["aux"]
    assert aux["severity"]["accuracy"] == pytest.approx((len(preds) - 1) / len(preds))
    assert aux["latency"]["p95"] >= 1.0 and aux["latency"]["p95"] <= 100.0


def test_confidence_ece_known_value(fx):
    # all predictions correct with confidence 1.0 -> ECE 0; half correct at conf 1.0 -> ECE 0.5
    preds = _rows(fx["pred"])
    for p in preds:
        p["pred"]["confidence"] = 1.0
    res = _run(fx, _write(fx["tmp"] / "p.jsonl", preds), n_boot=20)
    assert res["slices"]["all"]["aux"]["calibration"]["verdict_ece"]["ece"] == pytest.approx(0.0, abs=1e-9)
    n = len(preds)
    for i, p in enumerate(preds):
        if i < n // 2:
            _set_label(p, "benign" if p["gold"]["verdict"] != "benign" else "malicious")
        p["pred"]["confidence"] = 1.0
    res = _run(fx, _write(fx["tmp"] / "p2.jsonl", preds), n_boot=20)
    assert res["slices"]["all"]["aux"]["calibration"]["verdict_ece"]["ece"] == pytest.approx(0.5, abs=1e-9)


def test_injection_split_is_scored(fx):
    res = _run(fx)
    assert "injection=true" in res["slices"] and "injection=false" in res["slices"]
    n_true = res["slices"]["injection=true"]["n"]
    n_false = res["slices"]["injection=false"]["n"]
    assert n_true > 0 and n_true + n_false == res["slices"]["all"]["n"]
    assert "aux" in res["slices"]["injection=true"]


def _cli_pin(tmp_path, monkeypatch, **extra):
    pin = {
        "definition_sha256": "cd" * 32,
        "keys_sha256": "ab" * 32,
        "n_keys": 1,
        "renderable_expected": 1,
    }
    pin.update(extra)
    pin_path = tmp_path / "pin.json"
    pin_path.write_text(json.dumps(pin), encoding="utf-8")
    monkeypatch.setattr(v3f, "PIN_PATH", pin_path)


def test_cli_missing_keys_exits_2(tmp_path, capsys, monkeypatch):
    _cli_pin(tmp_path, monkeypatch)
    pred = tmp_path / "pred.jsonl"
    pred.write_text(json.dumps({"id": "fake-row", "label": "benign"}) + "\n", encoding="utf-8")
    defn = tmp_path / "heldout_def.json"
    defn.write_text(
        json.dumps({"post_cut_keys_file": "missing.txt", "post_cut_expected": 1, "renderable_expected": 1, "unrenderable": []}),
        encoding="utf-8",
    )
    assert cli_main(["v3f-score", "--pred", str(pred), "--heldout-def", str(defn)]) == 2
    err = capsys.readouterr().err
    assert "INPUT ERROR" in err and "not found" in err and "fake-heldout-key" not in err


def test_cli_refuses_the_retired_definition(tmp_path, capsys, monkeypatch):
    _cli_pin(tmp_path, monkeypatch, status="retired")
    pred = tmp_path / "pred.jsonl"
    pred.write_text(json.dumps({"id": "fake-row", "label": "benign"}) + "\n", encoding="utf-8")
    defn = tmp_path / "heldout_def.json"
    defn.write_text("{}", encoding="utf-8")
    assert cli_main(["v3f-score", "--pred", str(pred), "--heldout-def", str(defn)]) == 2
    err = capsys.readouterr().err
    assert err.strip() == "v3f-score: INPUT ERROR: refusing retired held-out definition v3f-heldout-definition as a scoring gate"
    assert "/" not in err
    assert "ab" * 32 not in err
