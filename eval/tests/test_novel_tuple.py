"""Novel-tuple recall gate. Synthetic rows only: no held-out hosts, users, or key material."""

import json
import warnings
from pathlib import Path

import pytest
from triton_eval import novel_tuple
from triton_eval.cli import main as cli_main
from triton_eval.novel_tuple import (
    COUNT_FIELDS,
    NOVEL_TUPLE_DECISION,
    NOVEL_TUPLE_F,
    NOVEL_TUPLE_G,
    evaluate_novel_tuple_gate,
    hits_needed_for_lb_gt_f,
    wilson_interval,
)
from triton_eval.v3f import (
    V3fInputError,
    build_summary,
    definition_sha256,
    format_report,
    key_list_sha256,
    normalise_key_list,
    run_v3f,
)
from triton_eval.v3f_fixture import make_v3f_fixture

EVAL = Path(__file__).resolve().parents[1]
REPO = EVAL.parent
jsonschema = pytest.importorskip("jsonschema")
LANL = "lanl-cyber1"


def _install_pin(tmp_path, monkeypatch, def_path):
    definition = json.loads(Path(def_path).read_text(encoding="utf-8"))
    keys = normalise_key_list((Path(def_path).parent / definition["post_cut_keys_file"]).read_text(encoding="utf-8"))
    unr = {str(item["key"]).strip().lower() for item in definition.get("unrenderable") or []}
    pin_path = tmp_path / "pin.json"
    pin_path.write_text(
        json.dumps(
            {
                "keys_sha256": key_list_sha256(keys),
                "n_keys": len(keys),
                "definition_sha256": definition_sha256(definition),
                "renderable_expected": len(set(keys) - unr),
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("triton_eval.v3f.PIN_PATH", pin_path)


@pytest.fixture()
def fx(tmp_path, monkeypatch):
    made = make_v3f_fixture(tmp_path / "fx")
    made["tmp"] = tmp_path
    _install_pin(tmp_path, monkeypatch, made["heldout"])
    return made


def _rows(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _write(path, rows):
    Path(path).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def _counts(value):
    return {name: value for name in COUNT_FIELDS}


def _prepared(rid, *, split, user, src, dst, count, source=LANL, record="auth", verdict="malicious", redteam=None):
    meta = {
        "source": source,
        "split": split,
        "auth_entities_raw": {"user": user, "src_computer": src, "dst_computer": dst},
    }
    if redteam:
        meta["redteam_key"] = redteam
    return {
        "id": rid,
        "split": split,
        "gold": {"verdict": verdict},
        "alert": {"id": rid, "source": record, "fields": _counts(count)},
        "meta": meta,
    }


def _scored(rid, *, label="malicious", source=LANL, redteam="synth-redteam", has_pred=True):
    return {"id": rid, "source": source, "redteam_key": redteam, "label": label, "has_pred": has_pred}


def _pair(i, kind):
    return {
        "user": f"synth-user-{kind}{i}",
        "src": f"synth-src-{kind}{i}",
        "dst": f"synth-dst-{kind}{i}",
        "kind": kind,
    }


def _spec(i, kind, *, count, caught, pool="train"):
    spec = _pair(i, kind)
    spec.update({"count": count, "caught": caught, "pool": pool})
    return spec


def _pass_specs():
    rows = [_spec(i, "novel", count=100, caught=True) for i in range(4)]
    rows += [_spec(i, "repeated", count=0, caught=True, pool="train" if i < 2 else "val") for i in range(4)]
    return rows


def _bound_fail_specs():
    rows = [_spec(0, "novel", count=100, caught=True)]
    rows += [_spec(i, "novel", count=0, caught=False) for i in range(1, 4)]
    rows += [_spec(i, "repeated", count=0, caught=False, pool="train" if i < 2 else "val") for i in range(4)]
    return rows


def _gap_fail_specs():
    rows = [_spec(i, "novel", count=100, caught=True) for i in range(3)]
    rows.append(_spec(3, "novel", count=0, caught=False))
    rows += [_spec(i, "repeated", count=0, caught=True, pool="train" if i < 2 else "val") for i in range(4)]
    return rows


def _far_fail_specs():
    rows = [_spec(i, "novel", count=0, caught=True) for i in range(4)]
    rows += [_spec(i, "repeated", count=100, caught=False, pool="train" if i < 2 else "val") for i in range(4)]
    return rows


def _empty_novel_specs():
    return [_spec(i, "repeated", count=0, caught=True, pool="train" if i % 2 == 0 else "val") for i in range(8)]


def _arm(fx, specs):
    keys = _rows(fx["keys"])
    reds = [row for row in keys if (row.get("meta") or {}).get("redteam_key")]
    assert len(reds) == len(specs)
    by_id = {}
    for row, spec in zip(reds, specs, strict=True):
        row["meta"]["auth_entities_raw"] = {
            "user": spec["user"],
            "src_computer": spec["src"],
            "dst_computer": spec["dst"],
        }
        row["alert"]["fields"] = _counts(spec["count"])
        by_id[row["id"]] = spec
    _write(fx["keys"], keys)
    preds = _rows(fx["pred"])
    for pred in preds:
        spec = by_id.get(pred["id"])
        if spec is not None:
            pred["pred"]["verdict"] = "malicious" if spec["caught"] else "benign"
    pred_path = _write(fx["tmp"] / "armed_pred.jsonl", preds)
    train = _rows(fx["train"])
    for i, row in enumerate(train):
        meta = row.setdefault("meta", {})
        if meta.get("source") == LANL and row.get("verdict") == "malicious" and row["alert"]["source"] == "auth":
            meta.setdefault(
                "auth_entities_raw",
                {
                    "user": f"synth-train-user-{i}",
                    "src_computer": f"synth-train-src-{i}",
                    "dst_computer": f"synth-train-dst-{i}",
                },
            )
            row["alert"]["fields"] = _counts(0)
    seen = set()
    val_rows = []
    for spec in specs:
        if spec["kind"] != "repeated":
            continue
        identity = (spec["user"], spec["src"], spec["dst"], spec["pool"])
        if identity in seen:
            continue
        seen.add(identity)
        made = _prepared(
            f"ref-{spec['pool']}-{spec['user']}",
            split=spec["pool"],
            user=spec["user"],
            src=spec["src"],
            dst=spec["dst"],
            count=0,
        )
        if spec["pool"] == "val":
            val_rows.append(made)
        else:
            train.append(made)
    _write(fx["train"], train)
    val_path = _write(fx["tmp"] / "val.jsonl", val_rows)
    return {"pred": pred_path, "val": val_path, "by_id": by_id}


def _score(fx, pred, val, **kwargs):
    kwargs.setdefault("n_boot", 20)
    return run_v3f(pred, keys_path=fx["keys"], train_path=fx["train"], val_path=val, heldout_def=fx["heldout"], **kwargs)


def _rule(out, name):
    return out["novel_tuple_gate"]["gate"][name]


# ---------------------------------------------------------------- Wilson bounds


def test_wilson_bounds_match_known_values():
    assert wilson_interval(1, 248) == (0.0007, 0.0225)
    lower, upper = wilson_interval(0, 248)
    assert json.dumps(lower) == "0.0"
    assert upper == 0.0153
    assert wilson_interval(0, 0) == (None, None)
    assert (lower or 0) <= NOVEL_TUPLE_F
    assert wilson_interval(1, 248)[0] < NOVEL_TUPLE_F


def test_hits_needed_for_the_v4_novel_tuple_count():
    # n = 248 is the current v4 novel_tuple count. 62 is the first caught count whose rounded lower bound exceeds 0.20.
    assert hits_needed_for_lb_gt_f(248, NOVEL_TUPLE_F) == 62
    assert wilson_interval(61, 248)[0] <= NOVEL_TUPLE_F
    assert wilson_interval(62, 248)[0] > NOVEL_TUPLE_F
    assert hits_needed_for_lb_gt_f(0, NOVEL_TUPLE_F) is None
    assert hits_needed_for_lb_gt_f(1, NOVEL_TUPLE_F) == 1


def test_decided_thresholds_are_recorded_and_not_proposed():
    assert NOVEL_TUPLE_F == 0.20
    assert NOVEL_TUPLE_G == 0.15
    assert NOVEL_TUPLE_DECISION == "project owner, 13 Dec 2026 23:27 UK"
    source = Path(novel_tuple.__file__).read_text(encoding="utf-8")
    scoring = (EVAL / "docs" / "v3f_scoring.md").read_text(encoding="utf-8")
    conventions = (REPO / "docs" / "leakage-gate-and-eval-conventions.md").read_text(encoding="utf-8")
    assert "PROPOSED" not in source
    assert "PROPOSED" not in scoring
    assert NOVEL_TUPLE_DECISION in scoring
    assert NOVEL_TUPLE_DECISION in conventions
    assert "0.20" in scoring and "0.15" in scoring
    assert "Finnian" not in source and "Finnian" not in scoring


# ---------------------------------------------------------------- rule cases


def _reference_and_tests(specs, *, extra_train=()):
    train = list(extra_train)
    val = []
    scored = []
    keys = []
    for i, spec in enumerate(specs):
        rid = f"row-{i}"
        scored.append(_scored(rid, label="malicious" if spec["caught"] else "benign"))
        keys.append(
            _prepared(
                rid,
                split="test",
                user=spec["user"],
                src=spec["src"],
                dst=spec["dst"],
                count=spec["count"],
                redteam=f"synth-redteam-{i}",
            )
        )
        if spec["kind"] != "repeated":
            continue
        made = _prepared(
            f"ref-{spec['pool']}-{i}",
            split=spec["pool"],
            user=spec["user"],
            src=spec["src"],
            dst=spec["dst"],
            count=0,
        )
        if spec["pool"] == "val":
            val.append(made)
        else:
            train.append(made)
    if len(train) < 2:
        train.append(_prepared("anchor-a", split="train", user="synth-anchor-a", src="synth-src-a", dst="synth-dst-a", count=0))
        train.append(_prepared("anchor-b", split="train", user="synth-anchor-b", src="synth-src-b", dst="synth-dst-b", count=0))
    return scored, keys, train, val


def test_pass_when_both_rules_clear_the_decided_thresholds():
    scored, keys, train, val = _reference_and_tests(_pass_specs())
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["status"] == "PASS"
    assert out["affects_verdict"] is False
    assert out["F"] == NOVEL_TUPLE_F and out["G"] == NOVEL_TUPLE_G
    assert out["custom_thresholds"] is False
    assert out["subsets"]["novel_tuple"]["n"] == 4
    assert out["subsets"]["novel_tuple"]["caught"] == 4
    assert out["subsets"]["repeated_tuple"]["n"] == 4
    assert out["gate"]["novel_tuple"]["status"] == "PASS"
    assert out["gate"]["far_nn"]["status"] == "PASS"
    assert out["novel_tuple_recall"] == 1.0
    assert "synth-user" not in json.dumps(out)


def test_bound_fail_does_not_require_a_gap_breach():
    scored, keys, train, val = _reference_and_tests(_bound_fail_specs())
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    rule = out["gate"]["novel_tuple"]
    assert out["status"] == "FAIL"
    assert out["affects_verdict"] is True
    assert rule["status"] == "FAIL"
    assert rule["lower_bound"] <= NOVEL_TUPLE_F
    assert rule["gap"] <= NOVEL_TUPLE_G
    assert out["gate"]["far_nn"]["status"] == "PASS"
    assert out["subsets"]["novel_tuple"] == {
        "n": 4,
        "caught": 1,
        "recall": 0.25,
        "wilson95": list(wilson_interval(1, 4)),
    }


def test_gap_fail_when_the_bound_still_clears_f():
    scored, keys, train, val = _reference_and_tests(_gap_fail_specs())
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    rule = out["gate"]["novel_tuple"]
    assert out["status"] == "FAIL"
    assert rule["status"] == "FAIL"
    assert rule["lower_bound"] > NOVEL_TUPLE_F
    assert rule["gap"] > NOVEL_TUPLE_G
    assert out["gate"]["far_nn"]["status"] == "PASS"


def test_far_near_rule_fails_while_novel_tuple_passes():
    scored, keys, train, val = _reference_and_tests(_far_fail_specs())
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["gate"]["novel_tuple"]["status"] == "PASS"
    assert out["gate"]["far_nn"]["status"] == "FAIL"
    assert out["status"] == "FAIL"
    assert out["affects_verdict"] is True
    assert out["subsets"]["far_nn"]["caught"] == 0
    assert out["subsets"]["near_nn"]["n"] == 4


def test_empty_subsets_are_not_evaluable_and_not_a_pass():
    scored, keys, train, val = _reference_and_tests(_empty_novel_specs())
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["status"] == "NOT EVALUABLE"
    assert out["affects_verdict"] is True
    assert out["gate"]["novel_tuple"]["status"] == "NOT EVALUABLE"
    assert out["gate"]["novel_tuple"]["why"] == "novel_tuple empty"
    assert out["subsets"]["novel_tuple"]["n"] == 0
    assert out["hits_needed_for_lb_gt_F"]["novel_tuple"] is None

    all_novel = [_spec(i, "novel", count=100 if i < 4 else 0, caught=True) for i in range(8)]
    scored, keys, train, val = _reference_and_tests(all_novel)
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["gate"]["novel_tuple"]["why"] == "repeated_tuple empty"
    assert out["status"] == "NOT EVALUABLE"
    assert out["gate"]["far_nn"]["status"] == "PASS"
    assert out["affects_verdict"] is True


def test_gap_equal_to_g_passes_and_a_tighter_g_fails():
    specs = [_spec(i, "novel", count=100, caught=i < 17) for i in range(20)]
    specs += [_spec(i, "repeated", count=0, caught=True, pool="val" if i == 0 else "train") for i in range(20)]
    scored, keys, train, val = _reference_and_tests(specs)
    passed = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val, f=0.20, g=0.15)
    failed = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val, f=0.20, g=0.14)
    assert passed["gate"]["novel_tuple"]["gap"] == 0.15
    assert passed["status"] == "PASS"
    assert passed["custom_thresholds"] is False
    assert failed["status"] == "FAIL"
    assert failed["custom_thresholds"] is True
    assert failed["thresholds"]["default_G"] == 0.15
    high_floor = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val, f=0.99, g=0.15)
    assert high_floor["status"] == "FAIL"
    assert high_floor["gate"]["novel_tuple"]["lower_bound"] < 0.99


def test_membership_ignores_benign_endpoint_and_sim_tuples():
    benign = _prepared(
        "benign-row",
        split="train",
        user="synth-user-benign",
        src="synth-src-benign",
        dst="synth-dst-benign",
        count=0,
        verdict="benign",
    )
    endpoint = _prepared(
        "endpoint-row",
        split="train",
        user="synth-user-endpoint",
        src="synth-src-endpoint",
        dst="synth-dst-endpoint",
        count=0,
        record="endpoint",
    )
    simulated = _prepared(
        "sim-row",
        split="sim",
        user="synth-user-sim",
        src="synth-src-sim",
        dst="synth-dst-sim",
        count=0,
        source="triton-lanl-sim",
    )
    simulated["split"] = "train"
    simulated["meta"]["split"] = "train"
    specs = [
        _spec(0, "novel", count=100, caught=True),  # placeholder, replaced below
        _spec(1, "repeated", count=0, caught=True, pool="val"),
    ]
    specs[0] = {
        "user": "synth-user-sim",
        "src": "synth-src-sim",
        "dst": "synth-dst-sim",
        "kind": "novel",
        "count": 100,
        "caught": True,
        "pool": "train",
    }
    scored, keys, train, val = _reference_and_tests(specs, extra_train=(benign, endpoint, simulated))
    # A test row that only matches the benign tuple must stay novel. Append it.
    keys.append(
        _prepared(
            "row-benign-match",
            split="test",
            user="synth-user-benign",
            src="synth-src-benign",
            dst="synth-dst-benign",
            count=100,
            redteam="synth-redteam-benign",
        )
    )
    scored.append(_scored("row-benign-match", label="malicious", redteam="synth-redteam-benign"))
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    # The simulated tuple and the benign-only tuple stay novel. The validation tuple is repeated.
    assert out["subsets"]["novel_tuple"]["n"] == 2
    assert out["subsets"]["repeated_tuple"]["n"] == 1
    assert out["subsets"]["novel_user"]["n"] == 2
    assert out["train_val_lanl_positives"] == 1


def test_suspicious_is_not_caught():
    specs = _pass_specs()
    scored, keys, train, val = _reference_and_tests(specs)
    scored[0]["label"] = "suspicious"
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["subsets"]["novel_tuple"]["caught"] == 3
    assert out["caught_when"] == "pred.verdict == malicious"


def test_one_train_positive_does_not_warn_on_nearest_neighbour():
    """A single train positive has no finite neighbour distance. Do not call percentile on inf."""
    specs = [
        _spec(0, "novel", count=100, caught=True),
        _spec(1, "repeated", count=0, caught=True, pool="train"),
    ]
    scored, keys, train, val = _reference_and_tests(specs)
    train = [row for row in train if row["id"].startswith("ref-")]
    assert len(train) == 1
    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["gate"]["far_nn"]["status"] == "NOT EVALUABLE"
    assert out["gate"]["far_nn"]["why"] == "nearest-neighbour threshold is not finite"
    assert out["nn_threshold_p5"] is None
    assert out["status"] == "NOT EVALUABLE"
    assert out["affects_verdict"] is True


def test_missing_data_is_not_evaluable_and_does_not_crash():
    scored = [_scored("row-0")]
    keys = [_prepared("row-0", split="test", user="synth-user-0", src="synth-src-0", dst="synth-dst-0", count=0, redteam="k")]
    train = [_prepared("t", split="train", user="synth-user-0", src="synth-src-0", dst="synth-dst-0", count=0)]
    assert evaluate_novel_tuple_gate(scored, key_rows=None, train_rows=train, val_rows=[])["status"] == "NOT EVALUABLE"
    assert evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=None, val_rows=[])["why"].startswith("prepared test")
    assert evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=None)["affects_verdict"] is True
    bare = [_prepared("row-0", split="test", user="synth-user-0", src="synth-src-0", dst="synth-dst-0", count=0, redteam="k")]
    del bare[0]["meta"]["auth_entities_raw"]
    missing = evaluate_novel_tuple_gate(scored, key_rows=bare, train_rows=train, val_rows=[])
    assert missing["status"] == "NOT EVALUABLE"
    assert missing["affects_verdict"] is True
    assert "auth_entities_raw" in missing["why"]
    no_slice = evaluate_novel_tuple_gate(
        [_scored("row-0", source="cic-synthetic")],
        key_rows=keys,
        train_rows=train,
        val_rows=[],
    )
    assert no_slice["lanl_slice"] is False
    assert no_slice["status"] == "NOT EVALUABLE"
    assert no_slice["affects_verdict"] is False


def test_novel_user_is_reported_and_is_not_the_gate():
    known = _prepared("known", split="train", user="synth-user-known", src="synth-src-known", dst="synth-dst-known", count=0)
    specs = [
        {
            "user": "synth-user-new",
            "src": "synth-src-new",
            "dst": "synth-dst-new",
            "kind": "novel",
            "count": 100,
            "caught": True,
            "pool": "train",
        }
    ]
    for i in range(3):
        specs.append(
            {
                "user": "synth-user-known",
                "src": f"synth-src-other-{i}",
                "dst": f"synth-dst-other-{i}",
                "kind": "novel",
                "count": 0,
                "caught": False,
                "pool": "train",
            }
        )
    specs += [_spec(i, "repeated", count=0, caught=True, pool="val") for i in range(2)]
    scored, keys, train, val = _reference_and_tests(specs, extra_train=(known,))
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["subsets"]["novel_user"]["recall"] == 1.0
    assert out["subsets"]["novel_tuple"]["recall"] == 0.25
    assert out["gate"]["novel_tuple"]["status"] == "FAIL"
    assert out["reported_not_gated"] == ["novel_user", "novel_src_host"]
    assert "novel_user" not in out["gate"]


# ---------------------------------------------------------------- scorer integration


def test_missing_val_on_a_lanl_run_is_not_evaluable(fx):
    res = run_v3f(fx["pred"], keys_path=fx["keys"], train_path=fx["train"], heldout_def=fx["heldout"], n_boot=20)
    gate = res["novel_tuple_gate"]
    assert gate["status"] == "NOT EVALUABLE"
    assert gate["affects_verdict"] is True
    assert gate["lanl_slice"] is True
    assert res["verdict"] == "NOT EVALUABLE"
    assert res["headline"]["id"] == "novel_tuple_recall"
    assert res["headline"]["value"] is None
    assert next(check["status"] for check in res["checks"] if check["id"] == "NT") == "NOT EVALUABLE"
    assert next(check["status"] for check in res["checks"] if check["id"] == "H1") == "PASS"
    text = format_report(res)
    assert text.index("HEADLINE") < text.index("overall LANL red-team recall")
    assert "novel-tuple recall" in text.split("overall LANL red-team recall", 1)[0]
    assert "NOT EVALUABLE" in text
    summary = build_summary(res, created_at="2026-12-13T23:27:00Z")
    block = summary["v3f"]["novel_tuple_gate"]
    assert block["hits_needed_for_lb_gt_F"] == {}
    assert block["decision"] == NOVEL_TUPLE_DECISION
    schema = json.loads((EVAL / "schemas" / "eval_summary.v1_2.schema.json").read_text(encoding="utf-8"))
    assert not list(jsonschema.Draft202012Validator(schema).iter_errors(summary))


def test_gate_fail_fails_the_verdict_without_changing_integrity_checks(fx):
    armed = _arm(fx, _bound_fail_specs())
    res = _score(fx, armed["pred"], armed["val"])
    assert res["verdict"] == "FAIL"
    assert _rule(res, "novel_tuple")["status"] == "FAIL"
    assert next(check["status"] for check in res["checks"] if check["id"] == "NT") == "FAIL"
    assert next(check["status"] for check in res["checks"] if check["id"] == "H1") == "PASS"
    assert next(check["status"] for check in res["checks"] if check["id"] == "H3") == "PASS"
    assert all(check["id"] != "R1" for check in res["checks"])
    summary = build_summary(res, created_at="2026-12-13T23:30:00Z")
    block = summary["v3f"]["novel_tuple_gate"]
    for name, subset in block["subsets"].items():
        assert set(subset) == {"n", "caught", "recall", "wilson95"}
        assert name in block["hits_needed_for_lb_gt_F"]
    blob = json.dumps(summary)
    assert "synth-user" not in blob and "synth-src" not in blob and str(fx["tmp"]) not in blob
    schema = json.loads((EVAL / "schemas" / "eval_summary.v1_2.schema.json").read_text(encoding="utf-8"))
    assert not list(jsonschema.Draft202012Validator(schema).iter_errors(summary))


def test_empty_novel_subset_does_not_pass_or_fail_the_run(fx):
    armed = _arm(fx, _empty_novel_specs())
    res = _score(fx, armed["pred"], armed["val"])
    assert res["novel_tuple_gate"]["status"] == "NOT EVALUABLE"
    assert res["novel_tuple_gate"]["affects_verdict"] is True
    assert res["verdict"] == "NOT EVALUABLE"
    assert res["headline"]["id"] == "novel_tuple_recall"
    assert res["redteam_recall"]["id"] == "lanl_redteam_recall_test_auth"


def test_regression_still_fails_when_the_novel_tuple_gate_passes(fx):
    armed = _arm(fx, _pass_specs())
    baseline = fx["tmp"] / "baseline.jsonl"
    baseline.write_text(armed["pred"].read_text(encoding="utf-8"), encoding="utf-8")
    repeated = next(rid for rid, spec in armed["by_id"].items() if spec["kind"] == "repeated")
    candidate = _rows(armed["pred"])
    for pred in candidate:
        if pred["id"] == repeated:
            pred["pred"]["verdict"] = "benign"
    cand_path = _write(fx["tmp"] / "candidate.jsonl", candidate)
    res = _score(fx, cand_path, armed["val"], baseline_path=baseline)
    assert res["novel_tuple_gate"]["status"] == "PASS"
    assert next(check["status"] for check in res["checks"] if check["id"] == "NT") == "PASS"
    assert next(check["status"] for check in res["checks"] if check["id"] == "R1") == "FAIL"
    assert res["regression"]["regressed"] is True
    assert res["verdict"] == "FAIL"
    text = format_report(res)
    assert text.index("HEADLINE  novel-tuple recall:") < text.index("overall LANL red-team recall")


def test_cli_threshold_override(fx, capsys):
    armed = _arm(fx, _pass_specs())
    base = [
        "v3f-score",
        "--pred",
        str(armed["pred"]),
        "--keys",
        str(fx["keys"]),
        "--train",
        str(fx["train"]),
        "--val",
        str(armed["val"]),
        "--heldout-def",
        str(fx["heldout"]),
        "--n-boot",
        "10",
        "--json",
    ]
    assert cli_main(base) == 0
    passed = json.loads(capsys.readouterr().out)
    gate = passed["v3f"]["novel_tuple_gate"]
    assert gate["status"] == "PASS"
    assert gate["F"] == NOVEL_TUPLE_F and gate["G"] == NOVEL_TUPLE_G
    assert gate["custom_thresholds"] is False
    assert passed["v3f"]["headline"]["id"] == "novel_tuple_recall"
    assert passed["v3f"]["headline"]["value"] == 1.0
    assert passed["v3f"]["redteam_recall"]["id"] == "lanl_redteam_recall_test_auth"
    assert cli_main(base + ["--novel-f", "0.99"]) == 1
    overridden = json.loads(capsys.readouterr().out)
    assert overridden["v3f"]["verdict"] == "FAIL"
    assert overridden["v3f"]["novel_tuple_gate"]["status"] == "FAIL"
    assert overridden["v3f"]["novel_tuple_gate"]["F"] == 0.99
    assert overridden["v3f"]["novel_tuple_gate"]["custom_thresholds"] is True
    assert cli_main(base + ["--novel-g", "-0.01"]) == 1
    gap_override = json.loads(capsys.readouterr().out)
    assert gap_override["v3f"]["novel_tuple_gate"]["status"] == "FAIL"
    assert gap_override["v3f"]["novel_tuple_gate"]["G"] == -0.01


def _cohort(caught_novel: int, n_novel: int, n_repeated: int):
    specs = [_spec(i, "novel", count=100, caught=i < caught_novel) for i in range(n_novel)]
    specs += [_spec(i, "repeated", count=0, caught=False, pool="train" if i % 2 == 0 else "val") for i in range(n_repeated)]
    scored, keys, train, val = _reference_and_tests(specs)
    return evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)


def test_end_to_end_counts_around_248():
    # 62/248 is the first count whose rounded lower bound exceeds F. Repeated rows are misses, so the gap does not fail.
    for caught, expect in ((61, "FAIL"), (62, "PASS"), (63, "PASS")):
        out = _cohort(caught, 248, 8)
        assert out["subsets"]["novel_tuple"]["n"] == 248
        assert out["subsets"]["novel_tuple"]["caught"] == caught
        assert out["gate"]["novel_tuple"]["status"] == expect
        assert out["gate"]["far_nn"]["status"] == expect
        assert out["status"] == expect
        assert out["train_val_lanl_positives"] >= 1


def test_lower_bound_exactly_equal_to_f_fails():
    # 14/44 rounds to a lower bound of 0.2000, which is not greater than F.
    out = _cohort(14, 44, 8)
    rule = out["gate"]["novel_tuple"]
    assert rule["lower_bound"] == 0.20
    assert rule["status"] == "FAIL"
    assert out["status"] == "FAIL"
    scored, keys, train, val = _reference_and_tests(
        [_spec(i, "novel", count=100, caught=i < 14) for i in range(44)]
        + [_spec(i, "repeated", count=0, caught=False, pool="train") for i in range(4)]
    )
    cleared = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val, f=0.1999, g=0.15)
    assert cleared["gate"]["novel_tuple"]["lower_bound"] == 0.20
    assert cleared["gate"]["novel_tuple"]["status"] == "PASS"
    assert cleared["status"] == "PASS"


def test_gap_just_above_g_fails_on_the_raw_difference():
    # 44/67 - 76/150 = 0.15005. Rounded recalls differ by 0.1500, which must not pass G=0.15.
    specs = [_spec(i, "novel", count=100, caught=i < 76) for i in range(150)]
    specs += [_spec(i, "repeated", count=0, caught=i < 44, pool="train" if i % 2 == 0 else "val") for i in range(67)]
    scored, keys, train, val = _reference_and_tests(specs)
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    rule = out["gate"]["novel_tuple"]
    assert rule["gap"] == 0.15
    assert rule["gap_raw"] > 0.15
    assert rule["gap_raw"] == pytest.approx(44 / 67 - 76 / 150)
    assert rule["lower_bound"] > NOVEL_TUPLE_F
    assert rule["status"] == "FAIL"
    assert out["status"] == "FAIL"


def test_missing_split_overlap_and_duplicate_ids_are_not_evaluable():
    scored, keys, train, val = _reference_and_tests(_pass_specs())
    train[0].pop("split")
    train[0]["meta"].pop("split")
    missing = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert missing["status"] == "NOT EVALUABLE"
    assert missing["why"] == "a train, val, or test row has no split"
    assert missing["affects_verdict"] is True

    scored, keys, train, val = _reference_and_tests(_pass_specs())
    train[0]["id"] = scored[0]["id"]
    train[0]["alert"]["id"] = scored[0]["id"]
    overlap = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert overlap["status"] == "NOT EVALUABLE"
    assert overlap["why"] == "train or val rows overlap the test set"

    scored, keys, train, val = _reference_and_tests(_pass_specs())
    scored.append(dict(scored[0]))
    dup = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert dup["status"] == "NOT EVALUABLE"
    assert dup["why"] == "duplicate scored ids"
    assert dup["affects_verdict"] is True


def test_duplicate_training_positives_keep_exact_matches_near():
    """Identical count vectors are distance 0, so the 5th-percentile cutoff is 0 and those rows are near."""
    train = [
        _prepared(
            f"dup-{i}",
            split="train",
            user=f"synth-user-dup-{i}",
            src=f"synth-src-dup-{i}",
            dst=f"synth-dst-dup-{i}",
            count=3,
        )
        for i in range(30)
    ]
    train.append(_prepared("odd", split="train", user="synth-user-odd", src="synth-src-odd", dst="synth-dst-odd", count=0))
    keys = []
    scored = []
    for i, count in enumerate((3, 3, 100, 100)):
        rid = f"row-{i}"
        keys.append(
            _prepared(
                rid,
                split="test",
                user=f"synth-user-q{i}",
                src=f"synth-src-q{i}",
                dst=f"synth-dst-q{i}",
                count=count,
                redteam=f"synth-redteam-{i}",
            )
        )
        scored.append(_scored(rid, label="malicious", redteam=f"synth-redteam-{i}"))
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=[])
    assert out["nn_threshold_p5"] == 0.0
    assert out["subsets"]["near_nn"]["n"] == 2
    assert out["subsets"]["far_nn"]["n"] == 2
    assert out["gate"]["far_nn"]["status"] == "PASS"


def test_unexpected_split_label_is_not_evaluable():
    scored, keys, train, val = _reference_and_tests(_pass_specs())
    train[0]["split"] = "holdout"
    train[0]["meta"]["split"] = "holdout"
    out = evaluate_novel_tuple_gate(scored, key_rows=keys, train_rows=train, val_rows=val)
    assert out["status"] == "NOT EVALUABLE"
    assert out["why"] == "a train or val row has a split other than its file"
    assert out["affects_verdict"] is True


def test_scoring_still_rejects_a_bad_val_file(fx):
    bad = fx["tmp"] / "val.jsonl"
    bad.write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(V3fInputError, match="not valid JSON"):
        _score(fx, fx["pred"], bad)
