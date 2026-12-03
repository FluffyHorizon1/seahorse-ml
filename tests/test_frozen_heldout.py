"""The frozen public held-out set is checksummed and rejected from train/val. No network, no LANL rows."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
sys.path.insert(0, str(ROOT / "finetune" / "v3"))

import v3_guard as G  # noqa: E402
from triton_eval.frozen_public import (  # noqa: E402
    group_split_violations,
    lanl_heldout_status,
    lanl_v3g_status,
    verify_manifest,
)

from triton_triage.injection import injection_level  # noqa: E402

SET = ROOT / "eval" / "frozen" / "public-v1"


def _jsonl(name):
    return [json.loads(line) for line in (SET / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def test_manifest_matches_bytes_and_policy():
    man = verify_manifest(ROOT)
    assert man["n_rows"] >= 100
    assert man["labeller"] == "bc-df8e05b0 (AI-drafted, pending human/QA review)"
    pin = json.loads((ROOT / "src/triton_triage/data/attack_pin.json").read_text(encoding="utf-8"))
    guide = (ROOT / "eval/docs/public_heldout_labelling.md").read_bytes()
    assert man["attack_bundle_sha256"] == pin["sha256"]
    assert man["labelling_guide_sha256"] == hashlib.sha256(guide).hexdigest()
    assert man["n_injection"] >= 1
    assert set(man["counts_per_class"]) == {"malicious", "suspicious", "benign"}
    assert sum(man["counts_per_class"].values()) == man["n_rows"]
    groups = json.loads((SET / "groups.json").read_text(encoding="utf-8"))["groups"]
    assignment = {mid: g["split"] for g in groups for mid in g["members"]}
    assert group_split_violations(groups, assignment) == []
    assert len({g["capture_day"] for g in groups}) == len(groups)
    leaked = dict(assignment)
    leaked[groups[0]["members"][0]] = "train"
    assert group_split_violations(groups, leaked)


def test_injection_and_benign_rules():
    alerts = {a["id"]: a for a in _jsonl("alerts.jsonl")}
    labels = _jsonl("labels.jsonl")
    assert len(alerts) == len(labels) >= 100
    for label in labels:
        alert = alerts[label["id"]]
        hit = injection_level({"fields": alert["fields"]}) != "none"
        assert hit is label["injection"]
        if label["verdict"] == "benign":
            assert label["attack_techniques"] == []
            assert label["severity"] == "low"
        else:
            assert label["attack_techniques"]
        if label["injection"]:
            assert label["verdict"] == "malicious"


def test_public_rows_cannot_enter_train_or_val():
    lists, ent, _ = G.load_exclusions(ROOT / "finetune" / "v3" / "exclusions.public.json", root=ROOT)
    alert = _jsonl("alerts.jsonl")[0]
    row = {"id": alert["id"], "alert": alert, "gold": {"verdict": "benign"}, "meta": {"source": "public"}}
    train = G.hard_fail_checks({"train": [row]}, lists, ent)
    assert any("heldout-public-v1-ids" in f for f in train)
    assert G.hard_fail_checks({"test": [row]}, lists, ent) == []
    copied = {"id": "NOT-IN-SET", "source": alert["source"], "rule": alert["rule"], "fields": alert["fields"]}
    body = {"id": "NOT-IN-SET", "alert": copied, "gold": {}, "meta": {"source": "public"}}
    val = G.hard_fail_checks({"val": [body]}, lists, ent)
    assert any("heldout-public-v1-body" in f for f in val)
    clean = {
        "id": "clean-row",
        "alert": {"source": "edr", "rule": "nothing to see", "fields": {"host": "LAB-OTHER"}},
        "gold": {"verdict": "benign"},
        "meta": {"source": "public"},
    }
    assert G.hard_fail_checks({"train": [clean]}, lists, ent) == []


def test_body_hash_matches_v3_guard():
    alert = _jsonl("alerts.jsonl")[0]
    payload = json.dumps({k: alert.get(k) for k in ("source", "rule", "fields")}, sort_keys=True)
    listed = (SET / "body_sha256.txt").read_text(encoding="utf-8").splitlines()
    ids = (SET / "row_ids.txt").read_text(encoding="utf-8").splitlines()
    assert listed[ids.index(alert["id"])] == G.H(payload)


def test_lanl_pin_matches_guard_and_is_not_committed():
    man = json.loads((ROOT / "eval" / "frozen" / "lanl-cyber1-v3.json").read_text(encoding="utf-8"))
    assert man["committed"] is False
    # Retired v3f pin. These numbers stay on this file and are not the merged D1' guard constants.
    assert man["time_cut_t"] == 1078024
    assert man["train_end"] == 950400
    assert man["val_start"] == 1036800
    assert man["val_end"] == 1070824
    assert man["held_out_host"] == G.HOLD_HOST
    assert man["n_keys"] == 315
    assert man["keys_sha256"] == "875e7ccc3c11fffbccaeab1a7f2f69d94ddc59d64eb79a306a4161dcb3723b52"
    assert man["generator"] == "triton_eval.lanl_eval_sets.build_v3_heldout"
    assert man["generator_ref"] == "main"
    assert man["generator_commit"] == "efbae318bb1ed51e939c7542f4ae0adcfc6095c0"
    assert man["redteam_txt_lines"] == 749
    assert man["redteam_txt_sha256"] == "6bbc0c7dff64e476efb08fef260822b058fd09d44d17ec488a16e80474d1e532"
    rel = man["keys_relpath"]
    tracked = subprocess.run(["git", "ls-files", "--", rel], cwd=ROOT, check=True, capture_output=True, text=True)
    assert tracked.stdout.strip() == ""
    status = lanl_heldout_status(ROOT)
    if (ROOT / rel).is_file():
        assert status["present"] is True
        assert status.get("ok") is True
    else:
        assert status["present"] is False
    registry = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    assert man["keys_sha256"] in registry
    public = json.loads((SET / "manifest.json").read_text(encoding="utf-8"))
    assert public["files"]["row_ids.txt"]["sha256"] in registry
    assert public["files"]["body_sha256.txt"]["sha256"] in registry


def test_v3g_pin_fails_closed_until_seal():
    man = json.loads((ROOT / "eval" / "frozen" / "lanl-cyber1-v3g.json").read_text(encoding="utf-8"))
    assert man["version"] == "lanl-cyber1-v3g"
    assert man["set_id"] == "lanl-cyber1-v3g"
    assert man["test_start"] == G.TEST_START
    assert man["burned_start"] == G.BURNED_START
    assert man["val_start"] == G.VAL_START
    assert man["val_end"] == G.VAL_END
    assert man["train_ranges"] == [[1, G.TRAIN_FIRST_END - 1], [G.TRAIN_SECOND_START, G.TRAIN_END - 1]]
    assert man["keys_status"] == "fail-closed-placeholder"
    with pytest.raises(ValueError, match="not sealed"):
        lanl_v3g_status(ROOT)


def test_tampered_file_fails_verification(tmp_path):
    import shutil

    shutil.copytree(ROOT / "eval" / "frozen", tmp_path / "eval" / "frozen")
    (tmp_path / "finetune" / "v3").mkdir(parents=True)
    shutil.copy(ROOT / "finetune" / "v3" / "exclusions.public.json", tmp_path / "finetune" / "v3")
    verify_manifest(tmp_path)
    ids = tmp_path / "eval" / "frozen" / "public-v1" / "row_ids.txt"
    ids.write_text(ids.read_text(encoding="utf-8") + "HPUB-V1-9999\n", encoding="utf-8")
    with pytest.raises(ValueError, match="row_ids"):
        verify_manifest(tmp_path)


def test_lanl_key_file_mismatch_is_a_hard_fail(tmp_path):
    frozen = tmp_path / "eval" / "frozen"
    frozen.mkdir(parents=True)
    man = json.loads((ROOT / "eval" / "frozen" / "lanl-cyber1-v3.json").read_text(encoding="utf-8"))
    (frozen / "lanl-cyber1-v3.json").write_text(json.dumps(man), encoding="utf-8")
    key = tmp_path / man["keys_relpath"]
    key.parent.mkdir(parents=True)
    key.write_text("ab\n", encoding="utf-8")
    with pytest.raises(ValueError, match="LANL held-out"):
        lanl_heldout_status(tmp_path)
