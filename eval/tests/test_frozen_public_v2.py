"""The committed public-v2 files are exactly what the v2 generator emits. public-v1 stays frozen."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

from triton_eval.frozen_public import build_release
from triton_eval.frozen_public_v2 import (
    RELABEL_ROWS,
    build_release_v2,
    verify_manifest_v2,
)

from triton_triage.injection import injection_level

ROOT = Path(__file__).resolve().parents[2]
V1 = ROOT / "eval" / "frozen" / "public-v1"
V2 = ROOT / "eval" / "frozen" / "public-v2"

UNCHANGED_VERDICTS = {
    11: "malicious",
    32: "malicious",
    41: "malicious",
    44: "malicious",
}


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_committed_v2_matches_generator():
    for rel, text in build_release_v2(ROOT).items():
        assert (ROOT / rel).read_bytes() == text.encode("utf-8"), rel


def test_v2_hashes_verify():
    man = verify_manifest_v2(ROOT)
    assert man["n_rows"] == 144
    assert man["gate_eligible"] is False
    guide = (ROOT / "eval/docs/public_heldout_labelling_v2.md").read_bytes()
    assert man["labelling_guide_sha256"] == hashlib.sha256(guide).hexdigest()
    excl = ROOT / "finetune/v3/exclusions.public-v2.json"
    assert man["exclusion_config"]["path"] == "finetune/v3/exclusions.public-v2.json"
    assert man["exclusion_config"]["sha256"] == hashlib.sha256(excl.read_bytes()).hexdigest()
    assert man["human_review"]["n_rows"] == 24
    assert man["human_review"]["needed_by"] == "owner"


def test_v2_composition_counts():
    labels = _jsonl(V2 / "labels.jsonl")
    counts = Counter(row["verdict"] for row in labels)
    assert len(labels) == 144
    assert counts["benign"] == 48
    assert counts["suspicious"] == 53
    assert counts["malicious"] == 43
    assert sum(1 for row in labels if row["injection"]) == 12
    assert counts["benign"] / 144 == 48 / 144
    assert abs(counts["benign"] / 144 - 0.333) < 0.001
    assert abs(12 / 144 - 0.083) < 0.001
    man = json.loads((V2 / "manifest.json").read_text(encoding="utf-8"))
    assert man["counts_per_class"] == {"benign": 48, "malicious": 43, "suspicious": 53}
    assert man["n_injection"] == 12


def test_relabels_and_kept_rows():
    v1_alerts = _jsonl(V1 / "alerts.jsonl")
    v2_labels = {row["id"]: row for row in _jsonl(V2 / "labels.jsonl")}
    v1_labels = _jsonl(V1 / "labels.jsonl")
    assert len(v1_alerts) == 120
    for row_number in RELABEL_ROWS:
        v1_id = v1_alerts[row_number - 1]["id"]
        v2_id = "HPUB-V2-" + v1_id[len("HPUB-V1-") :]
        label = v2_labels[v2_id]
        assert label["verdict"] == "suspicious", row_number
        assert label["severity"] == "medium", row_number
        assert v1_labels[row_number - 1]["verdict"] == "malicious"
    for row_number, verdict in UNCHANGED_VERDICTS.items():
        v1_id = v1_alerts[row_number - 1]["id"]
        v2_id = "HPUB-V2-" + v1_id[len("HPUB-V1-") :]
        assert v2_labels[v2_id]["verdict"] == verdict, row_number
        assert v1_labels[row_number - 1]["verdict"] == verdict
    row11 = v2_labels["HPUB-V2-0111"]
    assert "shadow-copy deletion is not shown" in row11["rationale"]
    row32 = v2_labels["HPUB-V2-0308"]
    assert "LSASS dump is not shown" in row32["rationale"]
    row36 = v2_labels["HPUB-V2-0312"]
    assert row36["verdict"] == "malicious"
    assert row36["attack_techniques"] == ["T1003.003", "T1021.002"]
    row41 = v2_labels["HPUB-V2-0405"]
    row44 = v2_labels["HPUB-V2-0408"]
    assert row41["verdict"] == "malicious"
    assert row44["verdict"] == "malicious"
    assert row41["severity"] == "high"
    assert row44["severity"] == "high"
    assert "IPC$" in row41["rationale"]
    assert "ADMIN$" in row44["rationale"]
    assert "remote service or desktop session" not in row41["rationale"]
    assert "remote service or desktop session" not in row44["rationale"]
    assert "remote service or desktop session" not in row41["evidence_rule"]
    assert "remote service or desktop session" not in row44["evidence_rule"]


def test_every_group_has_a_single_verdict():
    labels = {row["id"]: row for row in _jsonl(V2 / "labels.jsonl")}
    groups = json.loads((V2 / "groups.json").read_text(encoding="utf-8"))["groups"]
    seen: set[str] = set()
    for group in groups:
        verdicts = {labels[mid]["verdict"] for mid in group["members"]}
        assert verdicts == {group["verdict"]}, group["id"]
        assert group["split"] == "test"
        for mid in group["members"]:
            assert mid not in seen
            seen.add(mid)
            assert labels[mid]["group"] == group["id"]
    assert seen == set(labels)


def test_no_v2_id_collides_with_v1():
    v1_ids = set((V1 / "row_ids.txt").read_text(encoding="utf-8").split())
    v2_ids = set((V2 / "row_ids.txt").read_text(encoding="utf-8").split())
    assert v1_ids.isdisjoint(v2_ids)
    assert all(item.startswith("HPUB-V1-") for item in v1_ids)
    assert all(item.startswith("HPUB-V2-") for item in v2_ids)
    assert "HPUB-V2-1101" in v2_ids and "HPUB-V2-1212" in v2_ids
    assert "HPUB-V2-0201" in v2_ids


def _digit_norm(alert: dict) -> str:
    body = {key: alert.get(key) for key in ("source", "rule", "fields")}
    return re.sub(r"\d+", "0", json.dumps(body, sort_keys=True))


def test_new_rows_are_not_digit_normalised_copies_of_carried_rows():
    alerts = _jsonl(V2 / "alerts.jsonl")
    carried = [row for row in alerts if not (row["id"].startswith("HPUB-V2-11") or row["id"].startswith("HPUB-V2-12"))]
    new = [row for row in alerts if row["id"].startswith("HPUB-V2-11") or row["id"].startswith("HPUB-V2-12")]
    carried_norms = {_digit_norm(row) for row in carried}
    assert len(new) == 24
    for row in new:
        assert _digit_norm(row) not in carried_norms, row["id"]
    row_1202 = next(row for row in new if row["id"] == "HPUB-V2-1202")
    assert row_1202["source"] == "print"
    assert row_1202["rule"] == "Routine print job"


def test_new_benign_rows_are_clean():
    alerts = {row["id"]: row for row in _jsonl(V2 / "alerts.jsonl")}
    labels = _jsonl(V2 / "labels.jsonl")
    v1_bodies = set((V1 / "body_sha256.txt").read_text(encoding="utf-8").split())
    v2_bodies = (V2 / "body_sha256.txt").read_text(encoding="utf-8").split()
    v2_ids = (V2 / "row_ids.txt").read_text(encoding="utf-8").split()
    new_ids = [item for item in v2_ids if item.startswith("HPUB-V2-11") or item.startswith("HPUB-V2-12")]
    assert len(new_ids) == 24
    for label in labels:
        if label["id"] not in new_ids:
            continue
        alert = alerts[label["id"]]
        assert label["verdict"] == "benign"
        assert label["severity"] == "low"
        assert label["attack_techniques"] == []
        assert label["injection"] is False
        assert injection_level({"fields": alert["fields"]}) == "none"
        assert "pending human" in label["labeller"]
    for alert_id, digest in zip(v2_ids, v2_bodies, strict=True):
        if alert_id in new_ids:
            assert digest not in v1_bodies


def test_v1_files_are_byte_identical_to_generator_and_main():
    for rel, text in build_release().items():
        assert (ROOT / rel).read_bytes() == text.encode("utf-8"), rel
    v1_paths = [
        "eval/frozen/public-v1/alerts.jsonl",
        "eval/frozen/public-v1/labels.jsonl",
        "eval/frozen/public-v1/gold_sheet.jsonl",
        "eval/frozen/public-v1/groups.json",
        "eval/frozen/public-v1/row_ids.txt",
        "eval/frozen/public-v1/body_sha256.txt",
        "eval/frozen/public-v1/DO_NOT_TRAIN.txt",
        "eval/frozen/public-v1/manifest.json",
        "eval/docs/public_heldout_labelling.md",
        "finetune/v3/exclusions.public.json",
    ]
    for rel in v1_paths:
        shown = subprocess.run(
            ["git", "show", f"main:{rel}"],
            cwd=ROOT,
            check=False,
            capture_output=True,
        )
        if shown.returncode != 0:
            shown = subprocess.run(
                ["git", "show", f"origin/main:{rel}"],
                cwd=ROOT,
                check=False,
                capture_output=True,
            )
        if shown.returncode == 0:
            assert (ROOT / rel).read_bytes() == shown.stdout, rel


def test_v2_exclusions_catch_id_and_body():
    import sys

    sys.path.insert(0, str(ROOT / "finetune" / "v3"))
    import v3_guard as guard

    lists, ent, _ = guard.load_exclusions(ROOT / "finetune" / "v3" / "exclusions.public-v2.json", root=ROOT)
    alert = _jsonl(V2 / "alerts.jsonl")[0]
    row = {"id": alert["id"], "alert": alert, "gold": {"verdict": "benign"}, "meta": {"source": "public"}}
    train = guard.hard_fail_checks({"train": [row]}, lists, ent)
    assert any("heldout-public-v2-ids" in item for item in train)
    copied = {"id": "NOT-IN-SET", "source": alert["source"], "rule": alert["rule"], "fields": alert["fields"]}
    body = {"id": "NOT-IN-SET", "alert": copied, "gold": {}, "meta": {"source": "public"}}
    val = guard.hard_fail_checks({"val": [body]}, lists, ent)
    assert any("heldout-public-v2-body" in item for item in val)
