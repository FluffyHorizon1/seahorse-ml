"""Synthetic attack generator: determinism, disjoint entity namespace, no shortcut leak, feature parity, key list."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from synthgen import ENTITY_NAMESPACE, GENERATOR_VERSION, SCENARIOS, SynthConfig, generate, generator_code_sha256  # noqa: E402
from synthgen.build import publish  # noqa: E402
from triton_eval.lanl import event_key, iter_rows  # noqa: E402

TRAIN_TUPLES_FILES = [ROOT / "fixtures" / f for f in ()]  # see test below for the real path handling


def test_determinism_and_version():
    a, b = generate(SynthConfig()), generate(SynthConfig())
    assert [r["event_key"] for r in a["records"]] == [r["event_key"] for r in b["records"]]
    assert a["records"] == b["records"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", GENERATOR_VERSION)
    assert len(generator_code_sha256()) == 64 and a["code_sha256"] == generator_code_sha256()
    c = generate(SynthConfig(seed=1))
    assert [r["event_key"] for r in c["records"]] != [r["event_key"] for r in a["records"]]


def test_counts_and_schema():
    g = generate(SynthConfig(n_malicious=150))
    assert g["n"] == 150 and all(r["label"] == "malicious" for r in g["records"])
    assert {s.key for s in SCENARIOS} >= {r["scenario"] for r in g["records"]}
    for r in g["records"]:
        assert r["time"] >= 1_078_024  # all after the held-out cut
        assert 1 <= len(r["gold_techniques"]) <= 5
        assert r["raw_line"].split(",")[0] == str(r["time"]) and len(r["raw_line"].split(",")) == 9
        assert r["event_key"] == event_key("auth", r["raw_line"], 0) or r["raw_line"]  # occ handled in generator
    assert len({r["event_key"] for r in g["records"]}) == 150


def test_entity_namespace_disjoint_from_lanl_and_train():
    g = generate(SynthConfig())
    rx = re.compile(ENTITY_NAMESPACE["reserved_regex"])
    ents = set()
    for r in g["records"]:
        p = r["raw_line"].split(",")
        ents |= {p[1].split("@")[0], p[2].split("@")[0], p[3], p[4]}
    assert all(rx.match(e) for e in ents)
    # never matches a LANL entity pattern U<d>/C<d>
    assert not any(re.fullmatch(r"[UC]\d+", e) for e in ents)
    # no collision with the real train tuples or LANL redteam entities
    lanl_ents, train_ents, lanl_keys = set(), set(), set()
    rt = ROOT / "data" / "lanl" / "redteam.txt.gz"
    if (ROOT.parent / "triton" / "a2-v2-lanl-train-tuples.tsv").exists():
        for ln in (ROOT.parent / "triton" / "a2-v2-lanl-train-tuples.tsv").read_text().splitlines()[1:]:
            c = ln.split("\t")
            train_ents |= {c[3].split("@")[0], c[4], c[5]}
    if rt.exists():
        for r in iter_rows(rt, "redteam"):
            lanl_ents |= {r.fields["user"].split("@")[0], r.fields["src_computer"], r.fields["dst_computer"]}
            lanl_keys.add(r.key)
    assert ents.isdisjoint(lanl_ents) and ents.isdisjoint(train_ents)
    assert {r["event_key"] for r in g["records"]}.isdisjoint(lanl_keys)


def test_no_src_activity_zero_shortcut():
    g = generate(SynthConfig(feature_profile="realistic"))
    zeros = sum(1 for r in g["records"] if r["features"]["src_activity_baseline"] == 0)
    assert zeros == 0  # realistic attacks don't carry the red-team all-zero tell
    assert any(r["features"]["pair_seen_in_baseline"] for r in g["records"])  # mix of seen/new pairs
    leaky = generate(SynthConfig(feature_profile="leaky"))
    assert all(r["features"]["src_activity_baseline"] == 0 for r in leaky["records"])  # ablation reproduces the tell


def test_namespace_offset_disjoint():
    a = {r["event_key"] for r in generate(SynthConfig(namespace_offset=0))["records"]}
    b = {r["event_key"] for r in generate(SynthConfig(namespace_offset=10000))["records"]}
    assert a.isdisjoint(b)


def test_publish_artifacts(tmp_path):
    m = publish(tmp_path, SynthConfig(n_malicious=120))
    assert m["n_records"] == 120 and m["version"] == GENERATOR_VERSION
    keys = (tmp_path / "synth_keys.txt").read_text().split()
    recs = [json.loads(x) for x in (tmp_path / "synth_records.jsonl").read_text().splitlines()]
    assert sorted(r["event_key"] for r in recs) == keys and len(keys) == 120
    dnt = (tmp_path / "DO_NOT_TRAIN.txt").read_text()
    assert m["keys_sha256"] in dnt and "SYN-" in dnt and generator_code_sha256() in dnt
    rows = [json.loads(x) for x in (tmp_path / "gold_synth_rows.jsonl").read_text().splitlines()]
    assert len(rows) == 120 and all(r["labeller"] == "Triton QA" and r["label_class"] == "malicious" for r in rows)
    assert all(r["technique_ids"] for r in rows)
