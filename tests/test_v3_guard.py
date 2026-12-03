"""CPU-only unit tests for the v3 leakage guard: no network, no GPU, no real data (synthetic fixtures in tmp_path)."""

import json
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "finetune" / "v3"))
import v3_guard as G  # noqa: E402


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def refuse(*a, **k):
        raise RuntimeError("network access is not allowed in unit tests")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def lanl_row(rid, t, src="C100", dst="C200", user="U1@DOM1", auth_key=None, red_key=None, extra=None):
    f = {"time": t, "src_user": user, "dst_user": user, "src_computer": src, "dst_computer": dst, "auth_type": "NTLM"}
    f.update(extra or {})
    return {
        "id": rid,
        "alert": {"source": "auth", "rule": "LANL authentication event", "fields": f},
        "gold": {"verdict": "benign"},
        "meta": {"source": "lanl-cyber1", "t": t, "auth_key": auth_key, "redteam_key": red_key},
    }


def other_row(rid, text):
    return {
        "id": rid,
        "alert": {"source": "process", "rule": "Atomic test", "fields": {"command_line": text}},
        "gold": {"verdict": "malicious"},
        "meta": {"source": "atomic"},
    }


@pytest.fixture
def registry(tmp_path):
    synth = [G.lanl_key("auth", f"1078100,SYN-U1@SYNDOM,x{i}", 0) for i in range(3)]
    held = [G.lanl_key("redteam", f"1078200,U9@DOM1,C17,C22409 #{i}", 0) for i in range(4)]
    (tmp_path / "synth_keys.txt").write_text("\n".join(synth) + "\n")
    (tmp_path / "heldout.txt").write_text("\n".join(held) + "\n")
    content = {"ids": ["MA-EVAL-0007"], "strings": ["invoke-zzqbeacon -c2 198.51.100.7"], "files_sha256": {}}
    (tmp_path / "content.json").write_text(json.dumps(content))

    def entry(name, fname, kind, n):
        return {"name": name, "kind": kind, "path": fname, "n_keys": n, "sha256": G.sha256_file(tmp_path / fname)}

    cfg = {
        "lists": [
            entry("synthgen", "synth_keys.txt", "lanl-cyber1-v1", 3),
            entry("heldout", "heldout.txt", "lanl-cyber1-v1", 4),
            entry("malware-eval", "content.json", "content-json", 2),
        ],
        "entity_regex": list(G.DEFAULT_ENTITY_RE),
    }
    (tmp_path / "exclusions.json").write_text(json.dumps(cfg))
    lists, ent, _ = G.load_exclusions(tmp_path / "exclusions.json", base_dir=tmp_path)
    return lists, ent, synth, held, tmp_path


@pytest.mark.parametrize(
    ("t", "label"),
    [
        (0, None),
        (1, "train"),
        (424799, "train"),
        (424800, None),
        (431999, None),
        (432000, "val"),
        (518399, "val"),
        (518400, None),
        (525599, None),
        (525600, "train"),
        (949999, "train"),
        (950399, "train"),
        (950400, None),
        (1036799, None),
        (1036800, "test"),
        (1078023, "test"),
        (1078024, "burned"),
    ],
)
def test_d1_edges(t, label):
    assert G.lanl_split(t, "C1", "C2") == label
    assert G.lanl_split(t, G.HOLD_HOST, "C2") is None
    assert G.lanl_split(t, "C1", G.HOLD_HOST) is None
    assert label != "train" or t in {1, 424799, 525600, 949999, 950399}


def test_held_host_as_destination_is_dropped_at_every_edge():
    """The held-out host is dropped when it is the destination, at each D1' edge."""
    edges = (
        0,
        1,
        424799,
        424800,
        431999,
        432000,
        518399,
        518400,
        525599,
        525600,
        949999,
        950399,
        950400,
        1036799,
        1036800,
        1078023,
        1078024,
    )
    for t in edges:
        assert G.lanl_split(t, "C1", G.HOLD_HOST) is None


def test_benign_feature_window_burns_only_benign_rows_in_the_block():
    """Benign features look forward 7200 s, so a benign row in the last 7200 s of the
    held-out block reaches t >= BURNED_START and is burned. A malicious row is one event
    and stays in the block.
    """
    start = G.BURNED_START - G.BENIGN_FEATURE_WINDOW_S
    assert G.BENIGN_TRAILING_WINDOW_S == G.BENIGN_FEATURE_WINDOW_S == 7200
    assert G.lanl_split(start - 1, "C1", "C2", benign=True) == "test"
    for t in (start, start + 100, G.BURNED_START - 1):
        assert G.lanl_split(t, "C1", "C2", benign=True) == "burned"
        assert G.lanl_split(t, "C1", "C2", benign=False) == "test"


def test_burned_is_not_test_and_windows_stay_apart():
    assert G.lanl_split(G.BURNED_START, "C1", "C2") == "burned"
    assert G.lanl_split(G.TEST_START, "C1", "C2") == "test"
    assert G.lanl_split(G.VAL_START, "C1", "C2") == "val"
    assert G.lanl_split(G.TRAIN_FIRST_END, "C1", "C2") is None
    assert G.lanl_split(G.VAL_END, "C1", "C2") is None
    assert G.BURNED_START == G.CUT
    edge = G.BURNED_START - G.BENIGN_TRAILING_WINDOW_S
    assert G.lanl_split(edge, "C1", "C2") == "test"
    assert G.lanl_split(edge, "C1", "C2", benign=True) == "burned"
    assert G.lanl_split(edge - 1, "C1", "C2", benign=True) == "test"
    assert G.lanl_split(G.TRAIN_END - 1, "C1", "C2", benign=True) == "train"
    assert G.lanl_split(G.VAL_END - 1, "C1", "C2", benign=True) == "val"


def test_lanl_key_scheme_is_stable():
    k = G.lanl_key("redteam", "151036,U748@DOM1,C17693,C305", 0)
    assert k == G.H("lanl-cyber1", "redteam", "151036,U748@DOM1,C17693,C305", 0)
    assert len(k) == 64 and k != G.lanl_key("redteam", "151036,U748@DOM1,C17693,C305", 1)


def test_clean_splits_pass(registry):
    lists, ent, *_ = registry
    rows = {
        "train": [lanl_row("a", 1000), other_row("b", "whoami /all")],
        "val": [lanl_row("c", G.VAL_START + 5)],
        "test": [lanl_row("d", G.TEST_START + 5)],
    }
    assert G.hard_fail_checks(rows, lists, ent) == []


@pytest.mark.parametrize("split", ["train", "val"])
def test_heldout_key_in_train_or_val_fails(registry, split):
    lists, ent, _, held, _ = registry
    t = 1000 if split == "train" else G.VAL_START + 1
    fails = G.hard_fail_checks({split: [lanl_row("x", t, red_key=held[2])]}, lists, ent)
    assert any("heldout" in f for f in fails)


def test_heldout_key_allowed_in_test(registry):
    lists, ent, _, held, _ = registry
    assert G.hard_fail_checks({"test": [lanl_row("x", G.TEST_START + 1, red_key=held[0])]}, lists, ent) == []


def test_synthgen_key_and_entity_fail(registry):
    lists, ent, synth, _, _ = registry
    fails = G.hard_fail_checks({"train": [lanl_row("x", 1000, auth_key=synth[0])]}, lists, ent)
    assert any("synthgen" in f for f in fails)
    for user in ("SYN-U12@DOM1", "U1@SYNDOM"):
        fails = G.hard_fail_checks({"train": [lanl_row("y", 1000, user=user)]}, lists, ent)
        assert any("synthgen entity" in f for f in fails), user
    fails = G.hard_fail_checks({"val": [lanl_row("z", G.VAL_START, src="SYN-C3")]}, lists, ent)
    assert any("synthgen entity" in f for f in fails)


def test_null_lanl_time_is_a_finding(registry):
    lists, ent, *_ = registry
    fails = G.hard_fail_checks({"train": [lanl_row("x", None)]}, lists, ent)
    assert any("t missing" in f for f in fails)
    assert G.lanl_split(None, "C1", "C2") is None
    assert G.lanl_split(None, G.HOLD_HOST, "C2") is None


def test_lanl_after_cut_in_train_fails(registry):
    lists, ent, *_ = registry
    fails = G.hard_fail_checks({"train": [lanl_row("x", G.CUT)]}, lists, ent)
    assert any("t>=cut" in f for f in fails)


@pytest.mark.parametrize("side", ["src", "dst"])
def test_heldout_host_in_train_fails(registry, side):
    lists, ent, *_ = registry
    kw = {side: G.HOLD_HOST}
    fails = G.hard_fail_checks({"train": [lanl_row("x", 500, **kw)]}, lists, ent)
    assert any("held-out host" in f for f in fails)


def test_buffer_window_rows_fail(registry):
    lists, ent, *_ = registry
    assert G.hard_fail_checks({"train": [lanl_row("x", G.TRAIN_END + 1)]}, lists, ent)
    assert G.hard_fail_checks({"val": [lanl_row("y", 1000)]}, lists, ent)


def test_registry_content_fails(registry):
    lists, ent, *_ = registry
    fails = G.hard_fail_checks({"train": [other_row("x", "Invoke-ZZQBeacon -C2 198.51.100.7".lower())]}, lists, ent)
    assert any("malware-eval" in f for f in fails)
    fails = G.hard_fail_checks({"val": [other_row("y", "see MA-EVAL-0007")]}, lists, ent)
    assert any("malware-eval" in f for f in fails)


def test_retired_single_cut_build_fails(registry):
    """A prepared build that still uses the retired windows does not pass the D1' guard."""
    lists, ent, *_ = registry
    rows = {
        "train": [lanl_row("old-train", 500000)],
        "val": [lanl_row("old-val", 1040000)],
        "test": [lanl_row("old-test", G.CUT, extra={"note": "retired held-out"})],
    }
    fails = G.hard_fail_checks(rows, lists, ent)
    blob = " ".join(fails)
    assert "old-train" in blob and "old-val" in blob and "old-test" in blob


def test_benign_window_into_burned_fails_closed(registry):
    lists, ent, *_ = registry
    edge = G.BURNED_START - G.BENIGN_TRAILING_WINDOW_S
    benign = lanl_row("b", edge)
    malicious = lanl_row("m", edge)
    malicious["gold"] = {"verdict": "malicious"}
    assert G.hard_fail_checks({"test": [malicious]}, lists, ent) == []
    fails = G.hard_fail_checks({"test": [benign]}, lists, ent)
    assert any("b" in item and "window" in item for item in fails)
    train_fail = G.hard_fail_checks({"train": [lanl_row("t", edge)]}, lists, ent)
    assert train_fail


def test_duplicate_ids_fail(registry):
    lists, ent, *_ = registry
    fails = G.hard_fail_checks({"train": [lanl_row("x", 1)], "val": [lanl_row("x", G.VAL_START)]}, lists, ent)
    assert any("duplicate id" in f for f in fails)


def test_tampered_list_hard_fails(registry):
    _, _, _, _, d = registry
    with open(d / "heldout.txt", "a") as f:
        f.write("0" * 64 + "\n")
    with pytest.raises(ValueError, match="sha256"):
        G.load_exclusions(d / "exclusions.json", base_dir=d)


def test_wrong_key_count_hard_fails(registry):
    _, _, _, _, d = registry
    cfg = json.loads((d / "exclusions.json").read_text())
    cfg["lists"][1]["n_keys"] = 315
    (d / "exclusions.json").write_text(json.dumps(cfg))
    with pytest.raises(ValueError, match="entries"):
        G.load_exclusions(d / "exclusions.json", base_dir=d)


def test_cmd_body_strips_wrappers():
    a = G.cmd_body('powershell.exe & {Get-Process -Name "lsass" | Out-File C:\\Users\\bob\\x.txt}')
    b = G.cmd_body("cmd.exe /c Get-Process -Name lsass | Out-File C:\\Users\\alice\\x.txt")
    assert a == b
    assert "<u>" in a and "bob" not in a


def test_minhash_keeps_every_text_for_one_id():
    pytest.importorskip("numpy")
    cmd = "reg save hklm\\sam c:\\temp\\sam.save && reg save hklm\\system c:\\temp\\system.save"
    noise = "z" * 80
    items = [("t", noise), ("t", G.cmd_body(cmd)), ("h", "q" * 80), ("h", G.cmd_body(cmd))]
    pairs = G.minhash_pairs(items, thr=0.85)
    assert ("h", "t") in {(a, b) for a, b, _ in pairs}


def test_minhash_finds_near_duplicates():
    pytest.importorskip("numpy")
    base = "reg save hklm\\sam c:\\temp\\sam.save && reg save hklm\\system c:\\temp\\system.save"
    items = [("a", base), ("b", base.replace("temp", "tmp0")), ("c", "nltest /dclist:corp.example && net group domain admins")]
    pairs = G.minhash_pairs([(i, G.cmd_body(t)) for i, t in items], thr=0.6)
    linked = {(a, b) for a, b, _ in pairs}
    assert ("a", "b") in linked and not any("c" in p for p in linked)
    uf = G.UF()
    for a, b, _ in pairs:
        uf.u(a, b)
    assert uf.f("b") == uf.f("a") == "a"


def test_registered_row_id_fails_without_marker_in_text(registry):
    lists, ent, *_ = registry
    fails = G.hard_fail_checks({"train": [other_row("MA-EVAL-0007", "benign looking command")]}, lists, ent)
    assert any("malware-eval" in f for f in fails)


def test_sorted_normalised_list_refuses_a_matching_row_in_every_split(tmp_path):
    keys = [G.H("synthetic-exposed", index) for index in range(3)]
    text = "\n\n".join(reversed([key.upper() for key in keys])) + "\n"
    (tmp_path / "exposed.txt").write_text(text, encoding="utf-8")
    digest = G.normalised_list_sha256(text)
    assert digest == G.normalised_list_sha256("\n".join(sorted(keys)) + "\n")
    cfg = {
        "lists": [
            {
                "kind": "lanl-cyber1-v1",
                "name": "exposed",
                "n_keys": 3,
                "path": "exposed.txt",
                "scope": ["heldout", "test", "train", "val"],
                "sha256": digest,
                "sha256_kind": "sorted-normalised-list",
            }
        ]
    }
    (tmp_path / "exclusions.json").write_text(json.dumps(cfg), encoding="utf-8")
    lists, ent, _ = G.load_exclusions(tmp_path / "exclusions.json", base_dir=tmp_path)
    hit = lanl_row("row-hit", 10, auth_key=keys[1])
    clean = lanl_row("row-clean", 10, auth_key=G.H("synthetic-other", 0))
    for split in ("train", "val", "test", "heldout"):
        assert any("DO_NOT_TRAIN" in item for item in G.row_violations(split, hit, lists, ent))
        assert all("DO_NOT_TRAIN" not in item for item in G.row_violations(split, clean, lists, ent))
    cfg["lists"][0]["sha256"] = G.H("not-the-list", 0)
    (tmp_path / "exclusions.json").write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(ValueError, match="sha256"):
        G.load_exclusions(tmp_path / "exclusions.json", base_dir=tmp_path)
