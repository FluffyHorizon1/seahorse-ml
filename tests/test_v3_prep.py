"""CPU-only tests for v3 prep and audit. Synthetic LANL rows only; no network."""

import importlib.util
import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "finetune" / "v3" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise RuntimeError("network access is not allowed in unit tests")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture(scope="module")
def prep():
    return _load("prep_v3")


@pytest.fixture(scope="module")
def audit():
    return _load("audit_v3")


def _auth(user, src, dst, when, outcome="Success", logon="Network"):
    return f"{when},{user},{user},{src},{dst},NTLM,{logon},LogOn,{outcome}"


def _write(path: Path, lines: list[str], newline="\n") -> None:
    path.write_bytes(("".join(line + newline for line in lines)).encode("utf-8"))


def _fixture(tmp_path: Path, prep):
    work = tmp_path / "work"
    lanl = work / "lanl"
    lanl.mkdir(parents=True)
    g = prep.G
    lines = [
        _auth("U1@DOM1", "C100", "C200", 1),
        _auth("U1@DOM1", "C100", "C201", 2),
        _auth("U2@DOM1", "C110", "C210", 100),
        _auth("U9@DOM1", "C140", "C240", 100),
        _auth("U3@DOM1", g.HOLD_HOST, "C210", 100),
        _auth("C9$@DOM1", "C9", "C200", 50),
        _auth("U4@DOM1", "C120", "C220", g.TRAIN_END),
        _auth("U4@DOM1", "C120", "C220", g.VAL_START),
        _auth("U5@DOM1", "C130", "C230", g.CUT),
    ]
    _write(lanl / "auth.txt", lines)
    _write(lanl / "redteam.txt", ["100,U9@DOM1,C140,C240"])
    out = work / "v3"
    manifest = prep.prepare(lanl / "auth.txt", lanl / "redteam.txt", work, out, baseline_lines=2)
    return work, out, manifest


def test_new_finetune_files_name_the_allowed_source():
    for name in ("prep_v3.py", "audit_v3.py"):
        text = (ROOT / "finetune" / "v3" / name).read_text(encoding="utf-8")
        assert "source-id: lanl-cyber1" in text
        assert "875e7ccc" not in text


def test_registry_folders_and_pin_agreement(prep):
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    folders, keys = prep.parse_registry(text)
    rels = {rule.rel for rule in folders}
    assert "eval" in rels
    assert "malware-analysis/eval_seed" in rels
    assert "malware-analysis/expected" in rels
    pin = prep.read_pin(ROOT)
    prep._agree_with_pin(keys, pin)
    assert prep.lanl_list_entry(pin)["sha256"] == pin["keys_sha256"]
    assert prep.lanl_list_entry(pin)["n_keys"] == pin["n_keys"]


def test_backslash_work_folder_is_excluded(prep, tmp_path):
    text = "| d | $TRITON_WORK\\malware-analysis\\eval_seed\\ | items | n/a |\n"
    folders, _keys = prep.parse_registry(text + "| d | eval/ (whole tree) | tree | n/a |\n")
    work = tmp_path / "work"
    repo = tmp_path / "repo"
    repo.mkdir()
    target = work / "malware-analysis" / "eval_seed" / "item.txt"
    assert prep.input_violation(target, repo, work, folders) == "excluded-folder"
    assert prep.input_violation(work / "lanl" / "auth.txt", repo, work, folders) is None


def test_prepare_renders_splits_and_audit_passes(prep, audit, tmp_path):
    _work, out, manifest = _fixture(tmp_path, prep)
    g = prep.G
    assert manifest["time_ranges"] == {"train": [[1, g.TRAIN_END - 1]], "val": [[g.VAL_START, g.VAL_END - 1]]}
    assert manifest["licence"] == "CC0-1.0"
    assert manifest["input_format"]["name"] == "triton_lanl_auth_features_v1"
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    val = [json.loads(line) for line in (out / "val.jsonl").read_text(encoding="utf-8").splitlines()]
    held = [json.loads(line) for line in (out / "heldout.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(train) == 4 and len(val) == 1 and len(held) == 1
    assert manifest["counts"]["heldout"] == 1
    assert "test" not in manifest["time_ranges"] and "heldout" not in manifest["splits"]
    assert sum(row["gold"]["verdict"] == "malicious" for row in train) == 1
    rows = train + val + held
    assert all(row["meta"]["source"] == "lanl-cyber1" and isinstance(row["meta"]["t"], int) for row in rows)
    assert all(row["licence"] == "CC0-1.0" for row in rows)
    assert held[0]["meta"]["t"] == g.CUT
    assert all(g.HOLD_HOST not in json.dumps(row["alert"]) for row in train + val)
    assert {row["meta"]["t"] for row in val} == {g.VAL_START}
    local = json.loads((out / "exclusions.lanl.local.json").read_text(encoding="utf-8"))
    pin = prep.read_pin(ROOT)
    entry = next(item for item in local["lists"] if item["name"] == "lanl-cyber1-v3-heldout")
    assert entry["sha256"] == pin["keys_sha256"] and entry["n_keys"] == pin["n_keys"]
    blob = json.dumps(manifest)
    keys = (out / "train.event_keys.txt").read_text(encoding="utf-8").split()
    assert keys and not any(key in blob for key in keys)
    sys.path.insert(0, str(ROOT / "eval"))
    from triton_eval.overlap import check_overlap, check_window, load_train_manifest
    from triton_eval.render import LANL_FEATURE_FIELDS

    assert list(train[0]["alert"]["fields"]) == LANL_FEATURE_FIELDS
    loaded = load_train_manifest(out / "train_manifest.json")
    assert check_window([[g.CUT, g.CUT + 10]], loaded) == []
    assert check_window([[100, 200]], loaded)
    sample = keys[0]
    overlap = check_overlap(
        {"dataset": "lanl-cyber1", "split": {"time_ranges": [[g.CUT, g.CUT + 10]]}, "sources": {}},
        [{"event_key": sample, "raw_line_sha256": "ab" * 32, "time": g.CUT}],
        loaded,
    )
    assert any("event keys" in item for item in overlap["errors"])
    report = audit.audit_dir(out, ROOT)
    assert report["ok"], report
    assert report["checks"]["leakage"]["n_template_near_dup"] > 0
    assert report["checks"]["leakage"]["do_not_train_checked"] is False
    assert report["checks"]["exclusions"]["present"] is False
    text = (out / "audit_report.json").read_text(encoding="utf-8")
    assert g.HOLD_HOST not in text and "C100" not in text and "U9@DOM1" not in text
    assert all(key not in text for key in keys)
    body = (out / "train.body_sha256.txt").read_text(encoding="utf-8").splitlines()
    assert body[0] == prep.guard_body_hash(train[0]["alert"])


def test_body_hash_follows_the_guard(prep, audit):
    alert = {"id": "x", "source": "auth", "rule": "r", "fields": {"user": "U1@DOM1", "note": "caf\u00e9"}}
    payload = {key: alert.get(key) for key in ("source", "rule", "fields")}
    expect = prep.G.H(json.dumps(payload, sort_keys=True))
    assert prep.guard_body_hash(alert) == expect
    assert audit.leakage.alert_body_sha256(alert) == expect


def test_synth_entity_and_repo_path_fail(prep, tmp_path):
    work = tmp_path / "work"
    (work / "lanl").mkdir(parents=True)
    g = prep.G
    lines = [
        _auth("U1@DOM1", "C100", "C200", 1),
        _auth("U1@DOM1", "C100", "C201", 2),
        _auth("SYN-U1@SYNDOM", "C110", "C210", 10),
        _auth("U4@DOM1", "C120", "C220", g.VAL_START),
    ]
    _write(work / "lanl" / "auth.txt", lines)
    _write(work / "lanl" / "redteam.txt", ["1,U1@DOM1,C100,C200"])
    with pytest.raises(prep.PrepError, match="entity"):
        prep.prepare(work / "lanl" / "auth.txt", work / "lanl" / "redteam.txt", work, baseline_lines=2)
    assert not (work / "v3" / "train_manifest.json").exists()
    with pytest.raises(prep.PrepError, match="repository"):
        prep.prepare(ROOT / "eval" / "README.md", work / "lanl" / "redteam.txt", work, baseline_lines=2)


def test_wrong_lanl_key_file_fails_closed(prep, tmp_path):
    repo = tmp_path / "repo"
    (repo / "eval" / "frozen").mkdir(parents=True)
    pin_src = ROOT / "eval" / "frozen" / "lanl-cyber1-v3.json"
    (repo / "eval" / "frozen" / "lanl-cyber1-v3.json").write_bytes(pin_src.read_bytes())
    pin = json.loads(pin_src.read_text(encoding="utf-8"))
    key = repo / pin["keys_relpath"]
    key.parent.mkdir(parents=True)
    key.write_text("ab\n", encoding="utf-8")
    cfg = tmp_path / "exclusions.lanl.local.json"
    prep.write_local_config(cfg, [prep.lanl_list_entry(pin)])
    with pytest.raises(prep.PrepError, match="exclusion-hash"):
        prep._load_cfg(cfg, repo)


def test_audit_rejects_bad_licence_and_test_window(prep, audit, tmp_path):
    _work, out, _manifest = _fixture(tmp_path, prep)
    rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    rows[0]["licence"] = "research-only"
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    failed = audit.audit_dir(out, ROOT)
    assert failed["ok"] is False
    assert failed["checks"]["licence"]["ok"] is False
    _work, out, _manifest = _fixture(tmp_path / "again", prep)
    rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    marker = "FT-WINDOW-MARKER"
    rows[0]["id"] = marker
    rows[0]["alert"]["id"] = marker
    rows[0]["meta"]["t"] = prep.G.CUT
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    failed = audit.audit_dir(out, ROOT)
    assert failed["checks"]["v3_guard"]["ok"] is False
    assert marker not in (out / "audit_report.json").read_text(encoding="utf-8")


def test_baseline_matches_feature_baseline(prep, tmp_path):
    import gzip
    import sys

    sys.path.insert(0, str(ROOT / "eval"))
    from triton_eval.lanl_features import FeatureBaseline

    lines = [
        "1,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "2,U1@DOM1,U1@DOM1,C1,C3,Kerberos,Network,LogOn,Success",
        "3,U2@DOM1,U2@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "4,C9$@DOM1,U1@DOM1,C9,C2,Kerberos,Network,LogOn,Success",
        "5,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
    ]
    path = tmp_path / "auth.txt.gz"
    with gzip.open(path, "wt", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    mine = prep.build_baseline(path, 4)
    theirs = FeatureBaseline.build(path, baseline_lines=4)
    assert mine.feats("U1@DOM1", "C1", "C2") == theirs.feats("U1@DOM1", "C1", "C2")


def test_crlf_auth_is_readable(prep, tmp_path):
    work = tmp_path / "work"
    (work / "lanl").mkdir(parents=True)
    g = prep.G
    lines = [
        _auth("U1@DOM1", "C100", "C200", 1),
        _auth("U1@DOM1", "C100", "C201", 2),
        _auth("U2@DOM1", "C110", "C210", 100),
        _auth("U4@DOM1", "C120", "C220", g.VAL_START),
    ]
    _write(work / "lanl" / "auth.txt", lines, newline="\r\n")
    _write(work / "lanl" / "redteam.txt", ["100,U2@DOM1,C110,C210"], newline="\r\n")
    manifest = prep.prepare(work / "lanl" / "auth.txt", work / "lanl" / "redteam.txt", work, baseline_lines=2)
    assert manifest["counts"]["train"] >= 1 and manifest["counts"]["val"] == 1


def test_sidecar_names_are_gitignored():
    import subprocess

    names = (
        "train.event_keys.txt",
        "train.v3ids.txt",
        "inputs.local.json",
        "exclusions.lanl.local.json",
        "failures.local.json",
    )
    for name in names:
        result = subprocess.run(["git", "check-ignore", "-q", name], cwd=ROOT, check=False)
        assert result.returncode == 0, name


def test_cli_needs_a_work_directory(prep, monkeypatch):
    monkeypatch.delenv("TRITON_WORK", raising=False)
    assert prep.main(["--auth", "a.txt", "--redteam", "b.txt"]) == 1
