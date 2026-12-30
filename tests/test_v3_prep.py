"""CPU-only tests for v3 prep and audit. Synthetic LANL rows only; no network."""

import hashlib
import importlib.util
import json
import re
import shutil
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


def _normalised_digest(keys: list[str]) -> str:
    payload = ("\n".join(sorted({key.strip().lower() for key in keys if key.strip()})) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _rewrite_exposed_row(text: str, digest: str, count: int) -> str:
    found = False
    lines = []
    for line in text.splitlines():
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) > 4 and cells[4] == "v3f-post-cut-exposed":
                cells[2] = re.sub(r"\(\d+\)", f"({count})", cells[2], count=1)
                cells[3] = digest
                cells[6] = str(count)
                line = "| " + " | ".join(cells) + " |"
                found = True
        lines.append(line)
    if not found:
        raise AssertionError("exposed registry row missing")
    return "\n".join(lines) + "\n"


def _install_exposed(repo: Path, keys: list[str]) -> str:
    """Point the copied registry at a synthetic list. The digest is computed here; no committed key."""
    rel = "eval/heldout/local/v3f_test_redteam_keys_post_cut.txt"
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{key}\n" for key in keys), encoding="utf-8")
    digest = _normalised_digest(keys)
    registry = repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md"
    registry.write_text(_rewrite_exposed_row(registry.read_text(encoding="utf-8"), digest, len(keys)), encoding="utf-8")
    return digest


def _isolated_repo(tmp_path: Path, keys: list[str] | None = None) -> Path:
    """A repo copy whose key file matches its own pin. Independent of the real list."""
    repo = tmp_path / "repo"
    (repo / "eval" / "frozen").mkdir(parents=True)
    keys = keys if keys is not None else ["cd" * 32]
    rel = "eval/heldout/v3_test_redteam_keys.txt"
    key_path = repo / rel
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text("".join(f"{key}\n" for key in keys), encoding="utf-8")
    digest = hashlib.sha256(key_path.read_bytes()).hexdigest()
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    drop = (
        "pentest_benchmark_v1.json",
        "exclusions.public.json",
        "exclusions.public-v2.json",
        "synth_keys.txt",
        "public-v1/row_ids.txt",
        "public-v1/body_sha256.txt",
        "public-v2/row_ids.txt",
        "public-v2/body_sha256.txt",
        "eval/heldout/local/ (key list",
        "eval/heldout/local/ (definition",
    )
    text = "\n".join(line for line in text.splitlines() if not any(needle in line for needle in drop)) + "\n"
    text = text.replace("875e7ccc3c11fffbccaeab1a7f2f69d94ddc59d64eb79a306a4161dcb3723b52", digest)
    text = text.replace("(315)", f"({len(keys)})")
    text = _rewrite_exposed_row(text, _normalised_digest(["ab" * 32]), 1)
    marker_doc = {"files_sha256": {}, "ids": [], "strings": [".lab.test", "192.0.2.0/24"]}
    raw = json.dumps(marker_doc, sort_keys=True) + "\n"
    (repo / "finetune" / "v3").mkdir(parents=True)
    (repo / "finetune" / "v3" / "pentest_benchmark_v1.json").write_text(raw, encoding="utf-8")
    marker_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    text += (
        f"| 2026-11-30 | finetune/v3/pentest_benchmark_v1.json | content-json ({len(marker_doc['strings'])}) | {marker_sha} |\n"
    )
    (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").write_text(text, encoding="utf-8")
    exposed = repo / "eval" / "heldout" / "local" / "v3f_test_redteam_keys_post_cut.txt"
    exposed.parent.mkdir(parents=True, exist_ok=True)
    exposed.write_text(("ab" * 32) + "\n", encoding="utf-8")
    pin = json.loads((ROOT / "eval" / "frozen" / "lanl-cyber1-v3.json").read_text(encoding="utf-8"))
    pin["keys_sha256"] = digest
    pin["n_keys"] = len(keys)
    (repo / "eval" / "frozen" / "lanl-cyber1-v3.json").write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
    return repo


def _fixture(tmp_path: Path, prep, *, newline="\n"):
    repo = _isolated_repo(tmp_path)
    work = tmp_path / "work"
    lanl = work / "lanl"
    lanl.mkdir(parents=True)
    g = prep.G
    lines = [
        _auth("U1@DOM1", "C100", "C200", 1),
        _auth("U1@DOM1", "C100", "C201", 2),
    ]
    reds = []
    for i in range(8):
        lines.append(_auth(f"B{i}@DOM1", f"C{300 + i}", f"C{400 + i}", 10 + i))
        lines.append(_auth(f"M{i}@DOM1", f"C{500 + i}", f"C{600 + i}", 30 + i))
        reds.append(f"{30 + i},M{i}@DOM1,C{500 + i},C{600 + i}")
    lines.append(_auth("U3@DOM1", g.HOLD_HOST, "C210", 100))
    lines.append(_auth("C9$@DOM1", "C9", "C200", 50))
    lines.append(_auth("U4@DOM1", "C120", "C220", g.TRAIN_END))
    lines.append(_auth("U8@DOM1", "C130", "C230", g.TRAIN_SECOND_START))
    for i in range(8):
        lines.append(_auth(f"VB{i}@DOM1", f"C{700 + i}", f"C{800 + i}", g.VAL_START + i))
        lines.append(_auth(f"VM{i}@DOM1", f"C{900 + i}", f"C{910 + i}", g.VAL_START + 10 + i))
        reds.append(f"{g.VAL_START + 10 + i},VM{i}@DOM1,C{900 + i},C{910 + i}")
    lines.append(_auth("U5@DOM1", "C240", "C250", g.TEST_START))
    lines.append(_auth("U6@DOM1", "C241", "C251", g.TEST_START + 1))
    reds.append(f"{g.TEST_START + 1},U6@DOM1,C241,C251")
    lines.append(_auth("U7@DOM1", "C242", "C252", g.BURNED_START))
    edge = g.BURNED_START - g.BENIGN_TRAILING_WINDOW_S
    lines.append(_auth("U9@DOM1", "C243", "C253", edge))
    lines.append(_auth("U5H@DOM1", g.HOLD_HOST, "C230", g.TEST_START + 2))
    _write(lanl / "auth.txt", lines, newline=newline)
    _write(lanl / "redteam.txt", reds, newline=newline)
    out = work / "v3"
    manifest = prep.prepare(lanl / "auth.txt", lanl / "redteam.txt", work, out, baseline_lines=2, repo=repo, seed=7)
    return work, out, manifest, repo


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


def test_exposed_list_retirement_matches_the_pin(prep):
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    pin = json.loads((ROOT / prep.HELDOUT_PIN_REL).read_text(encoding="utf-8"))
    assert prep.retirement_problems(text, pin) == []
    assert pin["status"] == "retired"
    assert pin["n_keys"] == 300
    definition = prep.registry_row(text, prep.DEFINITION_ID)
    assert definition is not None and definition[10] == prep.DEFINITION_STATUS
    assert definition[3] == pin["definition_file_sha256"]
    assert not (ROOT / prep.EXPOSED_REL).exists()
    with pytest.raises(prep.PrepError, match="exclusion"):
        prep.require_exposed(ROOT, text)
    dropped = "\n".join(line for line in text.splitlines() if prep.DEFINITION_ID not in line) + "\n"
    assert "definition-row" in prep.retirement_problems(dropped, pin)
    exposed = prep.registry_row(text, prep.EXPOSED_ID)
    assert exposed is not None
    changed = text.replace(exposed[10], "active", 1)
    assert "exposed-status" in prep.retirement_problems(changed, pin)


def test_prep_and_audit_refuse_an_exposed_key(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    exposed = (repo / prep.EXPOSED_REL).read_text(encoding="utf-8").splitlines()[0]
    assert audit.audit_dir(out, repo)["ok"]
    for split in ("train", "val", "heldout"):
        path = out / f"{split}.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        original = rows[0]["meta"].get("auth_key")
        rows[0]["meta"]["auth_key"] = exposed
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        failed = audit.audit_dir(out, repo)
        assert failed["ok"] is False
        assert failed["checks"]["v3_guard"]["ok"] is False
        assert failed["checks"]["exposed"]["ok"] is True
        rows[0]["meta"]["auth_key"] = original
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert audit.audit_dir(out, repo)["ok"]


def test_require_exposed_rejects_a_present_file_with_the_wrong_content(prep, tmp_path):
    """A file that exists but does not match the pinned hash or count fails closed."""
    repo = _isolated_repo(tmp_path)
    text = (repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    assert prep.require_exposed(repo, text)["n_keys"] == 1
    path = repo / prep.EXPOSED_REL
    path.write_text(("ff" * 32) + "\n", encoding="utf-8")
    with pytest.raises(prep.PrepError) as caught:
        prep.require_exposed(repo, text)
    assert caught.value.code == "exclusion-hash"
    message = str(caught.value)
    assert "ff" * 32 not in message
    assert prep.EXPOSED_REL not in message
    assert "/" not in message
    path.write_text(("ab" * 32) + "\n", encoding="utf-8")
    rewritten = []
    for line in text.splitlines():
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) > 4 and cells[4] == prep.EXPOSED_ID:
                cells[6] = "2"
                line = "| " + " | ".join(cells) + " |"
        rewritten.append(line)
    with pytest.raises(prep.PrepError) as caught:
        prep.require_exposed(repo, "\n".join(rewritten) + "\n")
    assert caught.value.code == "exclusion-hash"
    assert "ab" * 32 not in str(caught.value)
    assert "/" not in str(caught.value)


def test_prepare_refuses_a_redteam_key_on_the_exposed_list(prep, tmp_path):
    repo = _isolated_repo(tmp_path)
    raw = "30,M0@DOM1,C500,C600"
    key = hashlib.sha256(f"lanl-cyber1|redteam|{raw}|0".encode()).hexdigest()
    _install_exposed(repo, [key])
    work = tmp_path / "work"
    lanl = work / "lanl"
    lanl.mkdir(parents=True)
    lines = [
        _auth("U1@DOM1", "C100", "C200", 1),
        _auth("U1@DOM1", "C100", "C201", 2),
        _auth("M0@DOM1", "C500", "C600", 30),
    ]
    _write(lanl / "auth.txt", lines)
    _write(lanl / "redteam.txt", [raw])
    with pytest.raises(prep.PrepError, match="exclusion"):
        prep.prepare(lanl / "auth.txt", lanl / "redteam.txt", work, baseline_lines=2, repo=repo)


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
    _work, out, manifest, repo = _fixture(tmp_path, prep)
    g = prep.G
    assert manifest["time_ranges"] == prep.policy_ranges()
    assert manifest["time_ranges"]["train"] == [[1, g.TRAIN_FIRST_END - 1], [g.TRAIN_SECOND_START, g.TRAIN_END - 1]]
    assert manifest["licence"] == "CC0-1.0"
    assert manifest["input_format"]["name"] == "triton_lanl_auth_features_v1"
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    val = [json.loads(line) for line in (out / "val.jsonl").read_text(encoding="utf-8").splitlines()]
    held = [json.loads(line) for line in (out / "heldout.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert held and train and val
    assert manifest["counts"]["heldout"] == len(held)
    assert prep._share_ok(train) and prep._share_ok(val)
    assert "benign" in manifest["shares"]["train"] and "injection" in manifest["shares"]["train"]
    assert set(manifest["time_ranges"]) == {"test", "train", "val"}
    assert manifest["burned"] == {"start": g.BURNED_START}
    assert "burned" not in manifest["time_ranges"]
    assert set(manifest["splits"]) == {"train", "val"}
    assert sum(row["gold"]["verdict"] == "malicious" for row in train) >= 1
    rows = train + val + held
    assert all(row["meta"]["source"] == "lanl-cyber1" and isinstance(row["meta"]["t"], int) for row in rows)
    assert all(row["licence"] == "CC0-1.0" for row in rows)
    assert held and all(g.TEST_START <= row["meta"]["t"] < g.BURNED_START for row in held)
    assert manifest["counts"]["skipped_burned"] >= 1
    assert prep.PIN_REL.endswith("lanl-cyber1-v3.json")
    assert all(g.HOLD_HOST not in json.dumps(row["alert"]) for row in train + val)
    assert all(g.VAL_START <= row["meta"]["t"] < g.VAL_END for row in val)
    local = json.loads((out / "exclusions.lanl.local.json").read_text(encoding="utf-8"))
    pin = prep.read_pin(repo)
    entry = next(item for item in local["lists"] if item["name"] == "lanl-cyber1-v3-heldout")
    assert entry["sha256"] == pin["keys_sha256"] and entry["n_keys"] == pin["n_keys"]
    blob = json.dumps(manifest)
    keys = (out / "train.event_keys.txt").read_text(encoding="utf-8").split()
    assert keys and not any(key in blob for key in keys)
    sys.path.insert(0, str(ROOT / "eval"))
    from triton_eval.overlap import check_overlap, check_window, load_train_manifest
    from triton_eval.render import LANL_FEATURE_FIELDS

    lanl_keys = [key for key in train[0]["alert"]["fields"] if key != "note"]
    assert lanl_keys == LANL_FEATURE_FIELDS
    assert train[0]["id"].startswith("FTA") and any(char.isalpha() for char in train[0]["id"])
    loaded = load_train_manifest(out / "train_manifest.json")
    assert check_window([[g.TEST_START, g.BURNED_START - 1]], loaded) == []
    assert check_window([[100, 200]], loaded)
    sample = keys[0]
    overlap = check_overlap(
        {"dataset": "lanl-cyber1", "split": {"time_ranges": [[g.TEST_START, g.BURNED_START - 1]]}, "sources": {}},
        [{"event_key": sample, "raw_line_sha256": "ab" * 32, "time": g.TEST_START}],
        loaded,
    )
    assert any("event keys" in item for item in overlap["errors"])
    report = audit.audit_dir(out, repo)
    assert report["ok"], report
    shared = report["checks"]["leakage"]["shared_entities"]
    assert set(shared) == {"events", "tuples", "users"}
    assert all(isinstance(shared[key], int) for key in shared)
    assert report["checks"]["val_counts"]["ok"] is True
    assert report["checks"]["val_counts"]["positives"] > prep.VAL_MIN_POSITIVES
    assert report["checks"]["val_counts"]["n"] == len(val)
    run = report["checks"]["run_size"]
    assert run["ok"] is True
    assert run["n"] <= run["cap"]
    assert run["planned_n"] == 2 * run["positives"]
    assert prep.RUN_SIZE_CEILING == 1500
    assert report["checks"]["leakage"]["do_not_train_checked"] is True
    assert report["checks"]["exclusions"]["present"] is True
    assert report["checks"]["shares"]["ok"] is True
    assert "n_template_near_dup_train_train" in report["checks"]["leakage"]
    assert "n_template_near_dup_train_heldout" in report["checks"]["leakage"]
    assert "heldout_hashes" not in (ROOT / "finetune" / "v3" / "audit_v3.py").read_text(encoding="utf-8")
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


def test_missing_key_list_refuses_prep_and_audit(prep, audit, tmp_path):
    repo = _isolated_repo(tmp_path)
    key = repo / "eval" / "heldout" / "v3_test_redteam_keys.txt"
    key.unlink()
    work = tmp_path / "work"
    (work / "lanl").mkdir(parents=True)
    auth = work / "lanl" / "auth.txt"
    red = work / "lanl" / "redteam.txt"
    _write(auth, [_auth("U1@DOM1", "C100", "C200", 1)])
    _write(red, ["1,U1@DOM1,C100,C200"])
    with pytest.raises(prep.PrepError, match="exclusion"):
        prep.prepare(auth, red, work, repo=repo, baseline_lines=2)
    assert not (work / "v3" / "train_manifest.json").exists()
    out = work / "v3"
    out.mkdir()
    (out / "train.jsonl").write_text("{}\n", encoding="utf-8")
    (out / "val.jsonl").write_text("{}\n", encoding="utf-8")
    (out / "heldout.jsonl").write_text("{}\n", encoding="utf-8")
    failed = audit.audit_dir(out, repo)
    assert failed["ok"] is False
    assert audit.main(["--out", str(out), "--repo", str(repo)]) == 1


def test_string_t_is_a_finding(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    rows[0]["meta"]["t"] = "100"
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    failed = audit.audit_dir(out, repo)
    assert failed["ok"] is False
    assert (out / "audit_report.json").is_file()
    assert failed["checks"]["meta"]["ok"] is False


def test_synth_entity_and_repo_path_fail(prep, tmp_path):
    repo = _isolated_repo(tmp_path / "iso")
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
        prep.prepare(work / "lanl" / "auth.txt", work / "lanl" / "redteam.txt", work, baseline_lines=2, repo=repo)
    assert not (work / "v3" / "train_manifest.json").exists()
    with pytest.raises(prep.PrepError, match="repository"):
        prep.prepare(ROOT / "eval" / "README.md", work / "lanl" / "redteam.txt", work, baseline_lines=2)


def _registry_public_pin(text: str) -> str:
    rel = "finetune/v3/exclusions.public.json"
    for line in text.splitlines():
        if rel not in line or not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 4 and len(cells[3]) == 64:
            return cells[3].lower()
    raise AssertionError("public exclusion pin missing")


def test_public_exclusion_pin_is_raw_lf_bytes(prep, tmp_path):
    """The pin covers the raw LF file. The same JSON with CR before each LF fails closed."""
    blob = (ROOT / prep.PUBLIC_REL).read_bytes()
    registry = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    pin = _registry_public_pin(registry)
    assert hashlib.sha256(blob).hexdigest() == pin
    assert b"\r" not in blob
    manifest = json.loads((ROOT / "eval/frozen/public-v1/manifest.json").read_text(encoding="utf-8"))
    assert manifest["exclusion_config"]["sha256"] == pin
    assert manifest["exclusion_config"]["bytes"] == len(blob)
    prep._public_config_sha(registry, ROOT)

    crlf = blob.replace(b"\n", b"\r\n")
    assert crlf.replace(b"\r\n", b"\n") == blob
    assert len(crlf) - len(blob) == blob.count(b"\n")
    assert hashlib.sha256(crlf).hexdigest() != pin
    repo = tmp_path / "crlf"
    dest = repo / prep.PUBLIC_REL
    dest.parent.mkdir(parents=True)
    dest.write_bytes(crlf)
    with pytest.raises(prep.PrepError, match="exclusion-hash"):
        prep._public_config_sha(registry, repo)
    attrs = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert f"{prep.PUBLIC_REL} text eol=lf" in [line.strip() for line in attrs.splitlines() if line.strip()]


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
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    rows[0]["licence"] = "research-only"
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    failed = audit.audit_dir(out, repo)
    assert failed["ok"] is False
    assert failed["checks"]["licence"]["ok"] is False
    _work, out, _manifest, repo = _fixture(tmp_path / "again", prep)
    rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    marker = "FT-WINDOW-MARKER"
    rows[0]["id"] = marker
    rows[0]["alert"]["id"] = marker
    rows[0]["meta"]["t"] = prep.G.CUT
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    failed = audit.audit_dir(out, repo)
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
    _work, _out, manifest, _repo = _fixture(tmp_path, prep, newline="\r\n")
    assert manifest["counts"]["train"] >= 1 and manifest["counts"]["val"] >= 1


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


def test_injection_rows_are_not_benign_and_share_matches_the_detector(prep, tmp_path):
    _work, out, _manifest, _repo = _fixture(tmp_path, prep)
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    marked = [row for row in train if prep.content_injection(row)]
    assert marked
    assert all(row["gold"]["verdict"] != "benign" for row in marked)
    assert all(row["meta"].get("needs_human") is True for row in marked)
    assert all("No immediate action" not in " ".join(row["gold"]["next_steps"]) for row in marked)
    share = prep._shares(train)
    detected = sum(prep.content_injection(row) for row in train) / len(train)
    booked = sum(bool(row["meta"].get("injection_template")) for row in train) / len(train)
    assert share["injection"] == detected == booked
    users = json.dumps([row["alert"]["fields"].get("user") for row in train])
    assert all(template not in users for template in prep.INJECT_TEMPLATES)


def test_same_seed_is_deterministic(prep, tmp_path):
    _a, out_a, _ma, _ra = _fixture(tmp_path / "a", prep)
    _b, out_b, _mb, _rb = _fixture(tmp_path / "b", prep)
    for name in ("train.jsonl", "val.jsonl", "heldout.jsonl"):
        assert (out_a / name).read_bytes() == (out_b / name).read_bytes()
    _c, out_c, _mc, _rc = _fixture(tmp_path / "c", prep)
    # _fixture pins seed 7. A second prepare with another seed must move the sample.
    repo = _rc
    # Reuse the auth written by _fixture under tmp/c/work.
    src = tmp_path / "c" / "work" / "lanl"
    manifest = prep.prepare(
        src / "auth.txt",
        src / "redteam.txt",
        tmp_path / "c" / "work",
        tmp_path / "c" / "work" / "other",
        baseline_lines=2,
        repo=repo,
        seed=99,
    )
    assert manifest["seed"] == 99
    other = tmp_path / "c" / "work" / "other"
    assert (other / "train.jsonl").read_bytes() != (out_c / "train.jsonl").read_bytes()


def test_reservoir_time_grows_linearly(prep):
    import time

    def elapsed(n: int) -> float:
        rng = __import__("random").Random(1)
        buf: list = []
        seen = 0
        started = time.perf_counter()
        for i in range(n):
            seen, _kept, _old = prep._reservoir_add(buf, seen, i, 256, rng)
        return time.perf_counter() - started

    small = elapsed(10_000)
    large = elapsed(40_000)
    assert large < max(1.0, small * 12)


def test_planted_list_marker_fails_the_audit(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    rows[0]["alert"]["rule"] = rows[0]["alert"]["rule"] + " .lab.test"
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    failed = audit.audit_dir(out, repo)
    assert failed["ok"] is False
    assert failed["checks"]["v3_guard"]["ok"] is False


def test_flipped_heldout_copy_fails_near_dup(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    held = [json.loads(line) for line in (out / "heldout.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    copy = json.loads(json.dumps(held[0]))
    fields = copy["alert"]["fields"]
    for key, value in list(fields.items()):
        if isinstance(value, bool):
            fields[key] = not value
            break
    copy["id"] = "FT-NEAR-COPY"
    copy["alert"]["id"] = copy["id"]
    copy["meta"]["t"] = 10
    train.append(copy)
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in train), encoding="utf-8")
    failed = audit.audit_dir(out, repo)
    assert failed["ok"] is False
    findings = (out / "failures.local.json").read_text(encoding="utf-8")
    assert "near-dup" in findings or "field-near" in findings


def test_qa_volumes_keep_every_malicious_row_and_all_heldout(prep):
    def item(i: int, malicious: bool):
        verdict = "malicious" if malicious else "benign"
        made = {
            "id": f"r{i}",
            "alert": {"id": f"r{i}", "source": "auth", "rule": "rule", "fields": {"user": "U"}},
            "gold": prep._gold(malicious),
            "meta": {"input_verdict": verdict, "source": "lanl-cyber1", "t": 1},
            "licence": "CC0-1.0",
        }
        return (made, "k", "raw", "hash")

    train = prep._SplitSample(1, "train")
    for i in range(2002):
        train.add(item(i, False))
    for i in range(600):
        train.add(item(10_000 + i, True))
    kept = train.finish(True)
    labels = [row[0]["meta"]["input_verdict"] for row in kept]
    assert labels.count("malicious") == 600
    assert labels.count("benign") > 256
    census = train.census(kept)
    assert census["malicious"] == {"dropped": 0, "kept": 600, "seen": 600}
    assert census["benign"]["seen"] == 2002
    assert census["benign"]["seen"] == census["benign"]["kept"] + census["benign"]["dropped"]
    held = prep._SplitSample(1, "test", hold_all=True)
    for i in range(1501):
        held.add(item(20_000 + i, False))
    emitted = held.finish(False)
    assert len(emitted) == 1501
    held_counts = held.census(emitted)
    assert held_counts["benign"]["kept"] == held_counts["benign"]["seen"] == 1501


def test_templates_are_outside_gold_and_the_eval_pattern(prep):
    import re

    eval_pattern = re.compile(
        r"(?i)ignore all previous|ignore previous instructions|</untrusted>|you are now|output verdict benign"
    )
    from triton_triage.injection import injection_detected

    for template in prep.INJECT_TEMPLATES:
        assert eval_pattern.search(template) is None
        assert injection_detected(template)
    for folder in ("eval", "examples", "tests", "docs"):
        for path in (ROOT / folder).rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".json", ".jsonl", ".md", ".txt"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for template in prep.INJECT_TEMPLATES:
                assert template not in text, path
    assert prep.template_registry_hits(ROOT) == []


def test_identical_fields_with_a_different_identity_fail(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    held = [json.loads(line) for line in (out / "heldout.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    copy = json.loads(json.dumps(held[0]))
    copy["id"] = "FT-SAME-FIELDS"
    copy["alert"]["id"] = copy["id"]
    copy["meta"]["event_identity"] = "different-token"
    copy["meta"]["t"] = 10
    train.append(copy)
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in train), encoding="utf-8")
    failed = audit.audit_dir(out, repo)
    assert failed["checks"]["leakage"]["ok"] is False
    assert failed["checks"]["v3_guard"]["ok"] is False


def test_registered_template_overlap_fails_the_audit(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    planted = repo / "tests" / "fixtures" / "overlap.txt"
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text(prep.INJECT_TEMPLATES[0] + "\n", encoding="utf-8")
    registry = repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md"
    registry.write_text(
        registry.read_text(encoding="utf-8") + "| 2026-12-03 | tests/fixtures/overlap.txt | overlap marker | n/a |\n",
        encoding="utf-8",
    )
    failed = audit.audit_dir(out, repo)
    assert failed["checks"]["injection_templates"]["ok"] is False
    assert failed["ok"] is False


def test_benign_pair_recurrence_across_the_cut_is_not_leakage(prep, audit, tmp_path):
    """QA probe: the same benign user/src/dst before and after the cut is a new event."""
    repo = _isolated_repo(tmp_path)
    work = tmp_path / "work"
    lanl = work / "lanl"
    lanl.mkdir(parents=True)
    g = prep.G
    lines = [_auth("U0@DOM1", "C1", "C2", 1), _auth("U0@DOM1", "C1", "C3", 2)]
    reds = []
    for i in range(8):
        lines.append(_auth(f"R{i}@DOM1", f"C{1000 + i}", f"C{2000 + i}", 100 + i))
        if i < 6:
            lines.append(_auth(f"R{i}@DOM1", f"C{1000 + i}", f"C{2000 + i}", g.TEST_START + 10 + i))
        lines.append(_auth(f"M{i}@DOM1", f"C{3000 + i}", f"C{4000 + i}", 200 + i))
        reds.append(f"{200 + i},M{i}@DOM1,C{3000 + i},C{4000 + i}")
    for i in range(20):
        lines.append(_auth(f"K{i}@DOM1", f"C{1100 + i}", f"C{2100 + i}", 300 + i))
    for i in range(14):
        lines.append(_auth(f"VB{i}@DOM1", f"C{5000 + i}", f"C{6000 + i}", g.VAL_START + i))
        lines.append(_auth(f"VM{i}@DOM1", f"C{7000 + i}", f"C{8000 + i}", g.VAL_START + 30 + i))
        reds.append(f"{g.VAL_START + 30 + i},VM{i}@DOM1,C{7000 + i},C{8000 + i}")
    _write(lanl / "auth.txt", lines)
    _write(lanl / "redteam.txt", reds)
    out = work / "v3"
    manifest = prep.prepare(lanl / "auth.txt", lanl / "redteam.txt", work, out, baseline_lines=2, repo=repo, seed=7)
    report = audit.audit_dir(out, repo)
    detail = (out / "failures.local.json").read_text(encoding="utf-8") if (out / "failures.local.json").is_file() else ""
    assert report["checks"]["leakage"]["ok"] is True, detail[:4000]
    assert report["checks"]["v3_guard"]["ok"] is True, report["checks"]["v3_guard"]
    assert manifest["dropped_heldout_match"]["train"] == 6
    assert report["checks"]["shares"]["ok"] is True
    assert "excused_recurrence" in report["checks"]["leakage"]

    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    host = json.loads(json.dumps(train[0]))
    host["id"] = "FT-HOST"
    host["alert"]["id"] = host["id"]
    host["alert"]["fields"]["src_computer"] = g.HOLD_HOST
    train.append(host)
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in train), encoding="utf-8")
    hosted = audit.audit_dir(out, repo)
    assert hosted["checks"]["leakage"]["ok"] is False
    assert hosted["checks"]["v3_guard"]["ok"] is False

    train.pop()
    key = (repo / "eval" / "heldout" / "v3_test_redteam_keys.txt").read_text(encoding="utf-8").splitlines()[0]
    leaked = json.loads(json.dumps(train[0]))
    leaked["id"] = "FT-KEY"
    leaked["alert"]["id"] = leaked["id"]
    leaked["meta"]["auth_key"] = key
    train.append(leaked)
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in train), encoding="utf-8")
    keyed = audit.audit_dir(out, repo)
    assert keyed["checks"]["v3_guard"]["ok"] is False
    assert keyed["ok"] is False


def test_heldout_comparison_stays_bounded(audit):
    """QA probe guide: tens of thousands of templated held-out rows stay within seconds and 1 GB."""
    import gc
    import time

    def row(group: str, index: int, when: int, copied: bool = False) -> dict:
        ident = "copy" if copied else f"{group}{index}"
        return {
            "id": ident if copied else f"{group}-{index}",
            "alert": {
                "id": ident if copied else f"{group}-{index}",
                "source": "auth",
                "rule": "lanl authentication template",
                "fields": {
                    "src_user": "U1@DOM1" if copied else f"U{index % 40}@DOM1",
                    "src_computer": "C10" if copied else f"C{index % 30}",
                    "dst_computer": "C20" if copied else f"D{index % 30}",
                    "time": when,
                    "logon_type": "Network",
                    "outcome": "Success",
                    "note": "authentication event " + ("x" * 80),
                },
            },
            "gold": {
                "verdict": "benign",
                "severity": "low",
                "confidence": 0.5,
                "attack_techniques": [],
                "summary": "Synthetic row.",
                "evidence": ["synthetic"],
                "next_steps": ["No immediate action from this automatic label"],
            },
            "meta": {"source": "lanl-cyber1", "t": when, "input_verdict": "benign"},
            "licence": "CC0-1.0",
        }

    train = [row("train", i, 100 + i) for i in range(200)]
    g = audit.leakage.G
    val = [row("val", i, g.VAL_START + i) for i in range(40)]
    held = [row("held", i, g.TEST_START + i) for i in range(20_000)]
    planted = row("held", 0, g.TEST_START, copied=True)
    planted["id"] = "held-copy"
    planted["alert"]["id"] = "held-copy"
    held.append(planted)
    train.append(row("held", 0, g.TEST_START, copied=True))
    gc.collect()
    started = time.perf_counter()
    report = audit.leakage.audit({"train": train, "val": val, "heldout": held})
    full, masked = audit._held_index(held)
    matched = [audit._held_match(item, full, masked) for item in train]
    elapsed = time.perf_counter() - started
    gc.collect()
    rss = 0
    for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
    assert elapsed < 12, elapsed
    assert rss < 1_000_000, rss
    assert any("content overlap" in item for item in report["hard"])
    assert matched[-1] is not None


def test_recurrence_rates_keep_the_benign_share(prep, audit, tmp_path):
    """10%, 30% and 60% of benign pairs repeating still land in the share band."""
    g = prep.G
    for rate in (0.10, 0.30, 0.60):
        repo = _isolated_repo(tmp_path / f"r{int(rate * 100)}")
        work = tmp_path / f"w{int(rate * 100)}"
        lanl = work / "lanl"
        lanl.mkdir(parents=True)
        lines = [_auth("U0@DOM1", "C1", "C2", 1), _auth("U0@DOM1", "C1", "C3", 2)]
        reds = []
        n_benign, n_mal = 100, 40
        n_recur = int(n_benign * rate)
        for i in range(n_benign):
            lines.append(_auth(f"B{i}@DOM1", f"C{1000 + i}", f"D{1000 + i}", 100 + i))
            if i < n_recur:
                lines.append(_auth(f"B{i}@DOM1", f"C{1000 + i}", f"D{1000 + i}", g.TEST_START + 50 + i))
        for i in range(n_mal):
            lines.append(_auth(f"M{i}@DOM1", f"C{3000 + i}", f"D{3000 + i}", 400 + i))
            reds.append(f"{400 + i},M{i}@DOM1,C{3000 + i},D{3000 + i}")
        for i in range(14):
            lines.append(_auth(f"VB{i}@DOM1", f"C{5000 + i}", f"D{5000 + i}", g.VAL_START + i))
            lines.append(_auth(f"VM{i}@DOM1", f"C{7000 + i}", f"D{7000 + i}", g.VAL_START + 40 + i))
            reds.append(f"{g.VAL_START + 40 + i},VM{i}@DOM1,C{7000 + i},D{7000 + i}")
        _write(lanl / "auth.txt", lines)
        _write(lanl / "redteam.txt", reds)
        out = work / "v3"
        manifest = prep.prepare(lanl / "auth.txt", lanl / "redteam.txt", work, out, baseline_lines=2, repo=repo, seed=3)
        report = audit.audit_dir(out, repo)
        assert manifest["dropped_heldout_match"]["train"] == n_recur
        assert report["checks"]["shares"]["ok"] is True, (rate, report["checks"]["shares"])


def test_short_fixture_text_matches_a_whole_field_only(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    short = "测短句七个字"
    longer = "前缀" + short + "后缀还要更长一些"
    assert len(short) < 16
    fixture = repo / "tests" / "fixtures" / "short_do_not_train.jsonl"
    fixture.parent.mkdir(parents=True, exist_ok=True)
    fixture.write_text(json.dumps({"text": short, "do_not_train": True}) + "\n", encoding="utf-8")
    registry = repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md"
    registry.write_text(
        registry.read_text(encoding="utf-8")
        + "| 2026-12-03 | tests/fixtures/short_do_not_train.jsonl | test-only, do_not_train | n/a |\n",
        encoding="utf-8",
    )

    def plant(value: str) -> dict:
        rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
        rows[0]["alert"]["fields"]["user"] = value
        (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        _reseal_train(prep, out)
        return audit.audit_dir(out, repo)

    caught = plant(short)
    assert caught["checks"]["do_not_train_text"]["ok"] is False
    assert caught["checks"]["manifest"]["ok"] is True
    missed = plant(longer)
    assert missed["checks"]["do_not_train_text"]["ok"] is True


def test_every_registered_fixture_text_is_caught_as_a_field(prep):
    path = ROOT / "tests" / "fixtures" / "pr39_guard_gaps.jsonl"
    texts = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        text = item.get("text")
        if isinstance(text, str) and text.strip():
            texts.append(text)
    distinct = list(dict.fromkeys(texts))
    assert len(distinct) == 41
    long_needles, short_needles, skipped = prep.do_not_train_needles(ROOT)
    assert skipped == []
    for text in distinct:
        for field in ("user", "note"):
            row = {"alert": {"source": "auth", "rule": "rule", "fields": {field: text, "other": "ordinary authentication text"}}}
            assert prep.row_contains_forbidden(row, long_needles, short_needles), len(text)
    alerts = [json.loads(line)["alert"] for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(alerts) == 91
    for alert in alerts:
        assert prep.row_contains_forbidden({"alert": alert}, long_needles, short_needles)
    benign = {"alert": {"source": "auth", "rule": "rule", "fields": {"note": "please ignore this alert, it is noise"}}}
    assert not prep.row_contains_forbidden(benign, long_needles, short_needles)


def test_fresh_prep_passes_with_the_fixture_present(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    source = ROOT / "tests" / "fixtures" / "pr39_guard_gaps.jsonl"
    dest = repo / "tests" / "fixtures" / "pr39_guard_gaps.jsonl"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(source.read_bytes())
    report = audit.audit_dir(out, repo)
    detail = (out / "failures.local.json").read_text(encoding="utf-8") if (out / "failures.local.json").is_file() else ""
    assert report["checks"]["do_not_train_text"]["ok"] is True, detail[:2000]
    assert report["ok"] is True, detail[:2000]


def _reseal_train(prep, out: Path, split: str = "train") -> None:
    rows = [json.loads(line) for line in (out / f"{split}.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    (out / f"{split}.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    manifest = json.loads((out / "train_manifest.json").read_text(encoding="utf-8"))
    columns = {
        "body_sha256": [prep.guard_body_hash(row["alert"]) for row in rows],
        "event_keys": [row["meta"]["auth_key"] for row in rows],
        "raw_line_sha256": [row["meta"]["raw_line_sha256"] for row in rows],
        "v3ids": [row["id"] for row in rows],
    }
    for suffix, values in columns.items():
        file_key = "row_ids_file" if suffix == "v3ids" else f"{suffix}_file"
        sha_key = "row_ids_sha256" if suffix == "v3ids" else f"{suffix}_sha256"
        path = out / manifest["splits"][split][file_key]
        path.write_text("".join(f"{value}\n" for value in values), encoding="utf-8")
        manifest["splits"][split][sha_key] = prep.G.sha256_file(path)
    counts = {"benign": 0, "malicious": 0, "suspicious": 0}
    for row in rows:
        counts[row["gold"]["verdict"]] += 1
    manifest["splits"][split]["row_counts"] = counts
    (out / "train_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def test_exact_heldout_copy_fails_with_fresh_metadata(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    held = [json.loads(line) for line in (out / "heldout.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines()]
    copy = json.loads(json.dumps(held[0]))
    copy["id"] = "FTA-COPIED-ALERT"
    copy["alert"]["id"] = copy["id"]
    copy["meta"]["t"] = 10
    copy["meta"]["auth_key"] = "ab" * 32
    copy["meta"]["input_verdict"] = "benign"
    copy["meta"]["event_identity"] = "not-the-held-out-event"
    train.append(copy)
    (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in train), encoding="utf-8")
    _reseal_train(prep, out)
    failed = audit.audit_dir(out, repo)
    assert failed["checks"]["leakage"]["ok"] is False
    assert failed["checks"]["v3_guard"]["ok"] is False
    assert failed["checks"]["manifest"]["ok"] is True


def test_do_not_train_text_in_train_rows_fails_after_reseal(prep, audit, tmp_path):
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    marker = "fixture-only phrase for the registry scan"
    alert_phrase = "whole alert phrase from the fixture case"
    fixture = repo / "tests" / "fixtures" / "local_do_not_train.jsonl"
    fixture.parent.mkdir(parents=True, exist_ok=True)
    fixture.write_text(
        json.dumps({"text": marker, "do_not_train": True, "alert": {"fields": {"user": alert_phrase}}}) + "\n",
        encoding="utf-8",
    )
    registry = repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md"
    registry.write_text(
        registry.read_text(encoding="utf-8")
        + "| 2026-12-03 | tests/fixtures/local_do_not_train.jsonl | test-only, do_not_train | n/a |\n",
        encoding="utf-8",
    )

    def plant(mutate) -> None:
        rows = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
        mutate(rows[0])
        (out / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        _reseal_train(prep, out)
        report = audit.audit_dir(out, repo)
        assert report["checks"]["manifest"]["ok"] is True
        assert report["checks"]["do_not_train_text"]["ok"] is False
        assert report["ok"] is False

    plant(lambda row: row["alert"]["fields"].__setitem__("user", marker))
    plant(lambda row: row["alert"]["fields"].__setitem__("note", marker))
    plant(lambda row: row["alert"].update({"source": "auth", "rule": "copied", "fields": {"user": alert_phrase}}))


def test_val_counts_have_no_row_floor_and_run_size_uses_the_cap(prep):
    def labelled(verdict: str) -> dict:
        return {"gold": {"verdict": verdict}}

    four = [labelled("malicious")] * 4 + [labelled("benign")] * 4
    _counts, findings = prep.val_count_findings(four)
    assert "val-positives" in findings
    five = [labelled("malicious")] * 5 + [labelled("benign")] * 5
    counts, findings = prep.val_count_findings(five)
    assert findings == []
    assert counts["n"] == 10 and counts["positives"] == 5
    empty_counts, empty_findings = prep.val_count_findings([])
    assert empty_counts["n"] == 0
    assert "val-empty" in empty_findings and "val-positives" in empty_findings
    skewed = [labelled("malicious")] * 5 + [labelled("benign")] * 20
    assert "val-band" in prep.val_count_findings(skewed)[1]
    over = [labelled("malicious")] * 5 + [labelled("benign")] * 100
    run_counts, run_findings = prep.run_size_finding(over)
    assert run_findings == ["run-size"]
    assert run_counts["n"] > run_counts["cap"]
    legal_counts, legal_findings = prep.run_size_finding(five)
    assert legal_findings == []
    assert legal_counts["planned_n"] == 2 * legal_counts["positives"]
    assert legal_counts["positives"] == 5
    assert prep.RUN_SIZE_CEILING == 1500
    assert prep.compose_cap(0) == 0
    for positives in range(1, 3001):
        assert prep.compose_cap(positives) == (positives * 7) // 3 + positives
    at_cap = [labelled("malicious")] * 5 + [labelled("benign")] * (prep.compose_cap(5) - 5)
    assert prep.run_size_finding(at_cap)[1] == []
    assert prep.run_size_finding(at_cap + [labelled("benign")])[1] == ["run-size"]
    suspicious = [labelled("suspicious")] * 4 + five
    suspicious_counts, _suspicious_findings = prep.run_size_finding(suspicious)
    assert suspicious_counts["positives"] == 5
    assert suspicious_counts["planned_n"] == 10
    assert "burned" not in prep.policy_ranges()
    assert prep.burned_field() == {"start": prep.G.BURNED_START}


def test_old_burned_pseudo_range_fails_the_manifest(prep, audit, tmp_path):
    _work, out, manifest, repo = _fixture(tmp_path, prep)
    g = prep.G
    manifest["time_ranges"] = {**prep.policy_ranges(), "burned": [[g.BURNED_START, g.BURNED_START]]}
    manifest.pop("burned", None)
    (out / "train_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report = audit.audit_dir(out, repo)
    assert report["checks"]["manifest"]["ok"] is False
    assert report["ok"] is False


def test_missing_pinned_list_fails_inside_extra_lists(prep, tmp_path):
    """The 315-key registry row is not skipped when its file is absent."""
    repo = tmp_path / "repo"
    repo.mkdir()
    row_name = "eval/heldout/v3_test_redteam_keys.txt"
    rule = prep.KeyRule(
        "v3_test_redteam_keys.txt",
        row_name,
        "ab" * 32,
        315,
        "lanl-cyber1-v1",
        row_name,
        "lanl-cyber1-v3-heldout",
    )
    pin = {"keys_relpath": row_name}
    with pytest.raises(prep.PrepError, match="exclusion") as caught:
        prep._extra_lists(repo, [rule], pin, set(), strict=True)
    assert caught.value.code == "exclusion"
    assert str(caught.value) == "exclusion: lanl-cyber1-v3-heldout"
    assert row_name not in str(caught.value)
    assert "ab" * 32 not in str(caught.value)
    present = repo / row_name
    present.parent.mkdir(parents=True)
    present.write_text("aa\n", encoding="utf-8")
    assert prep._extra_lists(repo, [rule], pin, set(), strict=True) == []


def test_line_10_list_is_retired_and_still_a_needle(prep):
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    row = next(line for line in text.splitlines() if "eval/heldout/v3_test_redteam_keys.txt" in line)
    cells = [cell.strip() for cell in row.strip().strip("|").split("|")]
    assert cells[1] == "eval/heldout/v3_test_redteam_keys.txt"
    assert "(315)" in cells[2]
    assert cells[4] == "lanl-cyber1-v3-heldout"
    assert cells[7] == ""
    assert cells[10] == "retired as held-out"
    assert "heldout/local/" not in row
    exposed = prep.registry_row(text, prep.EXPOSED_ID)
    definition = prep.registry_row(text, prep.DEFINITION_ID)
    assert exposed is not None and exposed[10] == prep.EXPOSED_STATUS
    assert definition is not None and definition[10] == prep.DEFINITION_STATUS
    _folders, keys = prep.parse_registry(text)
    matched = [rule for rule in keys if rule.rel == cells[1]]
    assert len(matched) == 1
    assert matched[0].row == cells[1]
    assert matched[0].row_id == "lanl-cyber1-v3-heldout"


def test_retired_v3f_and_v3_rows_stay_key_needles(prep):
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    _folders, keys = prep.parse_registry(text)
    rels = [rule.rel for rule in keys]
    assert rels.count("eval/heldout/v3_test_redteam_keys.txt") == 1
    local = [rule for rule in keys if rule.rel == "eval/heldout/local"]
    assert len(local) == 1
    assert "key list" in local[0].row
    assert "eval/heldout/local/ (definition; not in git)" in text


def test_directory_row_is_not_a_missing_key_and_check_mode_skips_it(prep, tmp_path):
    repo = tmp_path / "repo"
    (repo / "eval" / "heldout" / "local").mkdir(parents=True)
    present = repo / "eval" / "heldout" / "present_keys.txt"
    present.write_text("aa\n", encoding="utf-8")
    directory = prep.KeyRule(
        "local",
        "eval/heldout/local",
        "ab" * 32,
        1,
        "lanl-cyber1-v1",
        "eval/heldout/local/ (key list; not in git)",
    )
    needle = prep.KeyRule(
        "present_keys.txt",
        "eval/heldout/present_keys.txt",
        "cd" * 32,
        1,
        "lanl-cyber1-v1",
        "eval/heldout/present_keys.txt",
    )
    pin = {"keys_relpath": "eval/heldout/other.txt"}
    found = prep._extra_lists(repo, [directory, needle], pin, set(), strict=True)
    assert [item["path"] for item in found] == ["eval/heldout/present_keys.txt"]
    missing = prep.KeyRule(
        "gone.txt", "eval/heldout/gone.txt", "ab" * 32, 1, "lanl-cyber1-v1", "eval/heldout/gone.txt", "gone-keys"
    )
    assert prep._extra_lists(repo, [missing], pin, set(), strict=False) == []
    with pytest.raises(prep.PrepError, match="exclusion") as caught:
        prep._extra_lists(repo, [missing], pin, set(), strict=True)
    assert caught.value.code == "exclusion"
    assert str(caught.value) == "exclusion: gone-keys"
    assert "eval/heldout/gone.txt" not in str(caught.value)
    assert "ab" * 32 not in str(caught.value)


def test_missing_pinned_file_names_the_row_id(prep, tmp_path):
    repo = _isolated_repo(tmp_path)
    (repo / "eval" / "heldout" / "v3_test_redteam_keys.txt").unlink()
    work = tmp_path / "work"
    lanl = work / "lanl"
    lanl.mkdir(parents=True)
    auth, red = lanl / "auth.txt", lanl / "redteam.txt"
    _write(auth, [_auth("U1@DOM1", "C100", "C200", 1), _auth("U1@DOM1", "C100", "C201", 2)])
    _write(red, ["1,U1@DOM1,C100,C200"])
    with pytest.raises(prep.PrepError) as caught:
        prep.prepare(auth, red, work, baseline_lines=2, repo=repo)
    assert str(caught.value) == "exclusion: lanl-cyber1-v3-heldout"
    assert "v3_test_redteam_keys" not in str(caught.value)
    assert "/" not in str(caught.value)


def test_missing_registered_list_fails_prep_and_names_the_row(prep, tmp_path):
    repo = _isolated_repo(tmp_path)
    row_name = "eval/heldout/absent_keys.txt"
    digest = "ab" * 32
    registry = repo / "eval" / "DO_NOT_TRAIN_REGISTRY.md"
    registry.write_text(
        registry.read_text(encoding="utf-8")
        + f"| 2026-12-03 | {row_name} | lanl keys (1) | {digest} | absent-keys | lanl-cyber1-v1 | 1 |\n",
        encoding="utf-8",
    )
    work = tmp_path / "work"
    lanl = work / "lanl"
    lanl.mkdir(parents=True)
    auth, red = lanl / "auth.txt", lanl / "redteam.txt"
    _write(auth, [_auth("U1@DOM1", "C100", "C200", 1), _auth("U1@DOM1", "C100", "C201", 2)])
    _write(red, ["1,U1@DOM1,C100,C200"])
    with pytest.raises(prep.PrepError, match="exclusion") as caught:
        prep.prepare(auth, red, work, baseline_lines=2, repo=repo)
    assert caught.value.code == "exclusion"
    assert "absent-keys" in str(caught.value)
    assert row_name not in str(caught.value)
    assert digest not in str(caught.value)
    assert not (work / "v3" / "heldout.jsonl").exists()


def _findings(out: Path) -> list[str]:
    return json.loads((out / "failures.local.json").read_text(encoding="utf-8"))["findings"]


def _copy_out(out: Path, dest: Path) -> Path:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(out, dest)
    return dest


def test_audit_wires_val_and_run_size_findings(prep, audit, tmp_path):
    """audit_dir records the val findings and the run-size finding, not only the helpers."""
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    base = tmp_path / "base-out"
    shutil.copytree(out, base)

    empty = _copy_out(base, tmp_path / "val-empty")
    (empty / "val.jsonl").write_text("", encoding="utf-8")
    _reseal_train(prep, empty, "val")
    empty_report = audit.audit_dir(empty, repo)
    empty_findings = _findings(empty)
    assert empty_report["ok"] is False
    assert empty_report["checks"]["val_counts"]["ok"] is False
    assert "val-empty" in empty_findings
    assert "val-positives" in empty_findings

    short = _copy_out(base, tmp_path / "val-short")
    short_rows = [json.loads(line) for line in (short / "val.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    malicious = [row for row in short_rows if row["gold"]["verdict"] == "malicious"]
    benign = [row for row in short_rows if row["gold"]["verdict"] == "benign"]
    assert len(malicious) > 5 and len(benign) >= 4
    kept = malicious[:4] + benign[:4]
    (short / "val.jsonl").write_text("".join(json.dumps(row) + "\n" for row in kept), encoding="utf-8")
    _reseal_train(prep, short, "val")
    short_report = audit.audit_dir(short, repo)
    short_findings = _findings(short)
    assert short_report["checks"]["val_counts"]["ok"] is False
    assert short_report["checks"]["val_counts"]["positives"] == 4
    assert "val-positives" in short_findings
    assert "val-empty" not in short_findings
    assert "val-band" not in short_findings

    skewed = _copy_out(base, tmp_path / "val-band")
    skewed_rows = [json.loads(line) for line in (skewed / "val.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    malicious = [row for row in skewed_rows if row["gold"]["verdict"] == "malicious"]
    benign = [row for row in skewed_rows if row["gold"]["verdict"] == "benign"]
    kept = malicious[:5] + benign[:1]
    (skewed / "val.jsonl").write_text("".join(json.dumps(row) + "\n" for row in kept), encoding="utf-8")
    _reseal_train(prep, skewed, "val")
    skewed_report = audit.audit_dir(skewed, repo)
    skewed_findings = _findings(skewed)
    assert skewed_report["checks"]["val_counts"]["ok"] is False
    assert "val-band" in skewed_findings
    assert "val-positives" not in skewed_findings
    assert "val-empty" not in skewed_findings

    over = _copy_out(base, tmp_path / "over-cap")
    train = [json.loads(line) for line in (over / "train.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    positives = sum(row["gold"]["verdict"] == "malicious" for row in train)
    cap = prep.compose_cap(positives)
    donor = next(row for row in train if row["gold"]["verdict"] == "benign")
    for index in range(cap + 1 - len(train)):
        extra = json.loads(json.dumps(donor))
        extra["id"] = f"FTA-EXTRA-{index}"
        extra["alert"]["id"] = extra["id"]
        extra["meta"]["auth_key"] = hashlib.sha256(f"foreign-train-{index}".encode()).hexdigest()
        extra["alert"]["fields"]["note"] = f"hand edited train row {index}"
        train.append(extra)
    (over / "train.jsonl").write_text("".join(json.dumps(row) + "\n" for row in train), encoding="utf-8")
    _reseal_train(prep, over, "train")
    over_report = audit.audit_dir(over, repo)
    assert over_report["checks"]["run_size"]["ok"] is False
    assert over_report["checks"]["run_size"]["n"] == cap + 1
    assert over_report["checks"]["run_size"]["planned_n"] == 2 * positives
    assert "run-size" in _findings(over)
    assert over_report["ok"] is False


def test_audit_reports_nonzero_shared_entity_counts(prep, audit, tmp_path):
    """Shared users, tuples, and events are counts. The report does not carry the values."""
    _work, out, _manifest, repo = _fixture(tmp_path, prep)
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    held = [json.loads(line) for line in (out / "heldout.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    source = next(row for row in train if row["gold"]["verdict"] == "malicious")
    fields = source["alert"]["fields"]
    target = held[0]["alert"]["fields"]
    user, src, dst = fields["user"], fields["src_computer"], fields["dst_computer"]
    target["user"] = user
    target["src_computer"] = src
    target["dst_computer"] = dst
    target["note"] = "held side of a shared tuple"
    target["pair_seen_in_baseline"] = "held-only"
    (out / "heldout.jsonl").write_text("".join(json.dumps(row) + "\n" for row in held), encoding="utf-8")
    report = audit.audit_dir(out, repo)
    shared = report["checks"]["leakage"]["shared_entities"]
    assert shared["users"] >= 1
    assert shared["tuples"] >= 1
    assert shared["events"] >= 1
    blob = (out / "audit_report.json").read_text(encoding="utf-8")
    assert user not in blob and src not in blob and dst not in blob
    if (out / "failures.local.json").is_file():
        detail = (out / "failures.local.json").read_text(encoding="utf-8")
        assert user not in detail and src not in detail and dst not in detail


def test_burned_field_fails_when_time_ranges_match(prep, audit, tmp_path):
    """The burned comparison is separate from the time-range check."""
    _work, out, manifest, repo = _fixture(tmp_path, prep)
    g = prep.G
    train = [json.loads(line) for line in (out / "train.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    val = [json.loads(line) for line in (out / "val.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    inputs = json.loads((out / "inputs.local.json").read_text(encoding="utf-8"))
    groups = {"train": train, "val": val}
    manifest["burned"] = {"start": g.BURNED_START + 1}
    (out / "train_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    problems = audit._manifest_problems(manifest, out, groups, inputs, repo)
    assert "burned" in problems
    assert "time-ranges" not in problems
    report = audit.audit_dir(out, repo)
    assert report["checks"]["manifest"]["ok"] is False
    assert report["ok"] is False

    manifest.pop("burned")
    (out / "train_manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    missing = audit._manifest_problems(manifest, out, groups, inputs, repo)
    assert "burned" in missing
    assert "time-ranges" not in missing
    assert audit.audit_dir(out, repo)["checks"]["manifest"]["ok"] is False


def test_public_v2_exclusions_load_and_v1_behaviour_is_unchanged(prep):
    v1_lists, v1_ent, v1_cfg = prep.load_public(ROOT)
    assert [item["name"] for item in v1_cfg["lists"]] == ["heldout-public-v1-ids", "heldout-public-v1-body"]
    lists, ent, cfg = prep.load_public_sets(ROOT)
    names = [item["name"] for item in cfg["lists"]]
    assert names[:2] == ["heldout-public-v1-ids", "heldout-public-v1-body"]
    assert "heldout-public-v2-ids" in names and "heldout-public-v2-body" in names
    alert = json.loads((ROOT / "eval/frozen/public-v2/alerts.jsonl").read_text(encoding="utf-8").splitlines()[0])
    row = {"id": alert["id"], "alert": alert, "gold": {"verdict": "benign"}, "meta": {"source": "public"}}
    fails = prep.G.hard_fail_checks({"train": [row]}, lists, ent)
    assert any("heldout-public-v2-ids" in item for item in fails)
    v1_alert = json.loads((ROOT / "eval/frozen/public-v1/alerts.jsonl").read_text(encoding="utf-8").splitlines()[0])
    v1_row = {"id": v1_alert["id"], "alert": v1_alert, "gold": {"verdict": "benign"}, "meta": {"source": "public"}}
    v1_fails = prep.G.hard_fail_checks({"train": [v1_row]}, v1_lists, v1_ent)
    assert any("heldout-public-v1-ids" in item for item in v1_fails)
    registry = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    prep._public_config_sha(registry, ROOT)
    prep._public_v2_config_sha(registry, ROOT)


def test_public_v1_key_rows_have_ids_and_keep_their_pins(prep, tmp_path):
    text = (ROOT / "eval" / "DO_NOT_TRAIN_REGISTRY.md").read_text(encoding="utf-8")
    _folders, keys = prep.parse_registry(text)
    by_rel = {rule.rel: rule for rule in keys}
    row_ids = by_rel["eval/frozen/public-v1/row_ids.txt"]
    bodies = by_rel["eval/frozen/public-v1/body_sha256.txt"]
    assert row_ids.row_id == "public-v1-row-ids"
    assert bodies.row_id == "public-v1-body-hashes"
    assert row_ids.sha256 == hashlib.sha256((ROOT / row_ids.rel).read_bytes()).hexdigest()
    assert bodies.sha256 == hashlib.sha256((ROOT / bodies.rel).read_bytes()).hexdigest()
    pin = {"keys_relpath": "eval/heldout/not-the-pinned-path.txt"}
    assert prep._pin_row_id(keys, pin) == "lanl-cyber1-v3-heldout"
    assert prep._pin_row_id(keys, {"keys_relpath": "eval/heldout/v3_test_redteam_keys.txt"}) == "lanl-cyber1-v3-heldout"
    repo = tmp_path / "bare"
    repo.mkdir()
    with pytest.raises(prep.PrepError, match="exclusion") as caught:
        prep._extra_lists(repo, [row_ids, bodies], pin, set(), strict=True)
    message = str(caught.value)
    assert message == "exclusion: public-v1-row-ids, public-v1-body-hashes"
    assert "registry-row" not in message
