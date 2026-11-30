"""CI gate for the dataset licence inventory. Offline: no network."""

import importlib.util
import socket
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_dataset_licences.py"


def load():
    spec = importlib.util.spec_from_file_location("check_dataset_licences", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def refuse(*a, **k):
        raise RuntimeError("network access is not allowed in unit tests")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def src(sid, *, verdict="ok", fine_tune="allow", mention="allowed", **extra):
    row = {
        "id": sid,
        "name": sid,
        "licence": "test",
        "licence_url": "https://example.com/licence",
        "fine_tune": fine_tune,
        "attribution": "none",
        "verdict": verdict,
        "mention": mention,
        "status": "in-use",
        "aliases": [sid],
        "detect": [],
        "path_tokens": [],
        "card": sid,
    }
    row.update(extra)
    return row


def test_module_exports_checker():
    mod = load()
    assert callable(mod.problems)


def test_unlisted_declaration_fails():
    mod = load()
    inv = {"sources": [src("lanl-cyber1")]}
    # Split so this test file does not itself declare the id.
    declaration = "DATASET_" + 'ID = "brand-new-corpus"'
    files = {"finetune/v3/prep_v3.py": declaration + "\n"}
    bad = mod.problems(files, inv)
    assert any("unlisted" in b and "brand-new-corpus" in b for b in bad)


def test_listed_ok_declaration_passes():
    mod = load()
    inv = {"sources": [src("lanl-cyber1")]}
    files = {"eval/triton_eval/lanl.py": 'DATASET_ID = "lanl-cyber1"\n'}
    assert mod.problems(files, inv) == []


def test_excluded_source_cannot_be_declared():
    mod = load()
    needle = "unsw-" + "nb15"
    inv = {
        "sources": [
            src("lanl-cyber1"),
            src(needle, verdict="exclude", fine_tune="deny", mention="audit-only", detect=[needle], path_tokens=[needle]),
        ]
    }
    marker = "source-" + "id: " + needle
    files = {"finetune/v3/prep_v3.py": marker + "\n"}
    bad = mod.problems(files, inv)
    assert any(needle in b and "exclude" in b for b in bad)


def test_audit_only_mention_outside_the_audit_fails():
    mod = load()
    needle = "UNSW-" + "NB15"
    pattern = "(?i)unsw-" + "nb15"
    token = "unsw-" + "nb15"
    inv = {
        "sources": [
            src(
                token,
                verdict="exclude",
                fine_tune="deny",
                mention="audit-only",
                detect=[pattern],
                path_tokens=[token],
            )
        ]
    }
    bad = mod.problems({"notes/readme.md": f"download {needle} for the detector\n"}, inv)
    assert any(token in b for b in bad)
    assert mod.problems({"docs/audits/dataset-licence-audit.md": f"watchlist {needle}\n"}, inv) == []


def test_needs_review_declaration_fails_and_prose_mention_can_be_allowed():
    mod = load()
    inv = {
        "sources": [
            src(
                "sigmahq-rules",
                verdict="needs-owner-legal-review",
                fine_tune="review",
                mention="allowed",
                aliases=["sigmahq-rules", "sigma-rules"],
            )
        ]
    }
    declaration = '"dataset"' + ': "sigma-rules"'
    bad = mod.problems({"README.md": declaration + "\n"}, inv)
    assert any("sigma-rules" in b for b in bad)
    assert mod.problems({"README.md": "Sigma rules are licensed by their authors.\n"}, inv) == []


def test_new_finetune_file_must_declare_an_allowed_source():
    mod = load()
    inv = {"sources": [src("lanl-cyber1")]}
    missing = mod.problems({"finetune/v3/prep_v3.py": "def main():\n    pass\n"}, inv)
    assert any("source-id" in b for b in missing)
    ok_marker = "source-" + "id: lanl-cyber1\n"
    ok = mod.problems({"finetune/v3/prep_v3.py": ok_marker}, inv)
    assert ok == []
    denied_marker = ok_marker + "source-" + "id: secret-corpus\n"
    denied = mod.problems({"finetune/v3/prep_v3.py": denied_marker}, inv)
    assert any("unlisted" in b and "secret-corpus" in b for b in denied)


def test_review_source_path_token_fails():
    mod = load()
    sid = "cic-" + "ids2017"
    other = "cic" + "ids2017"
    inv = {
        "sources": [
            src(
                sid,
                verdict="needs-owner-legal-review",
                fine_tune="review",
                mention="audit-only",
                path_tokens=[sid, other],
                detect=[],
            )
        ]
    }
    bad = mod.problems({"data/" + sid + "/flows.csv": "a,b\n"}, inv)
    assert any(sid in b for b in bad)


def test_eval_only_manifest_is_allowed_and_training_declaration_is_not():
    mod = load()
    sid = "triton-heldout-public"
    inv = {
        "sources": [
            src("lanl-cyber1"),
            src(sid, verdict="exclude", fine_tune="deny", status="eval-only", mention="allowed"),
        ]
    }
    manifest = '{"dataset": "' + sid + '"}\n'
    assert mod.problems({"eval/frozen/public-v1/manifest.json": manifest}, inv) == []
    assert mod.problems({"tests/test_frozen_heldout.py": manifest}, inv) == []
    bad = mod.problems({"finetune/v3/prep_v3.py": manifest}, inv)
    assert any("exclude" in b and sid in b for b in bad)
    assert mod.problems({"finetune/v3/exclusions.public.json": "{}\n"}, inv) == []


def test_repo_inventory_is_clean_and_documents_match():
    mod = load()
    bad = mod.problems(mod.tracked_files(ROOT), mod.load_inventory(ROOT / "docs" / "audits" / "dataset_sources.json"))
    assert bad == [], bad
    gaps = mod.documentation_gaps(ROOT)
    assert gaps == [], gaps
