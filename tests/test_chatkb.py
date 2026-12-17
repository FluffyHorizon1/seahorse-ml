"""Triton Chat knowledge pack: checksums, no held-out rows, no bundled STIX or Sigma bodies."""

import json
from pathlib import Path

import pytest

from triton_triage.attack import AttackIndex
from triton_triage.chatkb import KnowledgePackError, load_pack, sigma_titles, technique_cards

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "chatkb"


def test_committed_pack_loads_and_stays_product_text():
    pack = load_pack(PACK)
    assert pack.advisory is True
    assert {doc.path for doc in pack.documents} == {
        "product/what-triton-does.md",
        "product/advisory-only.md",
    }
    for doc in pack.documents:
        assert doc.licence == "Apache-2.0"
        assert doc.kind == "product"
        assert "HPUB-V1-" not in doc.text
        assert "BEGIN OPENSSH PRIVATE KEY" not in doc.text
    manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["attack"]["bundled"] is False
    assert manifest["sigma"]["bundled"] is False


def test_checksum_mismatch_and_path_escape_fail(tmp_path: Path):
    docs = tmp_path / "product"
    docs.mkdir()
    body = docs / "note.md"
    body.write_text("product note\n", encoding="utf-8")
    manifest = {
        "advisory": True,
        "documents": [
            {
                "path": "product/note.md",
                "sha256": "0" * 64,
                "licence": "Apache-2.0",
                "kind": "product",
            }
        ],
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(KnowledgePackError, match="checksum"):
        load_pack(tmp_path)
    manifest["documents"][0]["path"] = "../note.md"
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(KnowledgePackError, match="escapes"):
        load_pack(tmp_path)


def test_technique_cards_omit_descriptions():
    index = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")
    cards = technique_cards(index)
    assert cards
    assert all(set(card) == {"id", "name", "tactics"} for card in cards)
    blob = json.dumps(cards)
    assert "Adversaries may abuse" not in blob
    assert any(card["id"] == "T1059" for card in cards)


def test_sigma_titles_keep_author_and_drop_the_body(tmp_path: Path):
    good = tmp_path / "good.yml"
    good.write_text(
        "title: Lab backup completed\nauthor: Secured Cyber Solutions\n"
        "license: Detection Rule License 1.1\n"
        "detection:\n  selection:\n    CommandLine: lab\n",
        encoding="utf-8",
    )
    bad = tmp_path / "missing.yml"
    bad.write_text("title: No author and no notice\ndetection:\n  selection:\n    x: 1\n", encoding="utf-8")
    found = sigma_titles(tmp_path)
    assert found["skipped"] == 1
    assert found["records"] == [
        {
            "title": "Lab backup completed",
            "author": "Secured Cyber Solutions",
            "license": "DRL-1.1",
            "file": "good.yml",
        }
    ]
    assert "CommandLine" not in json.dumps(found)
