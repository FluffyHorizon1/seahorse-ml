from pathlib import Path

import pytest

from triton_triage.attack import AttackIndex

FIX = Path(__file__).parent / "fixtures" / "mini-attack.json"


@pytest.fixture(scope="module")
def idx():
    return AttackIndex.from_stix(FIX)


def test_load(idx):
    assert idx.version == "test-1"
    assert idx.t["T1059.001"].name == "PowerShell"
    assert idx.t["T1086"].revoked_by == "T1059.001"


@pytest.mark.parametrize(
    "raw,status,kept",
    [
        ("T1059.001", "valid", "T1059.001"),
        ("t1059.001 - PowerShell", "valid", "T1059.001"),
        ("T1086", "replaced", "T1059.001"),
        ("T1059.999", "replaced", "T1059"),
        ("T1064", "deprecated", None),
        ("T1999", "unknown", None),
        ("T0001", "unknown", None),
        ("PowerShell", "malformed", None),
    ],
)
def test_validate_one(idx, raw, status, kept):
    v = idx.validate_one(raw)
    assert v.status == status
    assert v.id == kept


def test_validate_dedupes_and_caps(idx):
    kept, rep = idx.validate(["T1086", "T1059.001", "T1064", "T1110", "T1490"], max_items=2)
    assert kept == ["T1059.001", "T1110"]
    assert len(rep) == 5


def test_search_and_roundtrip(idx, tmp_path):
    top = idx.search("vssadmin delete shadows /all /quiet", k=3)
    assert top and top[0][0].id == "T1490"
    assert all(not t.revoked and not t.deprecated for t, _ in idx.search("powershell scripting", 10))
    p = tmp_path / "idx.json"
    idx.to_json(p)
    again = AttackIndex.from_json(p)
    assert again.validate_one("T1086").id == "T1059.001"
    assert "T1490 Inhibit System Recovery" in again.candidates_block("shadow copies vssadmin", 2)
