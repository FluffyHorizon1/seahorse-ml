"""The ATT&CK pin is a released bundle plus a checksum. These tests never download it."""

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from triton_triage.attack_pin import load_pin, pin_path, validate_pin, verify_file

ROOT = Path(__file__).resolve().parents[1]
FETCH = ROOT / "scripts" / "fetch_attack.py"


def _fetch():
    spec = importlib.util.spec_from_file_location("fetch_attack_script", FETCH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_shipped_pin_is_a_released_bundle():
    pin = load_pin()
    assert pin["version"] == "20.1"
    assert pin["sha256"] == "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
    assert pin["bytes"] == 55277605
    assert "/v20.1/" in pin["url"]
    assert pin["url"].endswith("enterprise-attack-20.1.json")
    assert "master/enterprise-attack/enterprise-attack.json" not in pin["url"]
    assert pin_path().is_file()


def test_pin_rejects_moving_master_url():
    pin = load_pin()
    pin["url"] = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
    with pytest.raises(ValueError, match="master"):
        validate_pin(pin)


def test_verify_file_accepts_and_rejects(tmp_path):
    blob = b'{"objects":[]}'
    digest = hashlib.sha256(blob).hexdigest()
    good = tmp_path / "enterprise-attack.json"
    good.write_bytes(blob)
    assert verify_file(good, digest, len(blob)) == digest
    with pytest.raises(ValueError, match="checksum"):
        verify_file(good, "0" * 64)
    with pytest.raises(ValueError, match="size"):
        verify_file(good, digest, len(blob) + 1)


def test_fetch_script_rejects_a_bad_download(tmp_path, monkeypatch):
    fetch = _fetch()

    def fake_retrieve(url, dest):
        Path(dest).write_bytes(b"not the stix bundle")

    monkeypatch.setattr(fetch.urllib.request, "urlretrieve", fake_retrieve)
    assert fetch.main(["--dir", str(tmp_path)]) == 1
    assert not (tmp_path / "enterprise-attack.json").exists()
    assert not (tmp_path / "attack_index.json").exists()


def test_fetch_script_builds_index_when_checksum_matches(tmp_path, monkeypatch):
    fetch = _fetch()
    stix = {
        "type": "bundle",
        "id": "bundle--pin-test",
        "objects": [
            {"type": "x-mitre-collection", "id": "x-mitre-collection--pin", "x_mitre_version": "0.1"},
            {
                "type": "attack-pattern",
                "id": "attack-pattern--pin",
                "name": "PowerShell",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
            },
        ],
    }
    blob = json.dumps(stix).encode()
    digest = hashlib.sha256(blob).hexdigest()
    url = "https://example.invalid/enterprise-attack-0.1.json"
    pin = {"version": "0.1", "url": url, "sha256": digest, "bytes": len(blob)}
    pin_file = tmp_path / "pin.json"
    pin_file.write_text(json.dumps(pin), encoding="utf-8")

    def fake_retrieve(got_url, dest):
        assert got_url == url
        Path(dest).write_bytes(blob)

    monkeypatch.setattr(fetch.urllib.request, "urlretrieve", fake_retrieve)
    out = tmp_path / "out"
    assert fetch.main(["--dir", str(out), "--pin", str(pin_file)]) == 0
    idx = json.loads((out / "attack_index.json").read_text(encoding="utf-8"))
    assert idx["version"] == "0.1"
    assert "T1059.001" in idx["techniques"]


def test_url_override_without_checksum_is_refused(tmp_path):
    fetch = _fetch()
    assert fetch.main(["--dir", str(tmp_path), "--url", "https://example.invalid/other.json"]) == 2
