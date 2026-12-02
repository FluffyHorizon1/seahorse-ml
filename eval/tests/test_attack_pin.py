"""Eval downloads use the same ATT&CK pin as scripts/fetch_attack.py. No network."""

import hashlib
import sys
from pathlib import Path

import pytest
from triton_eval.attack import attack_pin_module, fetch_catalog, fetch_target

REPO = Path(__file__).resolve().parents[2]


def test_default_fetch_target_is_the_pinned_release():
    target = fetch_target()
    assert target["version"] == "20.1"
    assert target["sha256"] == "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
    assert "/v20.1/" in target["url"]
    assert "master/enterprise-attack/enterprise-attack.json" not in target["url"]


def test_other_versions_need_a_checksum():
    with pytest.raises(ValueError, match="sha256"):
        fetch_target(version="19.1")
    pinned = fetch_target(version="20.1")
    other = fetch_target(version="19.1", sha256="ab" * 32)
    assert pinned["url"].endswith("enterprise-attack-20.1.json")
    assert "/v19.1/" in other["url"]
    assert other["sha256"] == "ab" * 32


def test_fetch_catalog_imports_when_the_package_is_not_installed(monkeypatch, tmp_path):
    """A bare import of triton_triage must not run before the checkout fallback."""
    blob = (REPO / "tests" / "fixtures" / "mini-attack.json").read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    src = str(REPO / "src")
    saved_modules = {
        name: sys.modules.pop(name) for name in list(sys.modules) if name == "triton_triage" or name.startswith("triton_triage.")
    }
    saved_path = list(sys.path)
    sys.path = [p for p in sys.path if p != src]

    class _Missing:
        def find_spec(self, fullname, path, target=None):
            if fullname == "triton_triage" or fullname.startswith("triton_triage."):
                if src not in sys.path:
                    raise ImportError("seahorse-ml is not installed")
            return None

    sys.meta_path.insert(0, _Missing())

    def fake_retrieve(url, dest):
        Path(dest).write_bytes(blob)

    monkeypatch.setattr("triton_eval.attack.urllib.request.urlretrieve", fake_retrieve)
    try:
        cat = fetch_catalog(tmp_path, version="0.1", sha256=digest, url="https://example.invalid/v0.1/enterprise-attack-0.1.json")
    finally:
        sys.meta_path.pop(0)
        sys.path[:] = saved_path
        sys.modules.update(saved_modules)
    assert cat.version == "test-1"
    assert attack_pin_module().verify_file(tmp_path / "enterprise-attack-0.1.json", digest) == digest
