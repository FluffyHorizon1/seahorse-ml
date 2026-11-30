"""Eval downloads use the same ATT&CK pin as scripts/fetch_attack.py. No network."""

import pytest
from triton_eval.attack import fetch_target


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
