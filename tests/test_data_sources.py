"""The readable licence view is generated from the single register."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _render():
    return _load("render_data_sources", ROOT / "scripts" / "render_data_sources.py")


def _audit():
    return _load("audit_leakage_register", ROOT / "finetune" / "v3" / "audit_leakage.py")


def test_data_sources_view_matches_the_register():
    mod = _render()
    reg = json.loads((ROOT / "docs" / "audits" / "dataset_sources.json").read_text(encoding="utf-8"))
    view = (ROOT / "docs" / "data-sources.md").read_text(encoding="utf-8")
    assert view == mod.render(reg)
    unsw = next(src for src in reg["sources"] if src["id"] == "unsw-nb15")
    assert unsw["fine_tune"] == "deny" and unsw["verdict"] == "exclude"
    assert unsw["permission"] == "owner reports author permission; excluded until Legal files written evidence"
    assert _audit().register_errors(reg) == []
    for src in reg["sources"]:
        for key in ("origin_url", "version", "sha256", "licence", "licence_url", "attribution", "verdict"):
            assert str(src.get(key) or "").strip(), (src["id"], key)
