"""The readable licence view is generated from the single register."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _render():
    spec = importlib.util.spec_from_file_location("render_data_sources", ROOT / "scripts" / "render_data_sources.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_data_sources_view_matches_the_register():
    mod = _render()
    reg = json.loads((ROOT / "docs" / "audits" / "dataset_sources.json").read_text(encoding="utf-8"))
    view = (ROOT / "docs" / "data-sources.md").read_text(encoding="utf-8")
    assert view == mod.render(reg)
    unsw = next(src for src in reg["sources"] if src["id"] == "unsw-nb15")
    assert unsw["fine_tune"] == "allow" and unsw["verdict"] == "ok"
    assert unsw["permission"] == "written permission from authors, held by owner, 30 Nov 2026"
    assert "MilCIS" in unsw["attribution"] and "KDD99" in unsw["attribution"]
    for src in reg["sources"]:
        for key in ("origin_url", "version", "sha256"):
            assert str(src.get(key) or "").strip(), src["id"]
