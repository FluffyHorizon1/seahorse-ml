"""The model-card stub is generated from the licence register and names no base model."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BANNED = ("ollama", "openai", "gpt-", "claude", "llama")


def _render():
    path = ROOT / "scripts" / "render_model_card.py"
    spec = importlib.util.spec_from_file_location("render_model_card", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_model_card_matches_the_register_and_excludes_encumbering_sources():
    mod = _render()
    reg = json.loads((ROOT / "docs" / "audits" / "dataset_sources.json").read_text(encoding="utf-8"))
    text = (ROOT / "docs" / "model-card.md").read_text(encoding="utf-8")
    assert text == mod.render(reg)
    assert "not a published product claim" in text
    lowered = text.lower()
    for word in BANNED:
        assert word not in lowered
    for src in reg["sources"]:
        assert f"`{src['id']}`" in text
        if src["fine_tune"] != "allow" or src["verdict"] != "ok":
            assert f"- `{src['id']}`" in text
    unsw = next(src for src in reg["sources"] if src["id"] == "unsw-nb15")
    assert unsw["fine_tune"] == "deny" and unsw["verdict"] == "exclude"
    held = next(src for src in reg["sources"] if src["id"] == "triton-heldout-public")
    assert held["fine_tune"] == "deny"
