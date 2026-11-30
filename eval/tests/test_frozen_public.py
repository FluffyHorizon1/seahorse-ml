"""The committed public-v1 files are exactly what the generator emits."""

from pathlib import Path

from triton_eval.frozen_public import build_release

ROOT = Path(__file__).resolve().parents[2]


def test_committed_release_matches_generator():
    for rel, text in build_release().items():
        assert (ROOT / rel).read_text(encoding="utf-8") == text, rel
