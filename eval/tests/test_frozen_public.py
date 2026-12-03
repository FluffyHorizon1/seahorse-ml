"""The committed public-v1 files are exactly what the generator emits."""

from pathlib import Path

from triton_eval.frozen_public import build_release

ROOT = Path(__file__).resolve().parents[2]


def test_committed_release_matches_generator():
    """Raw bytes, including LF line endings. Text mode would hide a CRLF checkout."""
    for rel, text in build_release().items():
        assert (ROOT / rel).read_bytes() == text.encode("utf-8"), rel
