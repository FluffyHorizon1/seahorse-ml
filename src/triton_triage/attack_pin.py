"""Pinned MITRE ATT&CK Enterprise STIX release.

The bundle itself is not stored in this repository. ``scripts/fetch_attack.py`` downloads the URL in
``src/triton_triage/data/attack_pin.json`` and refuses to build an index unless the sha256 matches.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

PIN_FILENAME = "attack_pin.json"
VERSION_RE = re.compile(r"^\d+\.\d+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# The unversioned file on the default branch moves whenever ATT&CK publishes. Never pin it.
UNPINNED_MASTER_SUFFIX = "/master/enterprise-attack/enterprise-attack.json"


def pin_path() -> Path:
    return Path(__file__).resolve().parent / "data" / PIN_FILENAME


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def validate_pin(pin: dict) -> None:
    """Raise ValueError if a pin is missing fields or still tracks the moving default branch."""
    version = str(pin.get("version", ""))
    url = str(pin.get("url", ""))
    digest = str(pin.get("sha256", "")).lower()
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"ATT&CK pin version {version!r} is not a major.minor release")
    if not SHA256_RE.fullmatch(digest):
        raise ValueError("ATT&CK pin sha256 must be 64 lowercase hex characters")
    if not url.startswith("https://"):
        raise ValueError("ATT&CK pin URL must be https")
    if url.endswith(UNPINNED_MASTER_SUFFIX) or UNPINNED_MASTER_SUFFIX in url:
        raise ValueError("ATT&CK pin must name a released bundle, not the moving master file")
    if version not in url:
        raise ValueError(f"ATT&CK pin URL must contain the release version {version}")
    if "bytes" in pin and (not isinstance(pin["bytes"], int) or pin["bytes"] <= 0):
        raise ValueError("ATT&CK pin bytes must be a positive integer")


def load_pin(path: str | Path | None = None) -> dict:
    p = Path(path) if path else pin_path()
    pin = json.loads(p.read_text(encoding="utf-8"))
    validate_pin(pin)
    pin["sha256"] = pin["sha256"].lower()
    return pin


def verify_file(path: str | Path, expected_sha256: str, expected_bytes: int | None = None) -> str:
    """Return the sha256 of ``path`` or raise ValueError. Does not download."""
    p = Path(path)
    digest = sha256_file(p)
    expect = expected_sha256.lower()
    if digest != expect:
        raise ValueError(f"ATT&CK checksum mismatch for {p.name}: {digest} != {expect}")
    if expected_bytes is not None and p.stat().st_size != expected_bytes:
        raise ValueError(f"ATT&CK size mismatch for {p.name}: {p.stat().st_size} != {expected_bytes}")
    return digest
