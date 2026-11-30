#!/usr/bin/env python3
"""Download the pinned MITRE ATT&CK Enterprise STIX bundle and build Triton's compact index.

The default URL and sha256 live in ``src/triton_triage/data/attack_pin.json`` (a released tag, not the
moving ``master`` branch). ATT&CK data is not committed. Used under the ATT&CK Terms of Use:
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

To move the pin, download a released ``enterprise-attack-<version>.json`` from a tag, record the
version, URL and ``sha256sum`` in the pin file, and do not commit the bundle. Passing ``--url``
requires ``--sha256``.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path


def _imports():
    try:
        from triton_triage.attack import AttackIndex
        from triton_triage.attack_pin import load_pin, verify_file
    except ImportError:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from triton_triage.attack import AttackIndex
        from triton_triage.attack_pin import load_pin, verify_file
    return AttackIndex, load_pin, verify_file


def main(argv: list[str] | None = None) -> int:
    AttackIndex, load_pin, verify_file = _imports()
    ap = argparse.ArgumentParser(description="Download the pinned ATT&CK STIX release and build an index")
    ap.add_argument("--dir", default="data")
    ap.add_argument("--pin", help="pin file (default: the copy shipped with triton_triage)")
    ap.add_argument("--url", help="override the pin URL; requires --sha256")
    ap.add_argument("--sha256", help="expected sha256 of the bundle (required with --url)")
    a = ap.parse_args(argv)

    pin = load_pin(a.pin)
    url = a.url or pin["url"]
    if a.url and a.url != pin["url"] and not a.sha256:
        print("checksum required: pass --sha256 when overriding --url", file=sys.stderr)
        return 2
    expect = (a.sha256 or pin["sha256"]).lower()
    expect_bytes = pin.get("bytes") if url == pin["url"] and not a.sha256 else None

    d = Path(a.dir)
    d.mkdir(parents=True, exist_ok=True)
    stix = d / "enterprise-attack.json"
    print(f"downloading ATT&CK {pin['version'] if url == pin['url'] else 'custom'} {url}")
    try:
        urllib.request.urlretrieve(url, stix)
        digest = verify_file(stix, expect, expect_bytes)
    except Exception as e:
        if stix.exists():
            stix.unlink()
        print(f"ATT&CK download rejected: {e}", file=sys.stderr)
        return 1

    idx = AttackIndex.from_stix(stix)
    if url == pin["url"] and idx.version != pin["version"]:
        # Do not write an index triage could load. The downloaded bundle stays for inspection.
        print(
            f"index version {idx.version!r} does not match pin {pin['version']!r}; not writing an index",
            file=sys.stderr,
        )
        return 1
    out = d / "attack_index.json"
    idx.to_json(out)
    # Record the URL, version and checksum that were actually used, not a copy of the shipped pin.
    provenance = {
        "bytes": stix.stat().st_size,
        "digest": digest,
        "sha256": expect,
        "url": url,
        "version": idx.version,
    }
    (d / "attack_pin.json").write_text(json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"verified sha256 {digest}")
    print(f"ATT&CK {idx.version}: {len(idx.t)} techniques -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
