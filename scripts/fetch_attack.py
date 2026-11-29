#!/usr/bin/env python3
"""Download the official MITRE ATT&CK Enterprise STIX bundle and build Triton's compact index.

ATT&CK data is (c) The MITRE Corporation, used under the ATT&CK Terms of Use:
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""

import argparse
import pathlib
import subprocess
import sys
import urllib.request

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

ap = argparse.ArgumentParser()
ap.add_argument("--dir", default="data")
ap.add_argument("--url", default=URL, help="pin a specific release, e.g. .../enterprise-attack-17.1.json")
a = ap.parse_args()
d = pathlib.Path(a.dir)
d.mkdir(parents=True, exist_ok=True)
stix = d / "enterprise-attack.json"
print(f"downloading {a.url}")
urllib.request.urlretrieve(a.url, stix)
sys.exit(
    subprocess.call(
        [sys.executable, "-m", "triton_triage.cli", "build-index", "--stix", str(stix), "--out", str(d / "attack_index.json")]
    )
)
