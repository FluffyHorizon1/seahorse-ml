"""Write docs/data-sources.md from the licence register.

The register is docs/audits/dataset_sources.json. This view is generated from it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / "docs" / "audits" / "dataset_sources.json"
OUT = ROOT / "docs" / "data-sources.md"

LANL = """\
The download page https://csr.lanl.gov/data/cyber1/ shows a CC0 mark
(https://i.creativecommons.org/p/zero/1.0/) and prints this dedication:

> To the extent possible under law, Los Alamos National Laboratory has waived all copyright
> and related or neighboring rights to Comprehensive, Multi-Source Cyber-Security Events.
> This work is published from: United States.

That dedication is the CC0 1.0 waiver statement. The badge is CC0 1.0, so the register records
`CC0-1.0`. The page does not paste the full CC0 legal code, and it does not add a non-commercial
term. It does ask for the Kent 2015 citation (doi:10.17021/1179829). The waiver text does not
make that citation a condition of the waiver. This project still requires the citation on any
description of the corpus. The page's Notes section records public release LA-UR-15-23810 and
human-subjects approval LANL 14-07 X. The files are not in git, so the register has no file sha256.
"""


def render(reg: dict) -> str:
    lines = [
        "# Data sources and licences",
        "",
        "Generated from `docs/audits/dataset_sources.json`. Edit the JSON, then run",
        "`python scripts/render_data_sources.py`. This file is not a second register.",
        "",
        "Publishing a model card as a product claim needs the owner's approval. This file does not do that.",
        "Base-weight names are not recorded in this repository.",
        "",
        "Live and customer SIEM data are excluded from training until a GDPR data-protection impact",
        "assessment is complete.",
        "",
        "## LANL cyber1",
        "",
        LANL.rstrip(),
        "",
        "## Register",
        "",
        "| id | licence | fine-tune | version | origin | sha256 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for src in reg["sources"]:
        sha = src["sha256"]
        short = sha if sha.startswith("n/a:") else f"`{sha[:12]}…`"
        lines.append(
            f"| `{src['id']}` | {src['licence']} | {src['fine_tune']} | {src['version']} | {src['origin_url']} | {short} |"
        )
        lines.append("")
    lines.extend(["## Attribution", ""])
    for src in reg["sources"]:
        lines.append(f"- `{src['id']}` ({src['fine_tune']}): {src['attribution']}")
        if src.get("permission"):
            lines.append(f"  Permission: {src['permission']}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    reg = json.loads(REGISTER.read_text(encoding="utf-8"))
    OUT.write_text(render(reg), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
