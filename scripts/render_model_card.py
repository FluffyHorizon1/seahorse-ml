"""Write docs/model-card.md from the licence register.

The register is docs/audits/dataset_sources.json. The card is a stub, not a
product claim, and it does not name a base model.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / "docs" / "audits" / "dataset_sources.json"
OUT = ROOT / "docs" / "model-card.md"


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render(reg: dict) -> str:
    lines = [
        "# Triton model card (stub)",
        "",
        "This is not a published product claim. Publishing one needs the owner's approval.",
        "Base-weight names are not recorded in this repository. This card adds no dataset file.",
        "",
        "Generated from `docs/audits/dataset_sources.json`. Edit the JSON, then run",
        "`python scripts/render_model_card.py`. This file is not a second register.",
        "",
        "## What may ship",
        "",
        "A source may be used in a shippable commercial model only when `fine_tune` is `allow`",
        "and `verdict` is `ok`. Research-only, evaluation-only, unapproved and encumbering",
        "sources are excluded. A held-out set stays on `eval/DO_NOT_TRAIN_REGISTRY.md` as well.",
        "",
        "## Excluded from a shippable model",
        "",
    ]
    for src in reg["sources"]:
        if src["fine_tune"] == "allow" and src["verdict"] == "ok":
            continue
        lines.append(f"- `{src['id']}` ({_cell(src['licence'])}): {_cell(src['attribution'])}")
    lines.extend(
        [
            "",
            "## Sources",
            "",
            "| id | licence | fine-tune | verdict | attribution |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for src in reg["sources"]:
        lines.append(
            f"| `{src['id']}` | {_cell(src['licence'])} | {src['fine_tune']} | {src['verdict']} | {_cell(src['attribution'])} |"
        )
    lines.extend(
        [
            "",
            "## Citation-required corpora",
            "",
            "ATT&CK, Sigma under the Detection Rule License, LANL cyber1, CIC-IDS2017,",
            "CSE-CIC-IDS2018 and NSL-KDD require the attribution in the register on any",
            "description of that corpus. UNSW-NB15 stays excluded until written author",
            "permission is on file. Customer and live SIEM telemetry stays excluded until",
            "a GDPR data-protection impact assessment is complete.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    reg = json.loads(REGISTER.read_text(encoding="utf-8"))
    OUT.write_text(render(reg), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
