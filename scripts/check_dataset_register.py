"""Fail CI if the licence register, its generated view, or a QA pin is inconsistent.

The licence register is docs/audits/dataset_sources.json. docs/data-sources.md is generated from it.
QA fixture pins and the proposed per-source gate file are checked in the same run.

  python scripts/check_dataset_register.py
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / "docs" / "audits" / "dataset_sources.json"
VIEW = ROOT / "docs" / "data-sources.md"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    # Register before exec. dataclasses (and similar) look the module up in sys.modules.
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    reg = json.loads(REGISTER.read_text(encoding="utf-8"))
    audit = _load("audit_leakage_register", ROOT / "finetune" / "v3" / "audit_leakage.py")
    render = _load("render_data_sources", ROOT / "scripts" / "render_data_sources.py")
    bad = audit.register_errors(reg)
    view = VIEW.read_text(encoding="utf-8")
    expected = render.render(reg)
    if view != expected:
        bad.append("docs/data-sources.md does not match dataset_sources.json; run scripts/render_data_sources.py")
    qa = _load("qa_conventions", ROOT / "finetune" / "v3" / "qa_conventions.py")
    pins = qa.fixture_pin_problems(ROOT)
    policy = qa.policy_problems(ROOT)
    bad.extend(pins)
    bad.extend(policy)
    for item in bad:
        print(f"REGISTER FAIL: {item}")
    print(f"licence register: {len(bad) - len(pins) - len(policy)} problem(s)")
    print(f"qa fixture pins: {len(pins)} problem(s)")
    print(f"per-source gate file: {len(policy)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
