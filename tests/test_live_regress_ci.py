"""The live-model regression must stay out of public GitHub Actions."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def test_workflows_do_not_run_the_live_model_regression():
    texts = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        texts.append(path.read_text(encoding="utf-8"))
    blob = "\n".join(texts)
    assert "live-regress" not in blob
    assert "TRITON_EVAL_ALLOW_LIVE" not in blob
    assert "live_regress" not in blob
