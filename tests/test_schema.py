from triton_triage.schema import load_schema, load_system_prompt, validate

GOOD = {
    "verdict": "malicious",
    "severity": "high",
    "confidence": 0.9,
    "attack_techniques": ["T1059.001"],
    "summary": "Encoded PowerShell launched by a document editor.",
    "evidence": ["parent_image is WINWORD.EXE"],
    "next_steps": ["Isolate host"],
}


def test_schema_and_prompt_load():
    s = load_schema()
    assert set(s["required"]) == set(GOOD)
    assert "<untrusted>" in load_system_prompt()


def test_good():
    assert validate(GOOD) == []


def test_bad_values():
    bad = dict(GOOD, verdict="fine", confidence=1.5, attack_techniques=["PowerShell"], extra=1)
    errs = validate(bad)
    assert any("verdict" in e for e in errs)
    assert any("maximum" in e for e in errs)
    assert any("does not match" in e for e in errs)
    assert any("unexpected key" in e for e in errs)


def test_missing_and_types():
    errs = validate({"verdict": "benign", "confidence": True})
    assert any("missing required" in e for e in errs)
    assert any("boolean" in e for e in errs)
    assert validate([]) == ["$: expected object, got list"]
