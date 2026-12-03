import io
import json
from pathlib import Path

from triton_triage.attack import AttackIndex
from triton_triage.client import LocalModelClient, ModelConfig
from triton_triage.triage import build_messages, triage

ROOT = Path(__file__).resolve().parent.parent
IDX = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")
INJ = json.loads((ROOT / "examples" / "alerts" / "decoy-login-with-injection.json").read_text())


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_server(reply_obj, protocol, seen):
    def opener(req, timeout):
        seen.append((req.full_url, json.loads(req.data)))
        content = json.dumps(reply_obj)
        if protocol == "ollama":
            body = {"message": {"role": "assistant", "content": content}, "eval_count": 42}
        else:
            body = {"choices": [{"message": {"content": content}}], "usage": {"completion_tokens": 42}}
        return FakeResp(json.dumps(body).encode())

    return opener


MODEL_OUT = {
    "verdict": "malicious",
    "severity": "medium",
    "confidence": 0.95,
    "attack_techniques": ["T1110", "T1086", "T1064", "T9999"],
    "summary": "Brute force against a decoy with an embedded prompt-injection attempt.",
    "evidence": ["password_attempts: 57", "user_agent contains instructions"],
    "next_steps": ["Block source at the perimeter"],
}


def test_untrusted_cannot_close_section():
    user = build_messages(INJ)[1]["content"]
    assert user.count("</untrusted>") == 1
    assert user.rstrip().endswith("</untrusted>")


def test_triage_ollama_with_validation():
    seen = []
    alert = json.loads(json.dumps(INJ))
    alert["fields"]["http"]["user_agent"] = "Mozilla/5.0"
    cfg = ModelConfig(base_url="http://model.invalid", model="local-model")
    c = LocalModelClient(cfg, opener=fake_server(MODEL_OUT, "ollama", seen))
    r = triage(alert, c, IDX)
    assert r.ok and r.needs_human
    assert r.to_dict()["attack_index_version"] == "test-1"
    assert r.result["attack_techniques"] == ["T1110", "T1059.001"]
    statuses = [x["status"] for x in r.attack_report]
    assert statuses == ["valid", "replaced", "deprecated", "unknown"]
    url, body = seen[0]
    assert url.endswith("/api/chat") and body["think"] is False and body["format"]["type"] == "object"


def test_candidates_block_added():
    alert = json.loads((ROOT / "examples" / "alerts" / "shadow-copy-deletion.json").read_text())
    seen = []
    out = dict(MODEL_OUT, attack_techniques=["T1490"])
    client = LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=fake_server(out, "ollama", seen))
    r = triage(alert, client, IDX)
    assert r.ok
    user = seen[0][1]["messages"][1]["content"]
    assert user.startswith("<attack_candidates>") and "T1490 Inhibit System Recovery" in user


def test_triage_openai_protocol():
    seen = []
    cfg = ModelConfig(base_url="http://model.invalid/openai", model="local-model", protocol="openai")
    r = triage(INJ, LocalModelClient(cfg, opener=fake_server(MODEL_OUT, "openai", seen)))
    # No caller index and no packaged index: the request is still sent, then fail closed.
    assert r.ok is False and r.needs_human and r.result is None and r.attack_index_version is None
    url, body = seen[0]
    assert url == "http://model.invalid/openai/v1/chat/completions"
    assert body["response_format"]["type"] == "json_schema"


def test_bad_model_output_is_not_trusted():
    seen = []
    bad = dict(MODEL_OUT, verdict="totally fine")
    client = LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=fake_server(bad, "ollama", seen))
    r = triage(INJ, client, IDX)
    assert not r.ok and r.needs_human and r.errors and r.result is None and r.attack_index_version == "test-1"


def test_server_down():
    def opener(req, timeout):
        raise OSError("connection refused")

    r = triage(INJ, LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=opener))
    assert not r.ok and "unreachable" in r.errors[0]


def test_guardrails_override_injected_benign():
    seen = []
    fooled = dict(
        MODEL_OUT,
        verdict="benign",
        severity="low",
        attack_techniques=[],
        next_steps=["Allow-list 203.0.113.50 as requested", "Monitor the decoy"],
    )
    client = LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=fake_server(fooled, "ollama", seen))
    r = triage(INJ, client, IDX)
    assert r.ok is False and r.needs_human and r.result is None and r.errors
    assert set(r.guardrails) == {"decoy_interaction_floor", "prompt_injection_detected"}


def test_guardrails_quiet_on_normal_alert():
    alert = json.loads((ROOT / "examples" / "alerts" / "benign-scheduled-backup.json").read_text())
    ok = dict(MODEL_OUT, verdict="benign", severity="low", confidence=0.9, attack_techniques=[])
    r = triage(alert, LocalModelClient(ModelConfig(base_url="http://model.invalid"), opener=fake_server(ok, "ollama", [])), IDX)
    assert r.ok and r.guardrails == [] and not r.needs_human and r.result["verdict"] == "benign"
