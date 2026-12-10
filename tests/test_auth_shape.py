"""Interim unsupported-login-shape guard: detector rule, output effect, and contract projection."""

from __future__ import annotations

import copy
import io
import json
from pathlib import Path

import pytest

from contracts.check import validate_document
from contracts.project import ABSTAIN_FLOOR, project_triage_result
from triton_triage.alert_json import coerce_alert, normalise_siem_alert
from triton_triage.attack import AttackIndex
from triton_triage.auth_shape import (
    CONFIDENCE_CAP,
    GUARDRAIL,
    NOTE,
    WINDOW_KEYS,
    apply_unsupported_auth,
    flatten_fields,
    norm_key,
    norm_source,
    norm_text,
    unsupported_auth_reason,
)
from triton_triage.client import LocalModelClient, ModelConfig
from triton_triage.schema import validate
from triton_triage.triage import apply_guardrails, triage

ROOT = Path(__file__).resolve().parent.parent
IDX = AttackIndex.from_stix(ROOT / "tests" / "fixtures" / "mini-attack.json")

# Fictional values only; not taken from any evaluation set.
WINDOW_ALERT = {
    "id": "auth-1",
    "source": "auth",
    "rule": "Authentication alert",
    "fields": {
        "user": "USER_SRC",
        "dst_user": "USER_DST",
        "src_computer": "HOST_SRC",
        "dst_computer": "HOST_DST",
        "auth_type": "NTLM",
        "logon_type": "Network",
        "orientation": "LogOn",
        "outcome": "Success",
        "pair_seen_24h": False,
        "user_dst_seen_24h": False,
        "user_src_seen_24h": True,
        "user_distinct_dst_24h": 37,
        "user_distinct_src_24h": 2,
        "src_distinct_users_24h": 5,
        "dst_distinct_users_24h": 11,
        "user_logons_24h": 240,
    },
}
NATIVE_ALERT = {
    "id": "auth-2",
    "source": "Auth ",
    "rule": "login",
    "fields": {
        "user": "U1234@DOM1",
        "src_computer": "C555",
        "dst_computer": "C42",
        "auth_type": "Kerberos",
        "logon_type": "Network",
        "orientation": "TGS",
    },
}
REPLY = {
    "verdict": "benign",
    "severity": "low",
    "confidence": 0.93,
    "attack_techniques": [],
    "summary": "Routine network logon.",
    "evidence": ["pair_seen_24h: false"],
    "next_steps": [],
}


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _client(reply):
    def opener(req, timeout):
        body = {"message": {"role": "assistant", "content": json.dumps(reply)}}
        return _Resp(json.dumps(body).encode())

    return LocalModelClient(ModelConfig(base_url="http://model.invalid", model="local-model"), opener=opener)


def _technique_status(technique_id):
    checked = IDX.validate_one(technique_id)
    if checked.status == "valid" and checked.id == technique_id:
        return None
    return checked.note or f"{technique_id} does not exist"


# ---- detector: base rules ----


def _r(alert):
    return unsupported_auth_reason(coerce_alert(alert))


def test_window_shape_matches_with_masked_entities():
    assert _r(WINDOW_ALERT) == "window_shape"


def test_window_shape_needs_four_window_keys():
    a = copy.deepcopy(WINDOW_ALERT)
    for k in WINDOW_KEYS[4:]:
        a["fields"].pop(k)
    assert _r(a) == "window_shape"  # exactly four
    a["fields"].pop(WINDOW_KEYS[0])
    assert _r(a) == "login_fields"  # three window keys: the login fields still match


def test_window_shape_without_type_keys_or_ids():
    # dst_user dropped and non-native names: the window counts alone identify the corpus shape
    a = copy.deepcopy(WINDOW_ALERT)
    for k in ("dst_user", "auth_type", "logon_type", "orientation"):
        a["fields"].pop(k)
    a["fields"].update(user="jsmith@CORP", src_computer="WS-0142", dst_computer="FS01")
    assert _r(a) == "window_shape"


def test_login_fields_any_identifier_form():
    a = {
        "source": "auth",
        "fields": {"user": "alice@corp", "src_computer": "WS-01", "auth_type": "NTLM", "logon_type": "Network"},
    }
    assert _r(a) == "login_fields"


def test_native_ids_with_one_type_key():
    assert _r(NATIVE_ALERT) == "login_fields"
    a = {"source": "x", "fields": {"logon_type": "Network", "user": "U1234@DOM1", "src_computer": "C555"}}
    assert _r(a) == "native_ids"


def test_native_ids_need_two_native_entities():
    a = {"source": "x", "fields": {"logon_type": "Network", "user": "U1234@DOM1", "src_computer": "ws-finance-01"}}
    assert _r(a) is None


@pytest.mark.parametrize("tag", ["LANL-Cyber1", "lanl", "lanl_cyber1", "LANL Cyber1", "lanl\u200b-cyber1", "\u217canl"])
def test_dataset_tag_matches(tag):
    assert _r({"source": "x", "fields": {"note": "n", "dataset": tag}}) == "dataset_tag"
    assert _r({"source": "x", "dataset": tag, "fields": {}}) == "dataset_tag"


# ---- detector: evasions (QA review, 3 Dec) ----

SOURCE_VARIANTS = [
    " AUTH ",
    "auth\u200b",
    "au\u200dth",
    "\ufeffauth",
    "\u0430uth",  # Cyrillic a
    "\uff21\uff35\uff34\uff28",  # full-width AUTH
    "authentication",
    "auth_log",
    "Auth-Log",
    "windows-security",
    "WinEventLog:Security",
    "winsec",
    "login",
    "Logon",
    "kerberos",
    "NTLM",
    "lanl-cyber1",
]


@pytest.mark.parametrize("source", SOURCE_VARIANTS)
def test_source_aliases_with_one_login_key(source):
    # one login key only: only the login_source rule can match, so this tests source normalisation
    assert _r({"source": source, "fields": {"outcome": "Success"}}) == "login_source"


@pytest.mark.parametrize("source", SOURCE_VARIANTS + ["sigma", "endpoint", "", None])
def test_full_login_shape_fires_whatever_the_source(source):
    assert _r(dict(copy.deepcopy(WINDOW_ALERT), source=source)) == "window_shape"


def _rename(fields, fn):
    return {fn(k): v for k, v in fields.items()}


def _camel(k):
    head, *rest = k.split("_")
    return head + "".join(p.title() for p in rest)


@pytest.mark.parametrize(
    "rename",
    [
        _camel,
        lambda k: _camel(k)[0].upper() + _camel(k)[1:],  # PascalCase
        str.upper,
        lambda k: k.replace("_", "-"),
        lambda k: k.replace("_", " "),
        lambda k: k + "\u200b",
        lambda k: "\u200c" + k,
        lambda k: k.replace("o", "\u043e"),  # Cyrillic o
        lambda k: k.replace("_24h", "_1d"),
        lambda k: k.replace("_24h", "_24hr"),
        lambda k: k.replace("_24h", "_day"),
    ],
)
def test_key_spelling_does_not_bypass(rename):
    a = dict(copy.deepcopy(WINDOW_ALERT), fields=_rename(WINDOW_ALERT["fields"], rename))
    assert _r(a) == "window_shape"


def test_windows_event_field_names():
    a = {
        "source": "wineventlog",
        "fields": {
            "TargetUserName": "jsmith",
            "WorkstationName": "WS-0142",
            "AuthenticationPackageName": "NTLM",
            "LogonType": 3,
            "EventID": 4624,
        },
    }
    assert _r(a) == "login_fields"
    assert norm_key("AuthenticationPackageName") == "auth_type"
    assert norm_key("TargetUserName") == "dst_user"
    assert norm_key("userLogons24H") == "user_logons_24h"


@pytest.mark.parametrize(
    "wrap",
    [
        lambda f: {"event": f},
        lambda f: {"event": {"auth": f}},
        lambda f: {"data": json.dumps(f)},
        lambda f: json.dumps(f),
    ],
)
def test_nested_and_string_fields(wrap):
    a = dict(copy.deepcopy(WINDOW_ALERT), fields=wrap(copy.deepcopy(WINDOW_ALERT["fields"])))
    assert _r(a) == "window_shape"


@pytest.mark.parametrize(
    "src, user",
    [
        ("C17693.corp.local", "U123@DOM1.local"),
        ("c17693", "u123@dom1"),
        ("\u042117693", "U123@DOM1"),  # Cyrillic C
        ("C12345678", "U12345678@DOM1"),  # 8-digit ids
        ("C17693", "DOM1\\U123"),
        ("C\u200b17693", "U123@D\u041eM1"),  # zero-width, Cyrillic O
        ("\uff23\uff11\uff17", "U123@DOM1"),  # full-width
    ],
)
def test_native_identifier_forms(src, user):
    # one type key only, so login_fields cannot match; the ids must be recognised as native
    a = {"source": "x", "fields": {"logon_type": "Network", "user": user, "src_computer": src}}
    assert _r(a) == "native_ids"


def test_renamed_type_key_without_window_keys():
    a = {"source": "x", "fields": {"authentication_package": "NTLM", "logon_type": "Network", "src_computer": "C1", "user": "u"}}
    assert _r(a) == "login_fields"


def test_norm_source():
    assert norm_source("\u0430uth\u200b") == "auth"
    assert norm_source("Windows-Security") == "windows_security"


# ---- detector: SIEM contract path (normalise_siem_alert output) ----

SIEM_RAW = {
    "id": 9,
    "device_id": 3,
    "timestamp_ms": 1,
    "source": "sigma",
    "severity": "medium",
    "disposition": "unset",
    "machine_ip": "192.0.2.5",
    "category": "Process creation",
    "mitre_id": None,
    "description": "Lab event",
    "analyst_id": None,
}


@pytest.mark.parametrize("mitre", ["T1110.003", "t1021.002", "T1550.002", "T1558.003", " T1110 ", "T1021"])
def test_siem_login_technique(mitre):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, mitre_id=mitre))) == "siem_login"


@pytest.mark.parametrize(
    "over",
    [
        {"category": "auth.logon.anomalous"},
        {"category": "Successful Overpass the Hash Attempt"},
        {"description": "Repeated failed logons for one account"},
        {"description": "Kerberos TGS request with RC4"},
        {"description": "NTLM authentication to a new host"},
        {"description": "Password spraying against the VPN"},
        {"description": "Event 4625 burst"},
        {"description": "Sign-in from a new country"},
        {"source": "ml_anomaly", "category": "iforest", "description": "High authentication failure rate"},
        {"detail": '{"note": "failed log-on"}'},  # keyword search on the raw detail string is allowed
        {"source": "auth"},
    ],
)
def test_siem_login_text(over):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, **over))) == "siem_login"


def test_siem_detail_key_values_are_not_field_parsed():
    # detail stays a raw string inside <untrusted>; key=value text is never read as login fields (rules 1-5)
    # before the PM review this detail was flattened and fired rule 3 (native_ids); now nothing reads it as fields
    raw = dict(SIEM_RAW, detail="user=U1@DOM1 src_computer=C17693 dst_computer=C1003 auth_package=Negotiate")
    alert = normalise_siem_alert(raw)
    assert _r(alert) is None
    # a login keyword in the raw string still fires the keyword fallback (rule 6), never a field rule
    kw = normalise_siem_alert(dict(SIEM_RAW, detail="user=U123@DOM1 src=C17693 dst=C1003 auth=NTLM logon=Network"))
    assert _r(kw) == "siem_login"
    assert flatten_fields(alert.get("fields")) == {"machine_ip": "192.0.2.5", "description": "Lab event", "mitre_id": None}


def test_siem_detail_json_object_is_not_field_parsed():
    raw = dict(SIEM_RAW, detail=json.dumps({"LogonType": 3, "TargetUserName": "U1@DOM1", "WorkstationName": "C5"}))
    alert = normalise_siem_alert(raw)
    assert isinstance(alert["detail"], str)
    # before the PM review the JSON keys were flattened and fired rule 3 (native_ids); now nothing fires
    assert _r(alert) is None
    assert "logon_type" not in flatten_fields(alert.get("fields"))


def test_flatten_fields_takes_no_detail_argument():
    with pytest.raises(TypeError):
        flatten_fields({}, "user=U1@DOM1")  # type: ignore[call-arg]


# real values that reach /api/alerts today (SIEM main 649fab27)
@pytest.mark.parametrize(
    "over",
    [
        {"source": "traffic_classifier", "category": "bruteforce", "mitre_id": "T1110.001"},
        {"source": "traffic_classifier", "category": "bruteforce", "mitre_id": "T1110.003"},
        {"source": "traffic_classifier", "category": "bruteforce", "mitre_id": "T1110.004"},
        {"source": "traffic_classifier", "category": "lateral_movement", "mitre_id": "T1550.002"},
        {"source": "traffic_classifier", "category": "lateral_movement", "mitre_id": "T1550.003"},
        {"source": "traffic_classifier", "category": "lateral_movement", "mitre_id": "T1021.001"},
        {"source": "traffic_classifier", "category": "lateral_movement", "mitre_id": "T1021.002"},
        {"source": "ml_anomaly", "category": "iforest", "mitre_id": "T1110"},
        {"source": "threat_intel", "category": "ioc_match", "mitre_id": "T1110.003"},
        {
            "source": "threat_intel",
            "category": "ioc_match",
            "mitre_id": None,
            "description": "IOC: password spraying infrastructure",
        },
    ],
)
def test_siem_real_login_values(over):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, **over))) == "siem_login"


# future emitters: exact category / rule values (work once the engines are wired to /api/alerts)
@pytest.mark.parametrize(
    "source,category",
    [("session", v) for v in ("login_failed", "login_success", "account_lockout")]
    + [("sigma", v) for v in ("auth_failure", "brute_force", "account_lockout")]
    + [
        ("regex", v)
        for v in (
            "ssh_failed_password", "pam_auth_failure", "sshd_invalid_user", "win_logon_failure_4625",
            "win_logon_failure_generic", "su_failed", "sshd_max_auth_exceeded", "sshd_connection_reset",
            "win_account_locked_4740", "auth_log_failed", "auth_log_lockout",
        )
    ]
    + [("correlation", v) for v in ("brute_force_then_login", "auth_brute_force")],
)  # fmt: skip
def test_siem_future_exact_values(source, category):
    # neutral description and no mitre id, so only the exact value can fire
    raw = dict(SIEM_RAW, source=source, category=category, mitre_id=None, description="x")
    assert _r(normalise_siem_alert(raw)) == "siem_login"


@pytest.mark.parametrize(
    "over",
    [
        {},
        {"mitre_id": "T1059.001", "description": "Encoded PowerShell from a document editor."},
        {"mitre_id": "T1046", "source": "traffic_classifier", "category": "scan"},
        {"mitre_id": "T10781"},
        {"description": "Unauthorised registry change by the author"},
        {"description": "Login page asset fetched"} | {"source": "chimera", "category": "deception.auth.credential"},
        {"source": "chimera", "category": "deception.sensor.health", "description": "auth sensor heartbeat"},
        # iforest defaults unrelated outliers to T1078 (ml_anomaly.h:566-579): bare T1078 is not a login signal
        {
            "source": "ml_anomaly",
            "category": "iforest",
            "mitre_id": "T1078",
            "description": "ML outlier detected -- isolation forest score 0.71",
        },
        {"mitre_id": "T1078"},
        # deception is excluded before any rule, even with login text in the raw detail or a login mitre id
        {
            "source": "chimera",
            "category": "deception.http.request",
            "description": "HTTP request to decoy",
            "detail": "GET /login HTTP/1.1",
        },
        {"source": "chimera", "category": "deception.auth.attempt", "mitre_id": "T1110", "description": "failed login on decoy"},
        {"source": "chimera", "category": "deception.auth.credential", "detail": "user=admin password=x sshd"},
        {"source": "chimera", "category": "deception.smb.session", "mitre_id": "T1021.002"},
    ],
)
def test_siem_negatives(over):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, **over))) is None


@pytest.mark.parametrize("path", sorted((ROOT / "contracts" / "fixtures" / "siem-alert" / "valid").glob("*.json")))
def test_contract_fixtures_do_not_trigger(path):
    # none of the shipped SIEM fixtures is a login alert; deception.auth.credential takes the decoy floor instead
    assert _r(json.loads(path.read_text())) is None


# ---- detector: negatives and odd shapes ----


@pytest.mark.parametrize(
    "alert",
    [
        {"source": "netflow", "fields": {"dst_port": 445, "protocol": 6, "flow_duration": 10, "src_ip": "10.0.0.1"}},
        {"source": "endpoint", "fields": {"host": "WS-01", "user": "alice", "command_line": "whoami", "parent_image": "x.exe"}},
        {"source": "edr", "fields": {"user": "alice", "dst_computer": "FS01", "status": "ok"}},
        {"source": "auth", "fields": None},
        {"source": "auth", "fields": ["user", "src_computer"]},
        {"source": "auth", "fields": {1: "x", None: "y"}},
        {"source": "auth", "fields": "not json"},
        {"source": "x", "fields": {"pair_seen_24h": 1, "user_dst_seen_24h": 1, "user_src_seen_24h": 1, "user": "u"}},
        "not a dict",
    ],
)
def test_detector_negatives(alert):
    assert unsupported_auth_reason(alert) is None


def test_deep_nesting_does_not_raise():
    f = {"user": "u"}
    for _ in range(50):
        f = {"x": f}
    assert unsupported_auth_reason({"source": "x", "fields": f}) is None


@pytest.mark.parametrize("path", sorted((ROOT / "examples" / "alerts").glob("*.json")))
def test_shipped_examples_do_not_trigger(path):
    assert unsupported_auth_reason(json.loads(path.read_text())) is None


# ---- effect on the output ----


def test_cap_note_and_verdict_kept():
    out = copy.deepcopy(REPLY)
    assert apply_unsupported_auth(WINDOW_ALERT, out) is True
    assert out["confidence"] == CONFIDENCE_CAP
    assert out["verdict"] == "benign" and out["severity"] == "low" and out["attack_techniques"] == []
    assert out["evidence"][-1] == NOTE
    assert validate(out) == []
    apply_unsupported_auth(WINDOW_ALERT, out)
    assert out["evidence"].count(NOTE) == 1  # idempotent


def test_lower_confidence_is_not_raised():
    out = dict(copy.deepcopy(REPLY), confidence=0.2)
    apply_unsupported_auth(WINDOW_ALERT, out)
    assert out["confidence"] == 0.2


def test_full_evidence_list_stays_within_schema():
    out = dict(copy.deepcopy(REPLY), evidence=[f"e{i}" for i in range(10)])
    apply_unsupported_auth(WINDOW_ALERT, out)
    assert len(out["evidence"]) == 10 and out["evidence"][-1] == NOTE
    assert validate(out) == []


def test_siem_login_end_to_end_needs_human():
    alert = normalise_siem_alert(dict(SIEM_RAW, mitre_id="T1110", description="Valid account logon from a new host"))
    r = triage(alert, _client(REPLY), IDX)
    assert r.ok and r.needs_human and GUARDRAIL in r.guardrails
    assert r.result["verdict"] == "benign" and r.result["confidence"] == CONFIDENCE_CAP


def test_no_effect_on_other_sources():
    out = copy.deepcopy(REPLY)
    applied = apply_guardrails({"source": "endpoint", "rule": "x", "fields": {"host": "h"}}, out, ("decoy",))
    assert GUARDRAIL not in applied and out == REPLY


def test_cap_is_below_contract_abstain_floor():
    # 0.49 < ABSTAIN_FLOOR (0.5): a capped SIEM record is projected as "abstained" with a null verdict.
    assert CONFIDENCE_CAP == 0.49
    assert CONFIDENCE_CAP < ABSTAIN_FLOOR


# ---- end to end ----


def test_triage_marks_unsupported_and_needs_human():
    r = triage(WINDOW_ALERT, _client(REPLY), IDX)
    assert r.ok and r.needs_human
    assert GUARDRAIL in r.guardrails
    assert r.result["verdict"] == "benign"
    assert r.result["confidence"] == CONFIDENCE_CAP
    assert NOTE in r.result["evidence"]
    assert validate(r.result) == []


def test_malicious_verdict_is_not_downgraded():
    reply = dict(copy.deepcopy(REPLY), verdict="malicious", severity="high", confidence=0.9, attack_techniques=["T1110"])
    r = triage(NATIVE_ALERT, _client(reply), IDX)
    assert r.ok and r.result["verdict"] == "malicious" and r.result["severity"] == "high"
    assert r.result["confidence"] == CONFIDENCE_CAP and GUARDRAIL in r.guardrails


def test_projection_abstains_and_carries_guardrail():
    alert = dict(copy.deepcopy(WINDOW_ALERT), schema_version="siem-alert/1.0.0", tenant_id="default", id=7)
    result = triage(alert, _client(REPLY), IDX)
    record = project_triage_result(
        alert,
        result,
        tenant_id="default",
        model_version="triton-test",
        prompt_version="p1",
        writer="triton",
        mode="shadow",
        triaged_at="2026-12-03T14:00:00Z",
        received_at="2026-12-03T13:59:59Z",
    )
    # cap 0.49 is below ABSTAIN_FLOOR, so the stored record abstains: verdict null, human review
    assert record["triage_status"] == "abstained"
    assert record["triage_verdict"] is None
    assert record["needs_human"] is True
    assert GUARDRAIL in record["guardrails"].split(",")
    assert validate_document(record, _technique_status) == []


# ---- QA re-review fixes (3 Dec, later) ----


@pytest.mark.parametrize(
    "fields",
    [
        {
            "auth_type": "",
            "AuthType": "NTLM",
            "logon_type": None,
            "LogonType": "Network",
            "user": "",
            "User": "U1@DOM1",
            "dst_user": "",
            "DstUser": "U1@DOM1",
        },
        {
            "AuthType": "",
            "auth_type": "NTLM",
            "LogonType": "",
            "logon_type": "Network",
            "Orientation": "",
            "orientation": "LogOn",
            "User": "",
            "user": "U1@DOM1",
            "SrcComputer": "",
            "src_computer": "C1",
        },
        {"auth_type": "  ", "inner": {"auth_type": "NTLM", "logon_type": "Network"}, "user": "U1@DOM1", "src_computer": "C1"},
        {
            "status": "",
            "result": None,
            "outcome": "Success",
            "auth_type": "NTLM",
            "logon_type": "Network",
            "user": "U1@DOM1",
            "dst_user": "U1@DOM1",
        },
    ],
)
def test_first_non_empty_alias_wins(fields):
    assert _r({"source": "x", "fields": fields}) == "login_fields"


def test_empty_values_alone_do_not_fire():
    f = {"auth_type": "", "logon_type": None, "orientation": "", "user": "", "src_computer": ""}
    assert _r({"source": "x", "fields": f}) is None


@pytest.mark.parametrize(
    "desc",
    [
        "User logged in from new country",
        "User logged on to server",
        "Failed password for invalid user admin",
        "Accepted publickey for deploy",
        "Account lockout",
        "Interactive session established",
        "RDP connection from external IP",
        "Remote Desktop session started",
        "Credential stuffing detected",
        "Anmeldung fehlgeschlagen",
        "Inicio de sesi\u00f3n sospechoso",
        "Connexion \u00e9chou\u00e9e",
        "Impossible travel",
        "Privileged account used outside hours",
        "EventID=4740 account locked out",
        "MFA fatigue push",
        "su - root attempt",
        "Password guessing",
        "Multiple failed sign-ins",
        "Kerberoasting",
        "l\u200bogin from tor",
        "logins from tor",
        "L\u1d0fGIN from tor",
    ],
)
def test_organic_login_phrases_fire_with_null_mitre(desc):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, mitre_id=None, category=None, description=desc))) == "siem_login"


@pytest.mark.parametrize("mitre", ["T 1110", "T1556.001", "T1621", "attack.t1110", "T1059;T1110"])
def test_extra_mitre_forms(mitre):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, mitre_id=mitre))) == "siem_login"


@pytest.mark.parametrize(
    "desc",
    [
        "Outbound connection to port 4624 on external host",
        "Traffic from 10.0.4.4768 flagged",
        "Config key tgt_dir changed",
        "AUTH_TOKEN found in environment dump",
        "Authorization header present in request",
        "OAuth app consent granted",
        "Password policy updated",
        "Unauthorised registry change by the author",
        "Encoded PowerShell from a document editor.",
        "DNS tunnelling to rare domain",
        "Credential access via LSASS",
        "Process injection into explorer.exe",
        "Large outbound transfer to rare ASN",
        # privilege-escalation wording is not a login signal (PM review)
        "sudo: session opened for user root",
        "Event 4672 special privileges assigned",
        "Valid accounts technique observed",
        "EventID=4672",
    ],
)
def test_organic_phrase_negatives(desc):
    assert _r(normalise_siem_alert(dict(SIEM_RAW, mitre_id=None, category="x", description=desc))) is None


def test_mitre_lookalike_is_not_login():
    assert _r(normalise_siem_alert(dict(SIEM_RAW, mitre_id="T1021x"))) is None


@pytest.mark.parametrize(
    "src",
    [
        "\u0251uth",  # IPA alpha
        "\u1d00\u1d1c\u1d1b\u029c",  # small capitals
        "a\u034futh",  # combining grapheme joiner
        "au\u3164th",  # Hangul filler
        "a\u0301uth",  # combining acute
        "\u00e1uth",  # precomposed accent
        "auth\u3164",
        "\ufe0fauth",  # variation selector
        "\u0561uth".replace("\u0561", "a"),
    ],
)
def test_skeleton_source_aliases_fire(src):
    assert norm_source(src) == "auth"
    assert _r({"source": src, "fields": {"outcome": "Success"}}) == "login_source"


@pytest.mark.parametrize(
    "key",
    [
        "auth_type",
        "\u0251uth_type",
        "au\u034fth_type",
        "auth\u3164_type",
        "a\u0301uth_type",
        "\u1d00uth_type",
        "auth_t\u028fpe",
        "auth_typ\u0435",
    ],
)
def test_skeleton_key_variants(key):
    assert norm_key(key) == "auth_type"
    a = {"source": "x", "fields": {key: "NTLM", "logon_type": "Network", "user": "u1", "src_computer": "h1"}}
    assert _r(a) == "login_fields"


def test_skeleton_digits_and_armenian():
    # Arabic-Indic and full-width digits in native IDs
    a = {"source": "x", "fields": {"logon_type": "Network", "user": "U\u0661\u0662\u0663@DOM1", "src_computer": "C\uff11\uff17"}}
    assert _r(a) == "native_ids"
    # Armenian letters map to their Latin look-alikes: U+057D U+0578 U+0585 -> "uno"
    assert norm_text("\u057d\u0578\u0585") == "uno"
    assert _r({"source": "x", "fields": {"note": "n", "dataset": "la\u0578l"}}) == "dataset_tag"  # U+0578 reads as "n": "lanl"
