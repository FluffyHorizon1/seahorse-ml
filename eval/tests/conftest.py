import json
import socket
from pathlib import Path

import pytest
from triton_eval.fixture import make_fixture

ROOT = Path(__file__).resolve().parents[1]


def _ap(stix_id, tid, name, **kw):
    o = {
        "type": "attack-pattern",
        "id": stix_id,
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
    }
    o.update(kw)
    return o


@pytest.fixture(scope="session")
def mini_stix(tmp_path_factory) -> Path:
    objs = [
        {
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--1",
            "x_mitre_version": "test-9",
            "modified": "2026-01-01T00:00:00Z",
        },
        _ap("attack-pattern--1", "T1059", "Command and Scripting Interpreter"),
        _ap("attack-pattern--2", "T1059.001", "PowerShell", x_mitre_is_subtechnique=True),
        _ap("attack-pattern--3", "T1086", "PowerShell (old)", revoked=True),
        _ap("attack-pattern--4", "T1064", "Scripting", x_mitre_deprecated=True),
        _ap("attack-pattern--5", "T1078", "Valid Accounts"),
        _ap("attack-pattern--6", "T1021", "Remote Services"),
        _ap("attack-pattern--7", "T1021.002", "SMB/Windows Admin Shares", x_mitre_is_subtechnique=True),
        {
            "type": "attack-pattern",
            "id": "attack-pattern--8",
            "name": "no mitre ref",
            "external_references": [{"source_name": "capec", "external_id": "CAPEC-1"}],
        },
        {
            "type": "intrusion-set",
            "id": "intrusion-set--1",
            "name": "G0001",
            "external_references": [{"source_name": "mitre-attack", "external_id": "G0001"}],
        },
        {
            "type": "relationship",
            "id": "relationship--1",
            "relationship_type": "revoked-by",
            "source_ref": "attack-pattern--3",
            "target_ref": "attack-pattern--2",
        },
    ]
    p = tmp_path_factory.mktemp("stix") / "mini-enterprise.json"
    p.write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": objs}), encoding="utf-8")
    return p


@pytest.fixture(scope="session")
def lanl_dir(tmp_path_factory) -> Path:
    return make_fixture(tmp_path_factory.mktemp("lanl"), seed=7)


@pytest.fixture(autouse=True)
def _cpu_only_no_network(monkeypatch):
    """Eval tests run CPU-only. Opening a connection is a test failure."""

    def _blocked(*_args, **_kwargs):
        raise RuntimeError("network is disabled for the eval test suite")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
