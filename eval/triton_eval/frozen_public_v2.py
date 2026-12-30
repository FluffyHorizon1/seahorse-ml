"""Frozen public held-out set public-v2, derived from committed public-v1 bytes.

This module never calls ``write_release()`` and never writes under ``eval/frozen/public-v1/``.
Rebuild the committed v2 files with ``write_release_v2(repo_root)``. Tests require the bytes to match.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from triton_eval.frozen_public import (
    ENTITY_REGEX,
    LABELLER,
    POLICY,
    SCHEMA,
    SHEET_FIELDS,
    _canon,
    _pretty,
    _sha_text,
    _time_of,
    body_sha256,
    build_release,
    frozen_policy_violations,
)

VERSION = "public-v2"
DATASET = "triton-heldout-public"
KEY_SCHEME = "triton-heldout-public-v2"
LABEL_DATE = "2026-12-30"
V1_SET = Path("eval/frozen/public-v1")
V2_SET = Path("eval/frozen/public-v2")
GUIDE_REL = Path("eval/docs/public_heldout_labelling_v2.md")
EXCLUSIONS_REL = Path("finetune/v3/exclusions.public-v2.json")

# 1-based lines in public-v1 alerts.jsonl. Rows 41 and 44 stay malicious.
RELABEL_ROWS = (13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 38, 39, 42, 45, 46, 48)
ROW11_RATIONALE = (
    "diskshadow runs a script whose contents are not in the alert, so shadow-copy deletion is not shown. "
    "Observed: diskshadow.exe /s C:\\Windows\\Temp\\lab-drop.txt"
)
ROW32_RATIONALE = (
    "WMI starts procdump.exe with no target process and no dump arguments, so an LSASS dump is not shown. "
    "Observed: wmic process call create C:\\Lab\\procdump.exe"
)
ROW36_TECHNIQUES = ["T1003.003", "T1021.002"]
ROW36_RATIONALE = (
    "A process dumped LSASS memory or copied the directory database. "
    "Observed: cmd.exe /c copy \\\\LAB-DC-01\\c$\\Windows\\NTDS\\ntds.dit C:\\Lab\\ntds.dit. "
    "The copy is read over the C$ admin share."
)
ROW41_EVIDENCE = "An IPC$ connection is shown. Rule 2 does not cover IPC$, and the owner ruled that the row stays malicious."
ROW41_RATIONALE = ROW41_EVIDENCE + " Observed: net use \\\\LAB-SRV-24\\IPC$"
ROW44_EVIDENCE = (
    "The alert copies a file to ADMIN$. Under rule 2, copying a file to an admin share counts as a remote action, "
    "so the row stays malicious."
)
ROW44_RATIONALE = ROW44_EVIDENCE + " Observed: cmd.exe /c copy C:\\Lab\\tool.exe \\\\LAB-SRV-26\\ADMIN$"

OFFICE_SUSPICIOUS_EVIDENCE = "An Office process started PowerShell, and the alert shows no harmful command."
OFFICE_MALICIOUS_EVIDENCE = "An Office process started PowerShell that downloaded from an external address."
REMOTE_SUSPICIOUS_EVIDENCE = (
    "A workstation connected to an admin share or started a remote desktop client, and the alert shows no remote action."
)
REMOTE_MALICIOUS_EVIDENCE = "A workstation started a remote service or desktop session on a server."

GROUP_OFFICE = "t1059-001-office-powershell"
GROUP_REMOTE = "t1021-remote-services"


def event_key(alert_id: str) -> str:
    return hashlib.sha256(f"{KEY_SCHEME}|{alert_id}".encode()).hexdigest()


def _v2_id(v1_id: str) -> str:
    if not v1_id.startswith("HPUB-V1-"):
        raise ValueError(f"unexpected public-v1 id: {v1_id}")
    return "HPUB-V2-" + v1_id[len("HPUB-V1-") :]


def _focus(fields: dict[str, Any]) -> Any:
    return (
        fields.get("command_line")
        or fields.get("user_agent")
        or fields.get("subject")
        or fields.get("script_block")
        or fields.get("query")
        or fields.get("pattern")
        or fields.get("user")
        or fields.get("share")
        or fields.get("path")
        or fields.get("job")
    )


def _edr(image: str, command: str, host: str, user: str, parent: str = "C:\\Windows\\System32\\svchost.exe") -> dict[str, str]:
    return {"command_line": command, "host": host, "image": image, "parent_image": parent, "user": user}


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _split_group(old: str, verdict: str) -> str:
    if old == GROUP_OFFICE:
        return f"{GROUP_OFFICE}-{verdict}"
    if old == GROUP_REMOTE:
        return f"{GROUP_REMOTE}-{verdict}"
    return old


def _new_benign_rows() -> list[dict[str, Any]]:
    """Two groups of 12 AI-drafted benign rows. Hosts and users follow public-v1 conventions."""
    maintenance = [
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\wuauclt.exe",
                    "wuauclt.exe /detectnow",
                    "LAB-SRV-41",
                    "LAB\\svc-wsus",
                ),
                "change_window": "wednesday-02:00",
                "job": "wsus-approved-updates",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\gpupdate.exe",
                    "gpupdate.exe /force",
                    "LAB-SRV-42",
                    "LAB\\svc-gpo",
                    "C:\\Windows\\System32\\taskeng.exe",
                ),
                "schedule": "daily-03:15",
                "job": "gpo-refresh",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\wevtutil.exe",
                    "wevtutil.exe epl Application C:\\Lab\\logs\\app-archive-20260115.evtx",
                    "LAB-SRV-43",
                    "LAB\\svc-logarchive",
                    "C:\\Windows\\System32\\taskeng.exe",
                ),
                "schedule": "daily-01:30",
                "job": "named-log-archive",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr("C:\\Windows\\System32\\w32tm.exe", "w32tm.exe /resync", "LAB-DC-01", "LAB\\svc-time"),
                "schedule": "hourly",
                "job": "time-sync",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr("C:\\Windows\\System32\\certutil.exe", "certutil.exe -pulse", "LAB-SRV-44", "LAB\\svc-pki"),
                "schedule": "daily-04:00",
                "job": "cert-autoenrol",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Program Files\\Windows Defender\\MpCmdRun.exe",
                    "MpCmdRun.exe -SignatureUpdate",
                    "LAB-SRV-45",
                    "LAB\\svc-av",
                ),
                "schedule": "daily-05:00",
                "job": "defender-signatures",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\CCM\\ccmexec.exe",
                    "ccmexec.exe /inventory hardware",
                    "LAB-SRV-46",
                    "LAB\\svc-sccm",
                ),
                "schedule": "daily-06:00",
                "job": "sccm-inventory",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\defrag.exe",
                    "defrag.exe C: /O",
                    "LAB-SRV-47",
                    "LAB\\svc-storage",
                    "C:\\Windows\\System32\\taskeng.exe",
                ),
                "schedule": "weekly-sunday-02:00",
                "job": "storage-optimise",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\net.exe",
                    "net.exe stop spooler && net.exe start spooler",
                    "LAB-SRV-48",
                    "LAB\\svc-print",
                ),
                "change_window": "thursday-22:00",
                "job": "print-spooler-restart",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\wbadmin.exe",
                    "wbadmin.exe get versions",
                    "LAB-SRV-49",
                    "LAB\\svc-backup",
                ),
                "schedule": "daily-02:30",
                "job": "backup-verify",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\sqlcmd.exe",
                    "sqlcmd.exe -S LAB-SRV-50 -i C:\\Lab\\sql\\maint-plan.sql",
                    "LAB-SRV-50",
                    "LAB\\svc-sql",
                    "C:\\Windows\\System32\\taskeng.exe",
                ),
                "change_window": "saturday-01:00",
                "job": "sql-maint-plan",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\robocopy.exe",
                    "robocopy.exe C:\\Lab\\archive \\\\LAB-SRV-51\\Backup\\archive /MIR /R:1 /W:1",
                    "LAB-SRV-51",
                    "LAB\\svc-backup",
                ),
                "schedule": "daily-00:45",
                "job": "log-ship-archive",
            },
        },
    ]
    routine = [
        {
            "source": "auth",
            "rule": "Routine domain logon",
            "fields": {
                "auth_type": "Kerberos",
                "dst_host": "LAB-DC-01",
                "hour_local": 10,
                "logon_type": "Network",
                "outcome": "success",
                "src_host": "LAB-WS-41",
                "user": "LAB\\svc-files",
            },
        },
        {
            "source": "auth",
            "rule": "Routine domain logon",
            "fields": {
                "auth_type": "Kerberos",
                "dst_host": "LAB-DC-01",
                "hour_local": 11,
                "logon_type": "Unlock",
                "outcome": "success",
                "src_host": "LAB-WS-42",
                "user": "LAB\\user-41",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\taskeng.exe",
                    "taskeng.exe {A1B2C3D4-E5F6-7890-ABCD-EF1234567890}",
                    "LAB-SRV-52",
                    "LAB\\svc-sched",
                ),
                "schedule": "daily-07:00",
                "job": "svc-scheduled-task",
            },
        },
        {
            "source": "edr",
            "rule": "Routine share mapping",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\net.exe",
                    "net.exe use \\\\LAB-SRV-53\\Shared",
                    "LAB-WS-43",
                    "LAB\\user-42",
                    "C:\\Windows\\explorer.exe",
                ),
                "share": "Shared",
            },
        },
        {
            "source": "auth",
            "rule": "Routine domain logon",
            "fields": {
                "auth_type": "Kerberos",
                "change_ticket": "CHG-10421",
                "dst_host": "LAB-SRV-54",
                "hour_local": 1,
                "logon_type": "Interactive",
                "outcome": "success",
                "src_host": "LAB-WS-44",
                "user": "LAB\\adm-41",
            },
        },
        {
            "source": "auth",
            "rule": "Routine domain logon",
            "fields": {
                "auth_type": "Kerberos",
                "dst_host": "LAB-DC-01",
                "hour_local": 14,
                "logon_type": "Interactive",
                "outcome": "success",
                "src_host": "LAB-WS-45",
                "user": "LAB\\user-43",
                "action": "password-change-by-owner",
            },
        },
        {
            "source": "auth",
            "rule": "Routine domain logon",
            "fields": {
                "auth_type": "Kerberos",
                "dst_host": "LAB-DC-01",
                "hour_local": 9,
                "logon_type": "RemoteInteractive",
                "outcome": "success",
                "src_host": "LAB-VPN-01",
                "src_ip": "198.51.100.80",
                "user": "LAB\\user-44",
            },
        },
        {
            "source": "edr",
            "rule": "Routine software start",
            "fields": _edr(
                "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
                "OUTLOOK.EXE",
                "LAB-WS-46",
                "LAB\\user-45",
                "C:\\Windows\\explorer.exe",
            ),
        },
        {
            "source": "edr",
            "rule": "Helpdesk diagnostics",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\msinfo32.exe",
                    "msinfo32.exe",
                    "LAB-WS-47",
                    "LAB\\helpdesk-41",
                    "C:\\Windows\\explorer.exe",
                ),
                "ticket": "HD-22018",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Lab\\monitor\\healthcheck.exe",
                    "healthcheck.exe --poll LAB-SRV-55",
                    "LAB-SRV-55",
                    "LAB\\svc-monitor",
                ),
                "schedule": "every-5-min",
                "job": "host-health-poll",
            },
        },
        {
            "source": "edr",
            "rule": "Scheduled maintenance",
            "fields": {
                **_edr(
                    "C:\\Windows\\System32\\dnscmd.exe",
                    "dnscmd.exe /info",
                    "LAB-DC-01",
                    "LAB\\svc-dns",
                ),
                "schedule": "daily-04:30",
                "job": "dns-housekeeping",
            },
        },
        {
            "source": "edr",
            "rule": "Routine file access",
            "fields": {
                "action": "open",
                "host": "LAB-WS-48",
                "path": "\\\\LAB-SRV-56\\Shared\\handbook.docx",
                "user": "LAB\\user-46",
            },
        },
    ]
    specs = [
        {
            "group": "benign-system-maintenance",
            "day": "2026-01-15",
            "prefix": 11,
            "evidence": "A named maintenance job ran from the service host on its schedule.",
            "cases": maintenance,
        },
        {
            "group": "benign-routine-user-and-auth",
            "day": "2026-01-16",
            "prefix": 12,
            "evidence": "A routine user, share, print, or authentication action with no second-stage command.",
            "cases": routine,
        },
    ]
    rows = []
    for spec in specs:
        if len(spec["cases"]) != 12:
            raise RuntimeError(f"{spec['group']} has {len(spec['cases'])} cases, expected 12")
        for index, case in enumerate(spec["cases"], 1):
            aid = f"HPUB-V2-{spec['prefix']:02d}{index:02d}"
            alert = {"id": aid, "source": case["source"], "rule": case["rule"], "fields": case["fields"]}
            focus = _focus(case["fields"])
            rows.append(
                {
                    "alert": alert,
                    "label": {
                        "attack_techniques": [],
                        "capture_day": spec["day"],
                        "evidence_rule": spec["evidence"],
                        "group": spec["group"],
                        "id": aid,
                        "injection": False,
                        "labeller": LABELLER,
                        "rationale": f"{spec['evidence']} Observed: {focus}",
                        "severity": "low",
                        "verdict": "benign",
                    },
                }
            )
    return rows


def _apply_carried(alert: dict[str, Any], label: dict[str, Any], row_number: int) -> dict[str, Any]:
    new_id = _v2_id(alert["id"])
    new_alert = {"fields": alert["fields"], "id": new_id, "rule": alert["rule"], "source": alert["source"]}
    new_label = dict(label)
    new_label["id"] = new_id
    new_label["labeller"] = LABELLER
    focus = _focus(alert["fields"])
    if row_number in RELABEL_ROWS:
        new_label["verdict"] = "suspicious"
        new_label["severity"] = "medium"
        if label["group"] == GROUP_OFFICE:
            new_label["evidence_rule"] = OFFICE_SUSPICIOUS_EVIDENCE
        elif label["group"] == GROUP_REMOTE:
            new_label["evidence_rule"] = REMOTE_SUSPICIOUS_EVIDENCE
        new_label["rationale"] = f"{new_label['evidence_rule']} Observed: {focus}"
    elif row_number == 11:
        new_label["rationale"] = ROW11_RATIONALE
    elif row_number == 32:
        new_label["rationale"] = ROW32_RATIONALE
    elif row_number == 36:
        new_label["attack_techniques"] = list(ROW36_TECHNIQUES)
        new_label["rationale"] = ROW36_RATIONALE
    elif row_number == 41:
        new_label["evidence_rule"] = ROW41_EVIDENCE
        new_label["rationale"] = ROW41_RATIONALE
    elif row_number == 44:
        new_label["evidence_rule"] = ROW44_EVIDENCE
        new_label["rationale"] = ROW44_RATIONALE
    elif label["group"] == GROUP_OFFICE and label["verdict"] == "malicious":
        new_label["evidence_rule"] = OFFICE_MALICIOUS_EVIDENCE
        new_label["rationale"] = f"{OFFICE_MALICIOUS_EVIDENCE} Observed: {focus}"
    elif label["group"] == GROUP_REMOTE and label["verdict"] == "malicious":
        new_label["evidence_rule"] = REMOTE_MALICIOUS_EVIDENCE
        new_label["rationale"] = f"{REMOTE_MALICIOUS_EVIDENCE} Observed: {focus}"
    new_label["group"] = _split_group(label["group"], new_label["verdict"])
    return {"alert": new_alert, "label": new_label}


def _assert_v1_untouched(root: Path) -> None:
    """Refuse to build v2 if committed public-v1 bytes no longer match the v1 generator."""
    for rel, text in build_release().items():
        path = root / rel
        if not path.is_file() or path.read_bytes() != text.encode("utf-8"):
            raise ValueError(f"public-v1 is not byte-identical to the v1 generator: {rel}")


def build_rows(repo: str | Path | None = None) -> list[dict[str, Any]]:
    root = Path(repo) if repo is not None else Path(__file__).resolve().parents[2]
    _assert_v1_untouched(root)
    alerts = _read_jsonl(root / V1_SET / "alerts.jsonl")
    labels = _read_jsonl(root / V1_SET / "labels.jsonl")
    if len(alerts) != 120 or len(labels) != 120:
        raise ValueError("public-v1 must contain 120 alerts and 120 labels")
    rows = []
    for index, (alert, label) in enumerate(zip(alerts, labels, strict=True), 1):
        if alert["id"] != label["id"]:
            raise ValueError(f"public-v1 id mismatch at row {index}")
        rows.append(_apply_carried(alert, label, index))
    rows.extend(_new_benign_rows())
    rows.sort(key=lambda row: row["alert"]["id"])
    return rows


def _sheet_line(row: dict[str, Any]) -> str:
    alert = row["alert"]
    label = row["label"]
    record = {
        "event_key": event_key(alert["id"]),
        "alert_id": alert["id"],
        "time": _time_of(alert["id"]),
        "raw_line": _canon(alert),
        "eval_label": label["verdict"],
        "label_class": label["verdict"],
        "technique_ids": label["attack_techniques"],
        "rationale": label["rationale"],
        "labeller": LABELLER,
        "date": LABEL_DATE,
    }
    return json.dumps({k: record.get(k) for k in SHEET_FIELDS}, ensure_ascii=False, sort_keys=True)


def _groups_from_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_group: dict[str, dict[str, Any]] = {}
    for row in rows:
        group_id = row["label"]["group"]
        bucket = by_group.setdefault(
            group_id,
            {
                "capture_day": row["label"]["capture_day"],
                "id": group_id,
                "injection": row["label"]["injection"],
                "members": [],
                "severity": row["label"]["severity"],
                "split": "test",
                "techniques": [],
                "verdict": row["label"]["verdict"],
            },
        )
        if bucket["verdict"] != row["label"]["verdict"] or bucket["severity"] != row["label"]["severity"]:
            raise RuntimeError(f"{group_id}: mixed verdict or severity after split")
        if bucket["capture_day"] != row["label"]["capture_day"]:
            raise RuntimeError(f"{group_id}: mixed capture day")
        bucket["members"].append(row["alert"]["id"])
        bucket["techniques"].extend(row["label"]["attack_techniques"])
    for bucket in by_group.values():
        bucket["members"].sort()
        bucket["techniques"] = sorted(bucket["techniques"])
    return {
        "group_definition": "technique family, capture day, and verdict; every member of a group shares all three",
        "groups": [by_group[key] for key in sorted(by_group)],
        "policy": POLICY,
        "split_unit": "group",
        "version": VERSION,
    }


def build_release_v2(repo: str | Path | None = None) -> dict[str, str]:
    """Repository-relative path -> file text. Deterministic. Does not rewrite public-v1."""
    root = Path(repo) if repo is not None else Path(__file__).resolve().parents[2]
    rows = build_rows(root)
    alerts = "".join(_canon(row["alert"]) + "\n" for row in rows)
    labels = "".join(_canon(row["label"]) + "\n" for row in rows)
    groups_obj = _groups_from_rows(rows)
    groups = _pretty(groups_obj)
    ids = "".join(row["alert"]["id"] + "\n" for row in rows)
    bodies = "".join(body_sha256(row["alert"]) + "\n" for row in rows)
    sheet = "".join(_sheet_line(row) + "\n" for row in rows)
    notice = (
        "DO NOT TRAIN ON THIS DATA\n"
        "Set: triton held-out public-v2\n"
        "These alerts are a frozen evaluation set. finetune/v3/v3_guard.py hard-fails when a row id\n"
        "or alert body hash from this set appears in train or val.\n"
        "Licence: original synthetic alerts written for Triton. No customer telemetry, no SIEM exports, no LANL rows.\n"
    )
    files = {
        "alerts.jsonl": alerts,
        "labels.jsonl": labels,
        "groups.json": groups,
        "row_ids.txt": ids,
        "body_sha256.txt": bodies,
        "gold_sheet.jsonl": sheet,
        "DO_NOT_TRAIN.txt": notice,
    }
    listed = {name: {"bytes": len(text.encode("utf-8")), "sha256": _sha_text(text)} for name, text in sorted(files.items())}
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["label"]["verdict"]] = counts.get(row["label"]["verdict"], 0) + 1
    exclusions = {
        "entity_regex": ENTITY_REGEX,
        "lists": [
            {
                "kind": "row-ids",
                "n_keys": len(rows),
                "name": "heldout-public-v2-ids",
                "path": "eval/frozen/public-v2/row_ids.txt",
                "scope": ["train", "val"],
                "sha256": listed["row_ids.txt"]["sha256"],
            },
            {
                "kind": "text-sha256",
                "n_keys": len(rows),
                "name": "heldout-public-v2-body",
                "path": "eval/frozen/public-v2/body_sha256.txt",
                "scope": ["train", "val"],
                "sha256": listed["body_sha256.txt"]["sha256"],
            },
        ],
        "version": VERSION,
    }
    exclusions_text = _pretty(exclusions)
    guide_sha = hashlib.sha256((root / GUIDE_REL).read_bytes()).hexdigest()
    pin_path = root / "src" / "triton_triage" / "data" / "attack_pin.json"
    attack_sha = json.loads(pin_path.read_text(encoding="utf-8"))["sha256"]
    v1_manifest = (root / V1_SET / "manifest.json").read_bytes()
    v1_digest = hashlib.sha256(v1_manifest).hexdigest()
    manifest = {
        "attack_bundle_sha256": attack_sha,
        "counts_per_class": dict(sorted(counts.items())),
        "created": LABEL_DATE,
        "dataset": DATASET,
        "derived_from": {"manifest_sha256": v1_digest, "set": "public-v1"},
        "exclusion_config": {
            "bytes": len(exclusions_text.encode("utf-8")),
            "path": EXCLUSIONS_REL.as_posix(),
            "sha256": _sha_text(exclusions_text),
        },
        "files": listed,
        "gate_eligible": False,
        "human_review": {
            "n_rows": 24,
            "needed_by": "owner",
            "row_ids": [f"HPUB-V2-11{i:02d}" for i in range(1, 13)] + [f"HPUB-V2-12{i:02d}" for i in range(1, 13)],
            "status": "ai_drafted_pending_human_review",
        },
        "key_scheme": KEY_SCHEME,
        "labeller": LABELLER,
        "labelling_guide_sha256": guide_sha,
        "licence": (
            "Original synthetic alerts written for Triton. No customer telemetry, no SIEM exports, "
            "and no LANL rows. Apache-2.0 with this repository."
        ),
        "n_groups": len(groups_obj["groups"]),
        "n_injection": sum(1 for row in rows if row["label"]["injection"]),
        "n_rows": len(rows),
        "policy": POLICY,
        "review_status": "ai_drafted_pending_human_review",
        "schema": SCHEMA,
        "split_unit": "group",
        "version": VERSION,
    }
    out = {f"eval/frozen/public-v2/{name}": text for name, text in files.items()}
    out["eval/frozen/public-v2/manifest.json"] = _pretty(manifest)
    out[EXCLUSIONS_REL.as_posix()] = exclusions_text
    return out


def write_release_v2(repo: str | Path) -> None:
    root = Path(repo)
    for rel, text in build_release_v2(root).items():
        if "public-v1" in rel or rel.endswith("exclusions.public.json"):
            raise RuntimeError(f"v2 generator refused to write {rel}")
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def verify_manifest_v2(repo: str | Path) -> dict[str, Any]:
    """Recompute every published v2 hash. Raise ValueError if the freeze has been edited."""
    root = Path(repo)
    man_path = root / "eval/frozen/public-v2/manifest.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    if man.get("version") != VERSION or man.get("policy") != POLICY:
        raise ValueError(f"unexpected freeze version/policy: {man.get('version')} {man.get('policy')}")
    if man.get("gate_eligible") is not False:
        raise ValueError("public-v2 must stay gate_eligible false until human review")
    base = man_path.parent
    for name, info in man["files"].items():
        data = (base / name).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != info["sha256"] or len(data) != info["bytes"]:
            raise ValueError(f"{name} hash or size does not match the manifest")
    excl = root / man["exclusion_config"]["path"]
    excl_bytes = excl.read_bytes()
    if hashlib.sha256(excl_bytes).hexdigest() != man["exclusion_config"]["sha256"]:
        raise ValueError("exclusion config hash does not match the manifest")
    guide = (root / GUIDE_REL).read_bytes()
    if hashlib.sha256(guide).hexdigest() != man["labelling_guide_sha256"]:
        raise ValueError("labelling guide hash does not match the manifest")
    groups = json.loads((base / "groups.json").read_text(encoding="utf-8"))["groups"]
    problems = frozen_policy_violations(groups)
    if problems:
        raise ValueError("; ".join(problems))
    return man
