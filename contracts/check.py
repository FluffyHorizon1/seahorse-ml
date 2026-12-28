"""Validate contract documents.

JSON Schema draft 2020-12 is the wire check. Two rules are applied beside it,
because the schema language does not express them on its own:

- A float that is NaN or infinity is rejected. ``type: number`` does not exclude
  those values in the schema library this repository tests with.
- A triage-result technique list is checked with ``technique_status``. The schema
  pattern is the SIEM regex. The callback is how this repository refuses an ID
  the pinned ATT&CK index does not list as active.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

ROOT = Path(__file__).resolve().parent
SCHEMAS = {
    "siem-alert/1.0.0": ROOT / "schemas" / "siem-alert.1.0.0.json",
    "triage-result/1.0.0": ROOT / "schemas" / "triage-result.1.0.0.json",
    "triage-result-request/1.0.0": ROOT / "schemas" / "triage-result-request.1.0.0.json",
    "triton-verdict/1.0.0": ROOT / "schemas" / "triton-verdict.1.0.0.json",
    "finding/1.0.0": ROOT / "schemas" / "finding.v1.json",
}
EXACT_VERSIONS = frozenset(SCHEMAS)
DETAIL_MAX_BYTES = 1024
_FORMAT = FormatChecker()
_TECHNIQUE_VERSIONS = frozenset({"triage-result/1.0.0", "triage-result-request/1.0.0"})
FINDING_LOCK = ROOT / "schemas" / "finding.lock"
FINDING_SCHEMA = SCHEMAS["finding/1.0.0"]

TechniqueStatus = Callable[[str], str | None]


def load_schema(version: str) -> dict[str, Any]:
    path = SCHEMAS[version]
    return json.loads(path.read_text(encoding="utf-8"))


def read_lock(path: Path | None = None) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in (path or FINDING_LOCK).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key.strip()] = value.strip()
    return fields


def intake(document: Any) -> str:
    """Return ``accepted`` or ``rejected``.

    A newer minor, an unknown major, or a missing ``schema_version`` /
    ``contract_version`` is rejected. The caller stores that document raw,
    counts it, and does not map it.
    """
    if document_version(document) not in EXACT_VERSIONS:
        return "rejected"
    return "accepted"


def document_version(document: Any) -> str:
    if not isinstance(document, dict):
        return ""
    contract = document.get("contract_version")
    if isinstance(contract, str) and contract:
        return contract
    version = document.get("schema_version")
    return version if isinstance(version, str) else ""


def nonfinite_messages(value: Any, path: str = "$") -> list[str]:
    if isinstance(value, float) and not math.isfinite(value):
        return [f"{path}: non-finite number"]
    if isinstance(value, dict):
        out: list[str] = []
        for key, item in value.items():
            out += nonfinite_messages(item, f"{path}.{key}")
        return out
    if isinstance(value, list):
        out = []
        for index, item in enumerate(value):
            out += nonfinite_messages(item, f"{path}[{index}]")
        return out
    return []


def _detail_messages(document: dict[str, Any]) -> list[str]:
    if document_version(document) != "siem-alert/1.0.0":
        return []
    detail = document.get("detail")
    if isinstance(detail, str) and len(detail.encode("utf-8")) > DETAIL_MAX_BYTES:
        return ["$.detail: longer than 1024 bytes"]
    return []


def _technique_messages(document: dict[str, Any], technique_status: TechniqueStatus | None) -> list[str]:
    if technique_status is None or document_version(document) not in _TECHNIQUE_VERSIONS:
        return []
    techniques = document.get("attack_techniques")
    if not isinstance(techniques, str) or techniques == "":
        return []
    messages: list[str] = []
    for technique_id in techniques.split(","):
        note = technique_status(technique_id)
        if note:
            messages.append(f"$.attack_techniques: {note}")
    return messages


def validate_document(document: Any, technique_status: TechniqueStatus | None = None) -> list[str]:
    """Return human-readable errors. An empty list means the document conforms."""
    if not isinstance(document, dict):
        return ["$: expected object"]
    messages = nonfinite_messages(document)
    version = document_version(document)
    if intake(document) == "rejected":
        messages.append(f"$: rejected contract version {version!r}")
        return messages
    schema = json.loads(SCHEMAS[version].read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=_FORMAT)
    messages += _detail_messages(document)
    schema_errors = sorted(validator.iter_errors(document), key=lambda err: list(err.path))
    for err in schema_errors:
        messages += _schema_messages(err)
    messages += _technique_messages(document, technique_status)
    return messages


def _schema_messages(err: ValidationError) -> list[str]:
    where = err.json_path or "$"
    messages = [f"{where}: {err.message}"]
    for sub in err.context:
        messages += _schema_messages(sub)
    return messages


def check_schema_files() -> None:
    for version, path in SCHEMAS.items():
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            raise ValueError(f"{path.name} is not draft 2020-12")
        if version == "finding/1.0.0":
            if schema.get("$id") != "https://schemas.scs.invalid/finding/v1.json":
                raise ValueError(f"{path.name} $id drifted from the finding pin")
            continue
        expected = f"https://schemas.scs.invalid/{version}.json"
        if schema.get("$id") != expected:
            raise ValueError(f"{path.name} $id is {schema.get('$id')!r}, expected {expected}")
        if "date-time" not in _FORMAT.checkers:
            raise ValueError("date-time format checking is not enabled")
