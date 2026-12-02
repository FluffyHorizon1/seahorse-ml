"""Triage result schema (JSON Schema draft 2020-12) and a small dependency-free validator for it."""

from __future__ import annotations

import json
import math
import re
from importlib import resources
from typing import Any


def load_schema() -> dict[str, Any]:
    return json.loads(resources.files("triton_triage").joinpath("data/triage-v1.schema.json").read_text("utf-8"))


def load_system_prompt() -> str:
    return resources.files("triton_triage").joinpath("data/system_prompt.txt").read_text("utf-8").strip()


_TYPES = {"object": dict, "array": list, "string": str, "number": (int, float), "integer": int, "boolean": bool}


def validate(instance: Any, schema: dict[str, Any] | None = None, path: str = "$") -> list[str]:
    """Return a list of human-readable errors (empty list = valid).

    Supports the keywords the triage schema uses: type, enum, required, properties,
    additionalProperties (false), items, maxItems, minimum, maximum, maxLength, pattern.

    Non-finite numbers (NaN, infinities, and integers that overflow a float) are rejected.
    Strings and lists over ``maxLength`` / ``maxItems`` are rejected, not truncated.
    """
    schema = schema if schema is not None else load_schema()
    errs: list[str] = []
    t = schema.get("type")
    if t:
        py = _TYPES[t]
        if isinstance(instance, bool) and t in ("number", "integer"):
            return [f"{path}: expected {t}, got boolean"]
        if not isinstance(instance, py):
            return [f"{path}: expected {t}, got {type(instance).__name__}"]
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: {instance!r} not in {schema['enum']}")
    if isinstance(instance, dict):
        for k in schema.get("required", []):
            if k not in instance:
                errs.append(f"{path}: missing required key {k!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in instance:
                if k not in props:
                    errs.append(f"{path}: unexpected key {k!r}")
        for k, sub in props.items():
            if k in instance:
                errs += validate(instance[k], sub, f"{path}.{k}")
    if isinstance(instance, list):
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, v in enumerate(instance):
                errs += validate(v, schema["items"], f"{path}[{i}]")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        try:
            finite = math.isfinite(instance)
        except OverflowError:
            finite = False
        if not finite:
            # NaN compares false with every bound, so minimum/maximum would let it through.
            errs.append(f"{path}: not a finite number")
        else:
            if "minimum" in schema and instance < schema["minimum"]:
                errs.append(f"{path}: below minimum {schema['minimum']}")
            if "maximum" in schema and instance > schema["maximum"]:
                errs.append(f"{path}: above maximum {schema['maximum']}")
    if isinstance(instance, str):
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errs.append(f"{path}: does not match {schema['pattern']}")
    return errs
