"""Pluggable alert renderers: eval event -> model input (seahorse-ml alert dict {id, source, rule, fields}).

The PRIMARY eval must use the exact input format the fine-tune was trained on (declared in the Tech Lead training
manifest as `input_format`). Pick it with `input_format: {name: ..., params: {...}}` in the run config.

Registered formats:
- seahorse_alert_v1: LANL auth fields as structured alert fields (default; matches seahorse-ml examples/alerts).
- lanl_raw_line:     the untouched LANL CSV line, e.g. {"raw": "1,U1@DOM1,..."} (plus optional header).
- template:          params.template is a str.format template over the event fields -> {"text": ...}.
Custom formats: `register("name")(fn)` where fn(record, **params) -> alert dict.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .util import canonical_json, sha256_text

Renderer = Callable[..., dict[str, Any]]
_REG: dict[str, Renderer] = {}

AUTH_FIELDS = [
    "time",
    "src_user",
    "dst_user",
    "src_computer",
    "dst_computer",
    "auth_type",
    "logon_type",
    "auth_orientation",
    "outcome",
]

# Fields of the custom training input format triton_lanl_auth_features_v1, in training order (a2-manifest.json).
LANL_FEATURE_FIELDS = [
    "user",
    "src_computer",
    "dst_computer",
    "pair_seen_in_baseline",
    "user_known_dst_count",
    "dst_new_for_user",
    "src_activity_baseline",
]


def register(name: str) -> Callable[[Renderer], Renderer]:
    def deco(fn: Renderer) -> Renderer:
        _REG[name] = fn
        return fn

    return deco


def available() -> list[str]:
    return sorted(_REG)


def _base(record: dict[str, Any], source: str, rule: str) -> dict[str, Any]:
    return {"id": record["event_key"][:16], "source": source, "rule": rule}


@register("seahorse_alert_v1")
def _seahorse(
    record: dict[str, Any], source: str = "lanl-cyber1", rule: str = "Windows authentication event", include_context: bool = True
) -> dict[str, Any]:
    ev = record["event"]
    fields = {k: ev[k] for k in AUTH_FIELDS if k in ev}
    if include_context and "context" in ev:
        fields["context"] = ev["context"]
    return {**_base(record, source, rule), "fields": fields}


@register("lanl_raw_line")
def _raw(
    record: dict[str, Any], source: str = "lanl-cyber1", rule: str = "auth.txt event", include_header: bool = False
) -> dict[str, Any]:
    fields: dict[str, Any] = {"raw": record["raw_line"]}
    if include_header:
        fields["columns"] = ",".join(AUTH_FIELDS)
    return {**_base(record, source, rule), "fields": fields}


@register("template")
def _template(
    record: dict[str, Any], template: str = "", source: str = "lanl-cyber1", rule: str = "Windows authentication event"
) -> dict[str, Any]:
    if not template:
        raise ValueError("input_format 'template' needs params.template")
    return {**_base(record, source, rule), "fields": {"text": template.format(**record["event"], raw=record["raw_line"])}}


@register("triton_lanl_auth_features_v1")
def _lanl_features(
    record: dict[str, Any],
    source: str = "auth",
    rule: str = "Unusual authentication (ML anomaly score)",
    neutralise_shortcuts: bool = False,
    src_activity_fill: int | None = None,
) -> dict[str, Any]:
    """The fine-tune's training input format: one auth event (user/src/dst) + 4 baseline features, k=5 candidates.

    Reproduces prep_new.build_lanl + triton_triage.build_messages framing. Features come from record["features"].
    neutralise_shortcuts (shortcut ablation): drop src_activity_baseline's leaked value (replace with
    `src_activity_fill`, default None) and strip the fixed source/rule header so header->label correlations can't help.
    """
    f = record["features"]
    fields = {k: f[k] for k in LANL_FEATURE_FIELDS}
    if neutralise_shortcuts:
        fields["src_activity_baseline"] = src_activity_fill
        source, rule = "event", "authentication"
    aid = record.get("alert_id") or ("FT" + record["event_key"][:5].upper())
    return {"id": aid, "source": source, "rule": rule, "fields": fields}


@register("frozen_alert_v1")
def _frozen_alert(record: dict[str, Any]) -> dict[str, Any]:
    """Pass through a frozen public-v1 alert. Labels stay off the model input."""
    alert = record["event"]["alert"]
    return {"id": alert["id"], "source": alert["source"], "rule": alert["rule"], "fields": dict(alert.get("fields") or {})}


def spec_of(cfg: dict[str, Any] | str | None) -> dict[str, Any]:
    if cfg is None:
        return {"name": "seahorse_alert_v1", "params": {}}
    if isinstance(cfg, str):
        return {"name": cfg, "params": {}}
    return {"name": cfg["name"], "params": dict(cfg.get("params") or {})}


def spec_id(spec: dict[str, Any]) -> str:
    """Comparable identity of a format (name + params), used to match the training manifest."""
    return f"{spec['name']}:{sha256_text(canonical_json(spec.get('params') or {}))[:12]}"


def render_all(records: list[dict[str, Any]], spec: dict[str, Any]) -> list[dict[str, Any]]:
    fn = _REG.get(spec["name"])
    if fn is None:
        raise ValueError(f"unknown input_format {spec['name']!r}; available: {available()}")
    out = []
    for r in records:
        r2 = dict(r)
        r2["alert"] = fn(r, **spec.get("params", {}))
        out.append(r2)
    return out
