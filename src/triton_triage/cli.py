"""Command line: triton-triage {triage,build-index,validate-ids,shadow}."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .alert_json import AlertShapeError, load_alert
from .attack import AttackIndex, build_sigma_titles
from .client import LocalModelClient, ModelConfig
from .shadow import ShadowError, run_shadow
from .triage import TriageResult, triage


def _think(v: str | None):
    if v is None:
        return None
    return {"false": False, "true": True, "none": None}.get(v.lower(), v)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="triton-triage", description="Triton: local-model alert triage for SecureSeaHorse")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("triage", help="triage one alert JSON file ('-' for stdin)")
    t.add_argument("alert")
    t.add_argument("--base-url", default=None, help="model server base URL; else TRITON_BASE_URL. There is no built-in host")
    t.add_argument("--model", default=os.environ.get("TRITON_MODEL", "triton-triage"))
    t.add_argument(
        "--protocol",
        choices=["ollama", "openai"],
        default=os.environ.get("TRITON_PROTOCOL", "ollama"),
        help="ollama: local model runtime (/api/chat); openai: standard chat-completions API (/v1/chat/completions)",
    )
    t.add_argument("--think", default=os.environ.get("TRITON_THINK", "false"), help="false|true|none|low|medium|high")
    t.add_argument("--attack-index", default=os.environ.get("TRITON_ATTACK_INDEX"), help="compact index from build-index")
    t.add_argument("--timeout", type=float, default=120.0)
    t.add_argument("--no-system", action="store_true", help="omit system prompt (model has it built in)")

    b = sub.add_parser("build-index", help="build a compact ATT&CK index from the official STIX bundle")
    b.add_argument("--stix", required=True, help="enterprise-attack.json")
    b.add_argument("--sigma-rules", help="optional path to a Sigma rules directory (needs PyYAML)")
    b.add_argument("--out", required=True)

    v = sub.add_parser("validate-ids", help="check technique IDs against the index")
    v.add_argument("--attack-index", required=True)
    v.add_argument("ids", nargs="+")

    s = sub.add_parser("shadow", help="read-only shadow triage; writes a local JSONL log only")
    s.add_argument("--alerts-file", default=None, help="local JSON, JSON array, or JSONL export; skips the SIEM GET")
    s.add_argument("--out", required=True, help="local JSONL path for triage results")
    s.add_argument("--base-url", default=None, help="model server base URL; else TRITON_BASE_URL. There is no built-in host")
    s.add_argument("--model", default=os.environ.get("TRITON_MODEL", "triton-triage"))
    s.add_argument(
        "--protocol",
        choices=["ollama", "openai"],
        default=os.environ.get("TRITON_PROTOCOL", "ollama"),
        help="ollama: local model runtime (/api/chat); openai: standard chat-completions API (/v1/chat/completions)",
    )
    s.add_argument("--think", default=os.environ.get("TRITON_THINK", "false"), help="false|true|none|low|medium|high")
    s.add_argument("--attack-index", default=os.environ.get("TRITON_ATTACK_INDEX"), help="compact index from build-index")
    s.add_argument("--timeout", type=float, default=120.0)

    a = p.parse_args(argv)
    if a.cmd == "build-index":
        idx = AttackIndex.from_stix(a.stix)
        if a.sigma_rules:
            idx.add_sigma_titles(build_sigma_titles(a.sigma_rules))
        idx.to_json(a.out)
        print(f"ATT&CK {idx.version}: {len(idx.t)} techniques -> {a.out}")
        return 0
    if a.cmd == "validate-ids":
        idx = AttackIndex.from_json(a.attack_index)
        kept, rep = idx.validate(a.ids, max_items=len(a.ids))
        print(json.dumps({"attack_index_version": idx.version, "kept": kept, "report": [vars(r) for r in rep]}, indent=2))
        return 0
    if a.cmd == "shadow":
        return _shadow_main(a)
    try:
        if a.alert == "-":
            alert = load_alert(sys.stdin)
        else:
            with open(a.alert, encoding="utf-8") as fh:
                alert = load_alert(fh)
    except (OSError, UnicodeError, json.JSONDecodeError, AlertShapeError) as e:
        failed = TriageResult(False, None, [f"alert could not be read: {e}"])
        print(json.dumps(failed.to_dict(), indent=2, ensure_ascii=False))
        return 2
    base_url = a.base_url or os.environ.get("TRITON_BASE_URL")
    if not base_url:
        print("triage: set TRITON_BASE_URL or pass --base-url", file=sys.stderr)
        return 2
    cfg = ModelConfig(
        base_url=base_url,
        model=a.model,
        protocol=a.protocol,
        timeout_s=a.timeout,
        think=_think(a.think),
        api_key=os.environ.get("TRITON_API_KEY"),
    )
    idx = AttackIndex.from_json(a.attack_index) if a.attack_index else None
    decoys = tuple(x.strip() for x in os.environ.get("TRITON_DECOY_SOURCES", "decoy,deception").split(",") if x.strip())
    res = triage(alert, LocalModelClient(cfg), idx, system_in_messages=not a.no_system, decoy_sources=decoys)
    print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    return 0 if res.ok else 2


def _shadow_main(a: argparse.Namespace) -> int:
    """Run one shadow pass. SIEM URL and token come from the environment only."""
    model_url = a.base_url or os.environ.get("TRITON_BASE_URL")
    if not model_url:
        print("shadow: set TRITON_BASE_URL or pass --base-url", file=sys.stderr)
        return 2
    cfg = ModelConfig(
        base_url=model_url,
        model=a.model,
        protocol=a.protocol,
        timeout_s=a.timeout,
        think=_think(a.think),
        api_key=os.environ.get("TRITON_API_KEY"),
    )
    idx = AttackIndex.from_json(a.attack_index) if a.attack_index else None
    decoys = tuple(x.strip() for x in os.environ.get("TRITON_DECOY_SOURCES", "decoy,deception").split(",") if x.strip())
    try:
        records = run_shadow(
            out_path=a.out,
            client=LocalModelClient(cfg),
            index=idx,
            alerts_file=a.alerts_file,
            decoy_sources=decoys,
        )
    except ShadowError as exc:
        print(f"shadow: {exc}", file=sys.stderr)
        return 2
    failed = sum(1 for row in records if not row.get("ok"))
    print(json.dumps({"wrote": len(records), "failed": failed, "out": a.out, "advisory": True}))
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
