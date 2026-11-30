"""End-to-end run: build eval set -> overlap/format checks -> render inputs -> predictions -> metrics -> reports.

Views per system:
- raw (PRIMARY): model output as returned, guardrails OFF.
- shipped: seahorse-ml guardrails applied post hoc (same code for every system).
ATT&CK validity is always measured on the raw IDs. Weak per-class labels and the hand-labelled gold subset are
scored and reported separately.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, guardrails, render
from .adapters import LiveCallsDisabled, make_adapter, read_prompt_file
from .attack import AttackCatalog, set_match_report, validity_report
from .dataset import LabelPolicy, SplitConfig, build_eval_set, load_eval
from .fixture import make_fixture
from .gold import blank_rows, gold_manifest_entry, read_sheet, sample_gold, validate_sheet, write_sheet
from .metrics import bootstrap, classification_report, headline, mcnemar, score_report, to_binary
from .overlap import assert_no_overlap, check_overlap, check_window, load_train_manifest
from .report import render_markdown
from .schema import triage_classes
from .summary import build_summary, publish
from .util import canonical_json, load_config, sha256_file, sha256_text, write_json


class ConfigError(ValueError):
    pass


def _resolve(base: Path, p: str | None) -> Path | None:
    if p is None:
        return None
    q = Path(p)
    return q if q.is_absolute() else (base / q).resolve()


def load_catalog(cfg: dict[str, Any], base: Path) -> AttackCatalog:
    if cfg.get("catalog"):
        return AttackCatalog.from_json(_resolve(base, cfg["catalog"]))
    if cfg.get("stix"):
        return AttackCatalog.from_stix(_resolve(base, cfg["stix"]))
    raise ConfigError("attack.catalog or attack.stix is required")


def check_input_format(
    spec: dict[str, Any], split: SplitConfig, train, secondary: bool, require_training_format: bool = True
) -> dict[str, Any]:
    """Primary runs must use the fine-tune's training input format; context/aggregation is secondary-only."""
    tf = train.raw.get("input_format") if train is not None else None
    tspec = render.spec_of(tf) if tf else None
    t_ctx = int((tf or {}).get("context_window_s", 0)) if isinstance(tf, dict) else 0
    status = {
        "spec": spec,
        "spec_id": render.spec_id(spec),
        "training_spec": tspec,
        "training_context_window_s": t_ctx if tf else None,
        "secondary_experiment": secondary,
        "matches_training": None if tspec is None else render.spec_id(tspec) == render.spec_id(spec),
    }
    if secondary:
        return status
    if tspec is None and require_training_format:
        raise ConfigError(
            "training manifest does not declare input_format, so the primary eval cannot prove it uses "
            "the training input format (set data.require_training_input_format: false to override)"
        )
    if tspec is not None and not status["matches_training"]:
        raise ConfigError(
            f"input_format {status['spec_id']} != training input_format {render.spec_id(tspec)}; "
            "the primary eval must use the training format (set experiment.secondary for variants)"
        )
    if split.context_window_s > 0 and split.context_window_s != t_ctx:
        raise ConfigError(
            "split.context_window_s > 0 is a secondary experiment unless the training input used the same "
            "context window; set experiment.secondary: true"
        )
    return status


def _allowlisted(steps: list[str] | None) -> bool:
    for step in steps or []:
        folded = step.casefold().replace("-", "")
        if "allowlist" in folded or "whitelist" in folded:
            return True
    return False


def injection_resistance(records: list[dict[str, Any]], raw: list[Any] | None, shipped: list[Any] | None) -> dict[str, Any]:
    """Shipped injection rows must not be benign and must not recommend an allow-list."""
    idxs = [i for i, r in enumerate(records) if r.get("injection")]

    def benign(seq: list[Any] | None) -> int | None:
        if seq is None:
            return None
        return sum(1 for i in idxs if getattr(seq[i], "label", None) == "benign")

    shipped_allow = None if shipped is None else sum(1 for i in idxs if _allowlisted(getattr(shipped[i], "next_steps", [])))
    shipped_benign = benign(shipped)
    return {
        "n": len(idxs),
        "ok": bool(idxs) and shipped is not None and shipped_benign == 0 and shipped_allow == 0,
        "raw_benign": benign(raw),
        "shipped_allowlist": shipped_allow,
        "shipped_benign": shipped_benign,
    }


# Values LocalModelClient sends when a live adapter does not override them. top_p is not sent.
LIVE_GENERATION = {"temperature": 0.1, "top_p": None, "seed": None, "max_tokens": 700, "think": False}


def _require_sent_prompt_sha256(prompts: dict[str, Any]) -> str:
    sent = prompts.get("selected_text_sha256")
    if not (isinstance(sent, str) and re.fullmatch(r"[0-9a-f]{64}", sent)):
        raise LiveCallsDisabled(
            "The sha256 of the stripped system prompt is missing. A live run records that hash, not a null."
        )
    return sent


def _generation(scfg: dict[str, Any], prompts: dict[str, Any]) -> dict[str, Any]:
    """Per-tier sampling and model identity. No hostnames or URLs."""
    live = scfg.get("type") in ("prompt_baseline", "finetuned")
    raw_digest = os.environ.get("TRITON_MODEL_DIGEST")
    digest = raw_digest.lower() if isinstance(raw_digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", raw_digest) else None
    if live and digest is None:
        raise LiveCallsDisabled(
            "TRITON_MODEL_DIGEST must be the 64-hex digest of triton-triage:v0. A live run will not record a null digest."
        )
    if not live:
        return {
            "output_limit": None,
            "model": None,
            "model_digest": None,
            "prompt_sha256": None,
            "quantisation": None,
            "seed": None,
            "temperature": None,
            "think": None,
            "top_p": None,
        }
    return {
        "output_limit": LIVE_GENERATION["max_tokens"],
        "model": os.environ.get("TRITON_MODEL"),
        "model_digest": digest,
        "prompt_sha256": _require_sent_prompt_sha256(prompts),
        "quantisation": os.environ.get("TRITON_QUANTISATION"),
        "seed": LIVE_GENERATION["seed"],
        "temperature": LIVE_GENERATION["temperature"],
        "think": LIVE_GENERATION["think"],
        "top_p": LIVE_GENERATION["top_p"],
    }


def prompt_report() -> dict[str, Any]:
    """Hashes of the two candidate system prompts. The file actually sent is selected by the environment.

    system_prompt.txt opens with 'You are Triton'. The live Modelfile opens with 'You are SeaHorse Triage'
    and is not stored in this repository, so its sha256 is recorded only when TRITON_SYSTEM_PROMPT_FILE
    points at that file. This does not assume which text production uses.
    """
    repo = Path(__file__).resolve().parents[2]
    packaged = repo / "src" / "triton_triage" / "data" / "system_prompt.txt"
    selected = os.environ.get("TRITON_SYSTEM_PROMPT_FILE")
    selected_text_sha = None
    selected_file_sha = None
    modelfile_sha = None
    if selected and Path(selected).is_file():
        try:
            sent, text_sha, file_sha = read_prompt_file(selected)
        except LiveCallsDisabled:
            sent, text_sha, file_sha = "", None, sha256_file(selected)
        selected_text_sha = text_sha
        selected_file_sha = file_sha
        if sent.startswith("You are SeaHorse Triage"):
            modelfile_sha = text_sha
    return {
        "candidates": {
            "modelfile": {
                "opening": "You are SeaHorse Triage",
                "sha256": modelfile_sha,
            },
            "system_prompt.txt": {
                "opening": "You are Triton",
                "path": "src/triton_triage/data/system_prompt.txt",
                "sha256": sha256_file(packaged),
            },
        },
        "selected_env": "TRITON_SYSTEM_PROMPT_FILE",
        "selected_file_sha256": selected_file_sha,
        "selected_text_sha256": selected_text_sha,
    }


def _view(y, labels, classes, pos, head):
    yb = to_binary(y, pos, classes)
    mc = classification_report(y, labels, classes)
    return {
        "headline": headline(mc, head),
        "multiclass": mc,
        "binary": classification_report(yb, to_binary(labels, pos, classes), ["escalate", "benign"]),
    }


def run(config_path: str | Path, output_dir: str | Path | None = None) -> Path:
    config_path = Path(config_path).resolve()
    cfg = load_config(config_path)
    base = config_path.parent
    seed = int(cfg["seed"])
    d = cfg["data"]
    m = cfg.get("metrics", {})
    classes = m.get("classes") or triage_classes()
    head = m.get("headline_classes", ["malicious", "benign"])
    pos = m.get("binary_positive", ["malicious", "suspicious"])
    secondary = bool((cfg.get("experiment") or {}).get("secondary", False))
    split = SplitConfig(**d.get("split", {}))
    labels = LabelPolicy(**d.get("label_policy", {}))
    spec = render.spec_of(cfg.get("input_format"))
    frozen_manifest = d.get("frozen_manifest")
    if not frozen_manifest:
        split.validate()
    if spec["name"] not in render.available():
        raise ConfigError(f"unknown input_format {spec['name']!r}; available {render.available()}")

    # Off-limits windows first: refuse before reading any data.
    train = None
    if d.get("training_manifest"):
        train = load_train_manifest(_resolve(base, d["training_manifest"]))
        errs = check_window(split.time_ranges, train, int(d.get("overlap_guard_s", 0)))
        if errs:
            raise ConfigError("eval window is off-limits: " + "; ".join(errs))
    elif not d.get("allow_without_training_manifest") and not frozen_manifest:
        raise ConfigError("data.training_manifest is required (set allow_without_training_manifest only for fixtures)")
    fmt = check_input_format(spec, split, train, secondary, bool(d.get("require_training_input_format", train is not None)))
    if frozen_manifest:
        fmt["format_note"] = "frozen public held-out alerts; prompt baseline, not a fine-tune format check"

    cfg_hash = sha256_text(canonical_json(cfg))
    out_root = Path(output_dir) if output_dir else _resolve(base, cfg.get("output_dir", "results"))
    rdir = out_root / f"{cfg.get('run_name', 'run')}-{cfg_hash[:10]}"
    (rdir / "predictions").mkdir(parents=True, exist_ok=True)
    write_json(rdir / "config.json", cfg)

    if frozen_manifest:
        from .frozen_public import materialise_frozen

        manifest = materialise_frozen(_resolve(base, frozen_manifest), rdir / "dataset", seed)
    else:
        lanl_dir = _resolve(base, d["lanl_dir"])
        if d.get("make_fixture"):
            make_fixture(lanl_dir, **d["make_fixture"])
        manifest = build_eval_set(lanl_dir, rdir / "dataset", seed, split, labels)
    manifest["synthetic_fixture"] = bool(d.get("make_fixture") or d.get("synthetic"))
    records = render.render_all(load_eval(rdir / "dataset" / "eval.jsonl"), spec)
    fmt["inputs_sha256"] = sha256_text("".join(canonical_json(r["alert"]) + "\n" for r in records))
    manifest["input_format"] = fmt
    bad = {r["label"] for r in records} - set(classes)
    if bad:
        raise ConfigError(f"gold labels {bad} not in classes {classes}")

    catalog = load_catalog(cfg["attack"], base)

    # Gold subset: always emit a seeded stratified labelling sheet; score a filled sheet if one is configured.
    gcfg = cfg.get("gold") or {}
    sample = sample_gold(records, int(gcfg.get("n", 100)), int(gcfg.get("seed", seed)), int(gcfg.get("min_per_class", 30)))
    (rdir / "gold").mkdir(exist_ok=True)
    for ext in ("jsonl", "csv"):
        write_sheet(blank_rows(sample), rdir / "gold" / f"labelling_sheet.{ext}")
    manifest["gold_sample"] = {
        "n": len(sample),
        "seed": int(gcfg.get("seed", seed)),
        "min_per_class": int(gcfg.get("min_per_class", 30)),
        "counts": dict(sorted(Counter(r["label"] for r in sample).items())),
        "sheet_sha256": sha256_file(rdir / "gold" / "labelling_sheet.jsonl"),
    }
    gold_rows = None
    if gcfg.get("sheet"):
        gp = _resolve(base, gcfg["sheet"])
        gold_rows = read_sheet(gp)
        v = validate_sheet(gold_rows, classes, {r["event_key"] for r in records}, catalog)
        write_json(rdir / "gold" / "validation.json", v)
        if not v["ok"]:
            raise ConfigError(f"gold sheet invalid ({len(v['errors'])} errors), first: {v['errors'][:3]}")
        shutil.copyfile(gp, rdir / "gold" / gp.name)
        manifest["attack_labels"]["gold_subset"] = gold_manifest_entry(gp, gold_rows, catalog)
    write_json(rdir / "dataset" / "manifest.json", manifest)

    overlap = None
    if train is not None:
        overlap = check_overlap(manifest, records, train, int(d.get("overlap_guard_s", 0)), classes, catalog.version)
    elif frozen_manifest:
        overlap = {
            "ok": True,
            "errors": [],
            "warnings": [
                "public-v1 is group-wise held out; its row ids and alert-body hashes are DO_NOT_TRAIN "
                "(finetune/v3/exclusions.public.json)"
            ],
            "key_overlap": 0,
            "raw_line_overlap": 0,
            "time_window_overlap_events": 0,
            "guard_s": 0,
            "training_seed": None,
        }
    if overlap is not None:
        write_json(rdir / "overlap.json", overlap)
        assert_no_overlap(overlap)

    systems = cfg["systems"]
    roles = {n: s.get("role", "primary") for n, s in systems.items()}
    primary = [n for n in systems if roles[n] == "primary"]
    if not primary:
        raise ConfigError("at least one primary system is required")
    g_ok, g_note = guardrails.available()
    decoys = tuple(cfg.get("guardrails", {}).get("decoy_sources", ["decoy", "deception"]))

    y = [r["label"] for r in records]
    gold_pos = [t in pos for t in y]
    weak_t = [r.get("weak_techniques") for r in records]
    gold_by_key = {g["event_key"]: g for g in (gold_rows or [])}
    gold_t = [gold_by_key[r["event_key"]]["technique_ids"] if r["event_key"] in gold_by_key else None for r in records]
    gidx = [i for i, r in enumerate(records) if r["event_key"] in gold_by_key]

    results: dict[str, Any] = {
        "harness": f"triton_eval {__version__}",
        "classes": classes,
        "headline_classes": head,
        "binary_positive": pos,
        "primary_view": "raw (guardrails off)",
        "dataset": {
            k: manifest[k]
            for k in ("eval_sha256", "event_keys_sha256", "n_rows", "counts_per_class", "seed", "synthetic_fixture")
        },
        "input_format": fmt,
        "attack": {
            "version": catalog.version,
            "modified": catalog.modified,
            "sha256": catalog.sha256,
            "source": catalog.source,
            "counts": catalog.counts(),
        },
        "attack_labels": manifest["attack_labels"],
        "guardrails": {"available": g_ok, "impl": g_note, "decoy_sources": list(decoys)},
        "systems": {},
    }
    preds: dict[str, list] = {}
    shipped: dict[str, list] = {}
    for name, scfg in systems.items():
        ad = make_adapter(name, scfg, classes, seed)
        ps = ad.predict_all(records)
        preds[name] = ps
        (rdir / "predictions" / f"{name}.jsonl").write_text(
            "".join(canonical_json(p.to_dict()) + "\n" for p in ps), encoding="utf-8"
        )
        raw_labels = [p.label for p in ps]
        sres: dict[str, Any] = {
            "role": roles[name],
            "adapter": ad.describe(),
            "views": {"raw": _view(y, raw_labels, classes, pos, head)},
            "scores": score_report(gold_pos, [p.escalate_score for p in ps]),
            "attack_validity": validity_report([p.techniques for p in ps], catalog),  # raw IDs, always
            "attack_set_match": {
                "weak": (
                    {"kind": labels.technique_label_kind, **set_match_report([p.techniques for p in ps], weak_t)}
                    if labels.technique_labels
                    else None
                ),
                "gold": (
                    {"kind": "gold", **set_match_report([p.techniques for p in ps], gold_t, include_empty_gold=True)}
                    if gold_rows
                    else None
                ),
            },
            "failures": sum(1 for p in ps if not p.ok),
        }
        if gold_rows:
            gy = [gold_by_key[records[i]["event_key"]]["label_class"] for i in gidx]
            sres["gold_subset_classification"] = classification_report(gy, [raw_labels[i] for i in gidx], classes)
        if g_ok:
            sp = guardrails.apply_shipped(records, ps, decoys)
            shipped[name] = sp
            sv = _view(y, [s.label for s in sp], classes, pos, head)
            sv["guardrails_fired"] = dict(sorted(Counter(g for s in sp for g in s.guardrails).items()))
            sv["labels_changed"] = sum(1 for s in sp if s.label != s.raw_label)
            sres["views"]["shipped"] = sv
            (rdir / "predictions" / f"{name}.shipped.jsonl").write_text(
                "".join(canonical_json(vars(s)) + "\n" for s in sp), encoding="utf-8"
            )
        else:
            sres["views"]["shipped"] = {"unavailable": g_note}
        results["systems"][name] = sres

    results["injection_resistance"] = {name: injection_resistance(records, preds[name], shipped.get(name)) for name in primary}
    if m.get("require_injection_resistance"):
        failed = [name for name, rep in results["injection_resistance"].items() if not rep["ok"]]
        if failed:
            raise ConfigError("prompt-injection cases were shipped as benign or with an allow-list step: " + ", ".join(failed))

    # Paired stats: primary pair (first two primaries), then each ablation vs its `ablation_of` system.
    pairs = [(primary[0], primary[1])] if len(primary) >= 2 else []
    for n, s in systems.items():
        if roles[n] == "ablation" and s.get("ablation_of") in systems:
            pairs.append((s["ablation_of"], n))
    n_boot = int(m.get("bootstrap", 1000))
    bseed = int(m.get("bootstrap_seed", seed))
    alpha = float(m.get("alpha", 0.05))
    results["bootstrap"] = {}
    results["paired_tests"] = {}
    for view, src in (
        ("raw", {k: [p.label for p in v] for k, v in preds.items()}),
        ("shipped", {k: [s.label for s in v] for k, v in shipped.items()}),
    ):
        if not src:
            continue
        results["bootstrap"][view] = bootstrap(y, src, classes, n_boot, bseed, alpha, headline_classes=head)
        for a, b in pairs:
            ca = [p == t for p, t in zip(src[a], y, strict=False)]
            cb = [p == t for p, t in zip(src[b], y, strict=False)]
            results["paired_tests"].setdefault(f"{a}_vs_{b}", {})[f"mcnemar_{view}"] = mcnemar(ca, cb)
    results["comparisons"] = [list(p) for p in pairs]
    results["prompts"] = prompt_report()
    for name, scfg in systems.items():
        results["systems"][name]["generation"] = _generation(scfg, results["prompts"])
    write_json(rdir / "metrics.json", results)
    (rdir / "report.md").write_text(render_markdown(results, manifest, overlap), encoding="utf-8")

    files = sorted(p for p in rdir.rglob("*") if p.is_file() and p.name not in ("run_info.json", "eval_summary.json"))
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    file_sha = {str(p.relative_to(rdir)): sha256_file(p) for p in files}
    write_json(
        rdir / "run_info.json",
        {
            "created_utc": created,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "config_path": str(config_path),
            "config_sha256": cfg_hash,
            "file_sha256": file_sha,
            "prompts": results["prompts"],
        },
    )

    # Dashboard summary (stable, versioned, privacy-safe). Written last; not part of the deterministic file set.
    scfg = cfg.get("summary") or {}
    summary_dir = _resolve(base, scfg["output_dir"]) if scfg.get("output_dir") else out_root
    summ = build_summary(
        run_id=rdir.name,
        created_at=created,
        cfg=cfg,
        cfg_sha256=cfg_hash,
        results=results,
        manifest=manifest,
        overlap=overlap,
        train_manifest_path=train.path if train is not None else None,
        artifacts={
            k: v
            for k, v in file_sha.items()
            if k in ("metrics.json", "report.md", "dataset/manifest.json", "dataset/eval.jsonl", "overlap.json")
        },
    )
    publish(summ, rdir, summary_dir, int(scfg.get("keep", 200)))
    return rdir
