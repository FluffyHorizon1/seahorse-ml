"""Stable, versioned eval summary for the Triton Analytics dashboard (schema: schemas/eval_summary.v1.schema.json).

Contract:
- `schema` = "triton-eval-summary", `schema_version` = semver. Additive changes bump MINOR; renames/removals bump MAJOR.
- Every key is always present; absent data is null (so the dashboard can render empty states).
- Privacy: no secrets, no env values, no raw event lines, no absolute paths (file names + SHA-256 only).
- Written to <run dir>/eval_summary.json and to <summary dir>/<run_id>/eval_summary.json,
  <summary dir>/latest/eval_summary.json (atomic temp+rename) and <summary dir>/index.json (newest first).
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from . import __version__
from .util import sha256_file, sha256_text

SCHEMA_ID = "triton-eval-summary"
SCHEMA_VERSION = "1.0.0"
INDEX_SCHEMA = "triton-eval-index"
LIVE_TYPES = {"prompt_baseline", "finetuned", "PromptBaselineAdapter", "FineTunedAdapter", "TritonEndpointAdapter"}
PKG_DIR = Path(__file__).resolve().parent


# ---------------- harness identity ----------------


def harness_info() -> dict[str, Any]:
    sha = None
    try:
        r = subprocess.run(["git", "-C", str(PKG_DIR), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and len(r.stdout.strip()) == 40:
            sha = r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    src = "".join(f"{p.name}:{sha256_file(p)}\n" for p in sorted(PKG_DIR.glob("*.py")))
    return {"name": "triton_eval", "version": __version__, "git_sha": sha, "source_sha256": sha256_text(src)}


# ---------------- helpers ----------------


def _cm(cm: dict[str, Any] | None) -> dict[str, Any] | None:
    if not cm:
        return None
    return {
        "row_labels": list(cm["rows_gold"]),
        "col_labels": list(cm["cols_pred"]),
        "matrix": cm["matrix"],
        "rows_are": "gold",
        "cols_are": "predicted",
    }


def _ci(boot: dict[str, Any] | None, system: str, stat: str) -> list[float] | None:
    try:
        v = boot["systems"][system][stat]
        return [float(v[0]), float(v[1])]
    except (KeyError, TypeError, IndexError):
        return None


def _diff_ci(boot: dict[str, Any] | None, a: str, b: str, stat: str) -> list[float] | None:
    """CI of (b - a)."""
    if not boot:
        return None
    d = boot.get("differences", {})
    if f"{b}-{a}" in d:
        lo, hi = d[f"{b}-{a}"][stat]
        return [float(lo), float(hi)]
    if f"{a}-{b}" in d:
        lo, hi = d[f"{a}-{b}"][stat]
        return [-float(hi), -float(lo)]
    return None


def _null_view() -> dict[str, Any]:
    return {
        "available": False,
        "unavailable_reason": None,
        "headline": None,
        "escalate_vs_benign": None,
        "multiclass": None,
        "scores": None,
        "guardrails": None,
    }


def _view(
    v: dict[str, Any] | None, boot: dict[str, Any] | None, name: str, scores: dict[str, Any] | None, pos: list[str]
) -> dict[str, Any]:
    out = _null_view()
    if not v or "unavailable" in v:
        out["unavailable_reason"] = (v or {}).get("unavailable", "view not computed")
        return out
    mc, bi, hd = v["multiclass"], v["binary"], v["headline"]
    out["available"] = True
    out["headline"] = {
        "metric": "macro_f1",
        "classes": hd["classes"],
        "value": hd["macro_f1"],
        "ci": _ci(boot, name, "headline_macro_f1"),
        "per_class_f1": [{"label": c, "f1": hd[f"f1_{c}"]} for c in hd["classes"]],
    }
    e = bi["per_class"]["escalate"]
    out["escalate_vs_benign"] = {
        "positive_classes": pos,
        "precision": e["precision"],
        "recall": e["recall"],
        "f1": e["f1"],
        "macro_f1": bi["macro"]["f1"],
        "accuracy": bi["accuracy"],
        "confusion_matrix": _cm(bi["confusion_matrix"]),
    }
    out["multiclass"] = {
        "accuracy": mc["accuracy"],
        "accuracy_ci": _ci(boot, name, "accuracy"),
        "macro_f1": mc["macro"]["f1"],
        "macro_f1_ci": _ci(boot, name, "macro_f1"),
        "micro_f1": mc["micro"]["f1"],
        "weighted_f1": mc["weighted"]["f1"],
        "average_labels": mc["average_labels"],
        "invalid_predictions": mc["invalid_predictions"],
        "n": mc["n"],
        "per_class": [
            {"label": c, **{k: mc["per_class"][c][k] for k in ("precision", "recall", "f1", "support", "predicted")}}
            for c in mc["confusion_matrix"]["rows_gold"]
        ],
        "confusion_matrix": _cm(mc["confusion_matrix"]),
    }
    if scores is not None:
        out["scores"] = {
            "score": "escalate_probability",
            "pr_auc": scores["pr_auc"],
            "roc_auc": scores["roc_auc"],
            "coverage": scores["coverage"],
            "n_scored": scores["n_scored"],
            "n": scores["n"],
            "note": scores["note"] or None,
        }
    if "labels_changed" in v:
        out["guardrails"] = {
            "labels_changed": v["labels_changed"],
            "fired": [{"name": k, "count": n} for k, n in sorted(v["guardrails_fired"].items())],
        }
    return out


def _match(sm: dict[str, Any] | None, source: str) -> dict[str, Any]:
    base = {
        "label_source": source,
        "available": False,
        "n_labelled": None,
        "exact_match_rate": None,
        "mean_jaccard": None,
        "micro_precision": None,
        "micro_recall": None,
        "micro_f1": None,
        "parent_exact_match_rate": None,
    }
    if not sm:
        return base
    e = sm["exact_id"]
    return {
        **base,
        "available": True,
        "n_labelled": e["n_labelled"],
        "exact_match_rate": e["exact_match_rate"],
        "mean_jaccard": e["mean_jaccard"],
        "micro_precision": e["micro_precision"],
        "micro_recall": e["micro_recall"],
        "micro_f1": e["micro_f1"],
        "parent_exact_match_rate": sm["parent"]["exact_match_rate"],
    }


def _validity(v: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "valid_share",
        "strict_valid_share",
        "revoked_share",
        "deprecated_share",
        "unknown_share",
        "format_failure_share",
        "needed_normalisation_share",
    )
    out = {
        "measured_on": "raw_ids",
        "n_predicted_ids": v["n_predicted_ids"],
        "n_alerts_with_ids": v["n_alerts_with_ids"],
        **{k: v[k] for k in keys},
        "counts": dict(v["counts"]),
    }
    out["malformed_share"] = out.pop("format_failure_share")
    return out


def _kind(name: str, scfg: dict[str, Any], role: str, primary_index: int) -> str:
    if role == "ablation":
        return "ablation"
    if scfg.get("kind") in ("baseline", "fine_tune"):
        return scfg["kind"]
    t = scfg.get("type")
    if t == "prompt_baseline":
        return "baseline"
    if t == "finetuned":
        return "fine_tune"
    return "baseline" if primary_index == 0 else "fine_tune"


def _safe_name(s: str | None) -> str | None:
    if not s:
        return None
    return s if s.startswith(("http://", "https://")) else Path(s).name


# ---------------- build ----------------


def build_summary(
    *,
    run_id: str,
    created_at: str,
    cfg: dict[str, Any],
    cfg_sha256: str,
    results: dict[str, Any],
    manifest: dict[str, Any],
    overlap: dict[str, Any] | None,
    train_manifest_path: Path | None,
    artifacts: dict[str, str],
) -> dict[str, Any]:
    systems_cfg = cfg["systems"]
    sres = results["systems"]
    boot = results.get("bootstrap") or {}
    pos = results["binary_positive"]
    types = {n: (s.get("type") or "") for n, s in systems_cfg.items()}
    live = {n: t in LIVE_TYPES for n, t in types.items()}
    mode = (
        "live"
        if all(live.values())
        else "mock"
        if all(t == "mock" for t in types.values())
        else "file"
        if all(t == "file" for t in types.values())
        else "mixed"
    )
    sp = manifest["split"]
    fm = results["input_format"]
    gs = (manifest.get("attack_labels") or {}).get("gold_subset")
    wk = (manifest.get("attack_labels") or {}).get("weak_per_class")
    a = results["attack"]
    b_raw = boot.get("raw") or {}

    run = {
        "run_id": run_id,
        "created_at": created_at,
        "harness": harness_info(),
        "config_sha256": cfg_sha256,
        "seed": manifest["seed"],
        "mode": mode,
        "live": any(live.values()),
        "synthetic_fixture": bool(manifest.get("synthetic_fixture")),
        "secondary_experiment": bool(fm.get("secondary_experiment")),
        "split": {
            "name": sp["name"],
            "time_ranges": sp["time_ranges"],
            "neg_sample_rate": sp["neg_sample_rate"],
            "max_negatives": sp["max_negatives"],
            "max_positives": sp["max_positives"],
            "filters": sp["filters"],
            "context_window_s": sp["context_window_s"],
        },
        "dataset": {
            "id": manifest["dataset"],
            "key_scheme": manifest["key_scheme"],
            "n_rows": manifest["n_rows"],
            "counts_per_class": manifest["counts_per_class"],
            "eval_sha256": manifest["eval_sha256"],
            "event_keys_sha256": manifest["event_keys_sha256"],
            "manifest_sha256": artifacts.get("dataset/manifest.json"),
            "sources": [
                {"source": k, "file": v["file"], "bytes": v["bytes"], "sha256": v["sha256"]}
                for k, v in sorted(manifest["sources"].items())
            ],
        },
        "attack": {
            "version": a["version"],
            "modified": a["modified"] or None,
            "sha256": a["sha256"],
            "file": _safe_name(a.get("source")),
        },
        "training_manifest": (
            {
                "file": train_manifest_path.name,
                "sha256": sha256_file(train_manifest_path),
                "seed": (overlap or {}).get("training_seed"),
            }
            if train_manifest_path
            else None
        ),
        "overlap_check": (
            {
                "ok": overlap["ok"],
                "key_overlap": overlap["key_overlap"],
                "raw_line_overlap": overlap["raw_line_overlap"],
                "time_window_overlap_events": overlap["time_window_overlap_events"],
                "guard_s": overlap["guard_s"],
                "n_warnings": len(overlap["warnings"]),
            }
            if overlap
            else None
        ),
        "input_format": {
            "name": fm["spec"]["name"],
            "spec_id": fm["spec_id"],
            "matches_training": fm["matches_training"],
            "training_spec_id": _spec_id(fm["training_spec"]) if fm.get("training_spec") else None,
            "inputs_sha256": fm.get("inputs_sha256"),
        },
        "labels": {"classes": results["classes"], "headline_classes": results["headline_classes"], "binary_positive": pos},
        "attack_labels": {
            "weak": {"available": bool(wk), "label_source": "weak", "labels": (wk or {}).get("labels")},
            "gold": {
                "available": bool(gs),
                "label_source": "gold",
                "file": (gs or {}).get("file"),
                "sha256": (gs or {}).get("sha256"),
                "n_rows": (gs or {}).get("n_rows"),
                "n_labellers": len(gs["labellers"]) if gs else None,
                "attack_version": (gs or {}).get("attack_version"),
            },
        },
        "bootstrap": (
            {
                "n_boot": b_raw.get("n_boot"),
                "seed": b_raw.get("seed"),
                "ci_level": round(1 - float(b_raw["alpha"]), 6) if b_raw.get("alpha") is not None else None,
            }
            if b_raw
            else {"n_boot": None, "seed": None, "ci_level": None}
        ),
        "artifacts": [{"file": k, "sha256": v} for k, v in sorted(artifacts.items())],
    }

    primaries = [n for n in systems_cfg if sres[n]["role"] == "primary"]
    systems = []
    for name, scfg in systems_cfg.items():
        r = sres[name]
        ad = r["adapter"]
        views = r["views"]
        systems.append(
            {
                "name": name,
                "role": _kind(name, scfg, r["role"], primaries.index(name) if name in primaries else -1),
                "ablation_of": scfg.get("ablation_of"),
                "adapter": {
                    "type": types[name] or None,
                    "live": live[name],
                    "use_attack_candidates": ad.get("use_attack_candidates"),
                },
                "n": r["views"]["raw"]["multiclass"]["n"],
                "failures": r["failures"],
                "views": {
                    "raw": _view(views.get("raw"), boot.get("raw"), name, r.get("scores"), pos),
                    "as_shipped": _view(views.get("shipped"), boot.get("shipped"), name, None, pos),
                },
                "attack_validity": _validity(r["attack_validity"]),
                "attack_match": [
                    _match((r["attack_set_match"] or {}).get("weak"), "weak"),
                    _match((r["attack_set_match"] or {}).get("gold"), "gold"),
                ],
            }
        )

    comparisons = []
    kinds = {s["name"]: s["role"] for s in systems}
    for a_, b_ in results.get("comparisons", []):
        cv = {}
        for vname, vkey in (("raw", "raw"), ("as_shipped", "shipped")):
            va, vb = sres[a_]["views"].get(vkey) or {}, sres[b_]["views"].get(vkey) or {}
            if "headline" not in va or "headline" not in vb:
                cv[vname] = {
                    "available": False,
                    "headline_delta": None,
                    "headline_delta_ci": None,
                    "accuracy_delta": None,
                    "accuracy_delta_ci": None,
                    "mcnemar": None,
                }
                continue
            mc = (results.get("paired_tests", {}).get(f"{a_}_vs_{b_}") or {}).get(f"mcnemar_{vkey}")
            bt = boot.get(vkey)
            cv[vname] = {
                "available": True,
                "headline_delta": round(vb["headline"]["macro_f1"] - va["headline"]["macro_f1"], 6),
                "headline_delta_ci": _diff_ci(bt, a_, b_, "headline_macro_f1"),
                "accuracy_delta": round(vb["multiclass"]["accuracy"] - va["multiclass"]["accuracy"], 6),
                "accuracy_delta_ci": _diff_ci(bt, a_, b_, "accuracy"),
                "mcnemar": (
                    {"a_right_b_wrong": mc["a_right_b_wrong"], "a_wrong_b_right": mc["a_wrong_b_right"], "p_exact": mc["exact_p"]}
                    if mc
                    else None
                ),
            }
        comparisons.append(
            {
                "a": a_,
                "b": b_,
                "delta_is": "b_minus_a",
                "kind": "ablation" if "ablation" in (kinds.get(a_), kinds.get(b_)) else "primary",
                "views": cv,
            }
        )
    return {"schema": SCHEMA_ID, "schema_version": SCHEMA_VERSION, "run": run, "systems": systems, "comparisons": comparisons}


def _spec_id(spec: dict[str, Any]) -> str:
    from .render import spec_id

    return spec_id(spec)


# ---------------- atomic writes ----------------


def _lock_exclusive(handle) -> None:
    """Exclusive lock that works on POSIX and Windows."""
    if sys.platform == "win32":
        handle.seek(0)
        if handle.read(1) == b"":
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        return
    fcntl.flock(handle, fcntl.LOCK_EX)


def atomic_write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)  # atomic on POSIX: readers see the old or the new file, never a partial one
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _index_entry(s: dict[str, Any]) -> dict[str, Any]:
    r = s["run"]

    def head(role: str) -> float | None:
        for x in s["systems"]:
            if x["role"] == role and x["views"]["raw"]["available"]:
                return x["views"]["raw"]["headline"]["value"]
        return None

    return {
        "run_id": r["run_id"],
        "created_at": r["created_at"],
        "path": f"{r['run_id']}/eval_summary.json",
        "schema_version": s["schema_version"],
        "mode": r["mode"],
        "synthetic_fixture": r["synthetic_fixture"],
        "secondary_experiment": r["secondary_experiment"],
        "eval_sha256": r["dataset"]["eval_sha256"],
        "headline_baseline": head("baseline"),
        "headline_fine_tune": head("fine_tune"),
    }


def publish(summary: dict[str, Any], run_dir: Path, summary_dir: Path, keep: int = 200) -> dict[str, Path]:
    """Write run copy, per-run copy under summary_dir, latest pointer copy and index (all atomic)."""
    run_id = summary["run"]["run_id"]
    paths = {
        "run": run_dir / "eval_summary.json",
        "published": summary_dir / run_id / "eval_summary.json",
        "latest": summary_dir / "latest" / "eval_summary.json",
        "index": summary_dir / "index.json",
    }
    atomic_write_json(paths["run"], summary)
    if paths["published"].resolve() != paths["run"].resolve():
        atomic_write_json(paths["published"], summary)
    summary_dir.mkdir(parents=True, exist_ok=True)
    with open(summary_dir / ".index.lock", "a+b") as lk:
        _lock_exclusive(lk)
        runs: list[dict[str, Any]] = []
        if paths["index"].exists():
            try:
                runs = json.loads(paths["index"].read_text(encoding="utf-8")).get("runs", [])
            except (ValueError, OSError):
                runs = []
        runs = [x for x in runs if x.get("run_id") != run_id] + [_index_entry(summary)]
        runs.sort(key=lambda x: (x["created_at"], x["run_id"]), reverse=True)
        atomic_write_json(
            paths["index"],
            {
                "schema": INDEX_SCHEMA,
                "schema_version": "1.0.0",
                "summary_schema_version": SCHEMA_VERSION,
                "latest": runs[0]["run_id"],
                "runs": runs[:keep],
            },
        )
        # the latest pointer always follows the newest entry in the index
        if runs[0]["run_id"] == run_id:
            atomic_write_json(paths["latest"], summary)
    return paths
