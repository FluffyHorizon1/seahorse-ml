"""v3f scoring mode: per-source / per-record-type scoring of ANY predictions JSONL (no model calls, no network).

Inputs (all JSONL, one JSON object per line). Native format is Tech Lead's test_eval.jsonl:

  predictions  {id, gold, pred, raw, latency, source, record_type, lanl_redteam, injection}
               gold and pred are objects {verdict, severity, confidence, attack_techniques, summary,
               evidence, next_steps}. The scored label is pred.verdict vs gold.verdict; a missing or
               invalid pred.verdict is the invalid column. Flat rows (id/alert_id + label/verdict) still work.
  keys         prepared eval rows, joined on id == alert.id. meta.redteam_key holds the held-out key
               (predictions do not carry it). meta.key_scheme must be lanl-cyber1-v1 when present.
               source / record_type / gold are inferred from keys when missing; conflicts are fatal.
  train        training rows (gold, record_type, source) used to fit the dummy baselines.
  heldout def  supplied out of band (default eval/heldout/local/). Never commit it or the key list.
               eval/heldout/pin.json stores the sha256 of the sorted key list and of the definition.
               Every load checks that pin. A missing pin is an error.
  attack       ATT&CK Enterprise v20.1 catalog or attack_index JSON, for technique validity.

Field names. test_eval / flat: `source` = dataset source, `record_type` = auth|endpoint|netflow|...
Prepared rows: `meta.source` = dataset source, `alert.source` = record type, `meta.redteam_key`.

Rules implemented (decisions: Triton QA 30 Nov, PM 2 Dec):
  * held-out: score LANL red-team recall over the 298 renderable post-cut keys. FAIL if any of the 298 has no
    prediction row, or if either unrenderable key appears (predictions or keys). Footnote is printed.
  * report headline = novel-tuple recall (unseen user, source, destination). The project owner set F = 0.20 and
    G = 0.15 on 13 Dec 2026 23:27 UK. Overall LANL red-team recall on test/auth stays in the report and is still
    the regression metric: a drop against a baseline predictions file is a FAIL even when overall macro-F1 rises.
  * dummies per record type: majority and stratified (expected value) fitted on the TRAIN slice of the same record type.
    Lift over the slice majority is reported; for shortcut probes (--probe) lift must be <= 0.02. The global dummy
    (fitted on all train rows) is reported for transparency.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import numpy as np

from .attack import AttackCatalog, from_any, set_match_report, validity_report
from .metrics import INVALID, prf_from_confusion
from .novel_tuple import NOVEL_TUPLE_F, NOVEL_TUPLE_G, evaluate_novel_tuple_gate
from .summary import harness_info
from .util import canonical_json, sha256_text

SUMMARY_SCHEMA = "triton-eval-summary"
SUMMARY_VERSION = "1.2.0"
COMPATIBLE_WITH = ["1.0.0", "1.1.0"]
TASK = "v3f-scoring"
CLASSES = ["malicious", "suspicious", "benign"]
POSITIVE = "malicious"
LANL_SOURCE = "lanl-cyber1"
HEADLINE_ID = "novel_tuple_recall"
REDTEAM_RECALL_ID = "lanl_redteam_recall_test_auth"
FOOTNOTE = "excluded 2 unrenderable (source join gap)"
PROBE_MAX_LIFT = 0.02
PKG_ROOT = Path(__file__).resolve().parents[1]
LOCAL_DIR = PKG_ROOT / "heldout" / "local"
DEFAULT_DEF_NAME = "v3f_heldout_definition.json"
DEFAULT_KEYS_NAME = "v3f_test_redteam_keys_post_cut.txt"
DEFAULT_DEF = LOCAL_DIR / DEFAULT_DEF_NAME
PIN_PATH = PKG_ROOT / "heldout" / "pin.json"
ENV_DEF = "TRITON_HELDOUT_DEF"
ENV_KEYS = "TRITON_HELDOUT_KEYS"
KEY_SCHEME = "lanl-cyber1-v1"
RETIRED_DEFINITION_ROW = "v3f-heldout-definition"
ECE_BINS = 10


class V3fInputError(ValueError):
    """Fatal input problem (exit code 2). The message says what is wrong and how to fix it."""


def _r(x: float | None) -> float | None:
    return None if x is None else round(float(x), 6)


# ---------------------------------------------------------------- loading


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    rows = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise V3fInputError(f"cannot read {Path(path).name}: {e.strerror}") from None
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except ValueError:
            raise V3fInputError(f"{Path(path).name}:{n}: not valid JSON") from None
        if not isinstance(d, dict):
            raise V3fInputError(f"{Path(path).name}:{n}: expected a JSON object per line")
        rows.append(d)
    return rows


def _first(*vals: Any) -> Any:
    for v in vals:
        if v not in (None, ""):
            return v
    return None


def _as_obj(v: Any) -> dict[str, Any] | None:
    return v if isinstance(v, dict) else None


def _verdict(v: Any) -> Any:
    if isinstance(v, dict):
        return v.get("verdict")
    return v if isinstance(v, str) else None


def _techs(v: Any) -> list[Any] | None:
    if isinstance(v, dict):
        t = v.get("attack_techniques", v.get("techniques"))
        return list(t) if isinstance(t, list) else None
    if isinstance(v, list):
        return list(v)
    return None


def _sev(v: Any) -> str | None:
    if isinstance(v, dict):
        s = v.get("severity")
        return str(s) if s not in (None, "") else None
    return None


def _conf(v: Any) -> float | None:
    if not isinstance(v, dict):
        return None
    c = v.get("confidence")
    if c is None or isinstance(c, bool):
        return None
    try:
        f = float(c)
    except (TypeError, ValueError):
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return f


def _latency(v: Any) -> float | None:
    if v is None or isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f != f or f < 0 or f in (float("inf"), float("-inf")):
        return None
    return f


def _norm(d: dict[str, Any], role: str) -> dict[str, Any]:
    """Flatten one row. role = 'pred' (label from pred.verdict) | 'gold'/'train' (gold from gold.verdict or verdict)."""
    alert = d.get("alert") if isinstance(d.get("alert"), dict) else {}
    meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    nested = bool(alert)
    rid = _first(d.get("alert_id"), d.get("id"), alert.get("id"))
    pred_obj = _as_obj(d.get("pred"))
    gold_obj = _as_obj(d.get("gold"))
    if role == "pred":
        label = pred_obj.get("verdict") if pred_obj is not None else None
        if label is None:
            for k in ("label", "verdict", "prediction"):
                v = d.get(k)
                if isinstance(v, str):
                    label = v
                    break
        gold = (
            _verdict(gold_obj)
            if gold_obj is not None
            else _first(d.get("gold_label"), d.get("gold") if isinstance(d.get("gold"), str) else None)
        )
    else:
        label = None
        gold = _first(
            _verdict(gold_obj) if gold_obj is not None else None,
            d.get("gold_label"),
            d.get("verdict") if isinstance(d.get("verdict"), str) else None,
            d.get("label") if isinstance(d.get("label"), str) else None,
        )
    source = _first(meta.get("source"), d.get("dataset_source"))
    top_source = d.get("source")
    if source is None and isinstance(top_source, str) and (not nested or top_source != alert.get("source")):
        source = top_source
    rtype = _first(d.get("record_type"), alert.get("source") if nested else None)
    scheme = meta.get("key_scheme") or d.get("key_scheme")
    inj = d.get("injection")
    flag = d.get("lanl_redteam", meta.get("lanl_redteam"))
    return {
        "id": None if rid is None else str(rid),
        "label": label,
        "gold": gold,
        "source": source,
        "record_type": rtype,
        "split": _first(d.get("split"), meta.get("split")),
        "redteam_key": _first(d.get("redteam_key"), meta.get("redteam_key")),
        "auth_key": _first(d.get("auth_key"), meta.get("auth_key")),
        "key_scheme": scheme if isinstance(scheme, str) else None,
        "lanl_redteam": flag if isinstance(flag, bool) else None,
        "injection": inj if isinstance(inj, bool) else None,
        "latency": _latency(d.get("latency")),
        "pred_techniques": _techs(pred_obj) if role == "pred" else None,
        "gold_techniques": _techs(gold_obj) or _techs(d.get("techniques") if not gold_obj else None),
        "pred_severity": _sev(pred_obj) if role == "pred" else None,
        "gold_severity": _sev(gold_obj) or (str(d["severity"]) if d.get("severity") not in (None, "") else None),
        "pred_confidence": _conf(pred_obj) if role == "pred" else None,
        "gold_confidence": _conf(gold_obj) if gold_obj is not None else None,
    }


def load_rows(path: str | Path, role: str) -> list[dict[str, Any]]:
    rows = [_norm(d, role) for d in read_jsonl(path)]
    name = Path(path).name
    for i, r in enumerate(rows, 1):
        if role != "train" and r["id"] is None:
            raise V3fInputError(f"{name}: row {i} has no id (id|alert_id|alert.id)")
    return rows


def _dups(ids: Iterable[str]) -> list[str]:
    return [k for k, n in Counter(ids).items() if n > 1]


def check_key_scheme(rows: list[dict[str, Any]], name: str) -> list[str]:
    schemes = {r["key_scheme"] for r in rows if r.get("key_scheme")}
    if not schemes:
        return []
    if schemes - {KEY_SCHEME}:
        raise V3fInputError(f"{name}: key_scheme {sorted(schemes)} is not {KEY_SCHEME}")
    return []


# ---------------------------------------------------------------- held-out definition


def _env_path(name: str) -> Path | None:
    raw = os.environ.get(name, "").strip()
    return Path(raw) if raw else None


def normalise_key_list(text: str) -> list[str]:
    """Strip, drop blanks, lowercase, unique, sort. This is the form the pin hashes."""
    found = []
    for line in text.splitlines():
        item = line.strip().lower()
        if item:
            found.append(item)
    return sorted(set(found))


def key_list_sha256(keys: list[str]) -> str:
    """sha256 of the sorted, normalised key list (newline-joined, trailing newline)."""
    payload = ("\n".join(normalise_key_list("\n".join(keys))) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def definition_sha256(definition: dict[str, Any]) -> str:
    """sha256 of the definition's canonical JSON (sorted keys, compact separators, trailing newline)."""
    payload = (json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _read_text(path: Path, kind: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise V3fInputError(f"{path.name}: {kind} is not valid UTF-8") from None
    except OSError as e:
        raise V3fInputError(f"cannot read {kind} {path.name}: {e.strerror}") from None


def _read_json_object(path: Path, kind: str) -> dict[str, Any]:
    try:
        data = json.loads(_read_text(path, kind))
    except json.JSONDecodeError:
        raise V3fInputError(f"{path.name}: {kind} is not valid JSON") from None
    if not isinstance(data, dict):
        raise V3fInputError(f"{path.name}: {kind} must be a JSON object")
    return data


def _missing_def_message(path: Path) -> str:
    return (
        f"held-out definition not found at {path}. "
        "Supply it out of band under eval/heldout/local/ "
        f"(or set {ENV_DEF}, or pass --heldout-def). Do not commit the definition or the key list."
    )


def _missing_keys_message(path: Path) -> str:
    return (
        f"held-out key list not found at {path}. "
        "Supply it out of band under eval/heldout/local/ "
        f"(or set {ENV_KEYS}, or pass --heldout-keys). Do not commit the list."
    )


def _resolve_keys_path(def_path: Path, definition: dict[str, Any], keys_path: str | Path | None, *, explicit_def: bool) -> Path:
    if keys_path:
        candidate = Path(keys_path)
        if candidate.is_dir():
            name = definition.get("post_cut_keys_file") or DEFAULT_KEYS_NAME
            return candidate / str(name)
        return candidate
    name = definition.get("post_cut_keys_file")
    if explicit_def:
        if not name:
            raise V3fInputError(f"{def_path.name}: post_cut_keys_file is missing")
        return def_path.parent / str(name)
    env = _env_path(ENV_KEYS)
    if env is not None:
        if env.is_dir():
            return env / str(name or DEFAULT_KEYS_NAME)
        return env
    if name:
        return def_path.parent / str(name)
    return LOCAL_DIR / DEFAULT_KEYS_NAME


def _load_pin() -> dict[str, Any]:
    """The repo pin is mandatory on every load. A missing file is a hard error."""
    if not PIN_PATH.is_file():
        raise V3fInputError(f"held-out pin not found at {PIN_PATH}. Scoring refuses to run without eval/heldout/pin.json.")
    pin = _read_json_object(PIN_PATH, "pin")
    for field in ("keys_sha256", "definition_sha256"):
        digest = pin.get(field)
        if not isinstance(digest, str) or len(digest.strip()) != 64:
            raise V3fInputError(f"{PIN_PATH.name}: {field} pin is missing")
        pin[field] = digest.strip().lower()
    for field in ("n_keys", "renderable_expected"):
        if not isinstance(pin.get(field), int) or isinstance(pin.get(field), bool):
            raise V3fInputError(f"{PIN_PATH.name}: {field} pin is missing")
    return pin


def _verify_pin(keys: list[str], definition: dict[str, Any], renderable: set[str]) -> None:
    pin = _load_pin()
    digest = key_list_sha256(keys)
    if digest != pin["keys_sha256"] or len(keys) != pin["n_keys"]:
        raise V3fInputError(
            "held-out key list does not match the pinned sha256 "
            f"(expected {pin['keys_sha256']}, got {digest}; {len(keys)} keys, pin expects {pin['n_keys']})"
        )
    def_digest = definition_sha256(definition)
    if def_digest != pin["definition_sha256"]:
        raise V3fInputError(
            f"held-out definition does not match the pinned sha256 (expected {pin['definition_sha256']}, got {def_digest})"
        )
    if len(renderable) != pin["renderable_expected"]:
        raise V3fInputError(
            f"held-out definition has {len(renderable)} renderable keys; pin expects {pin['renderable_expected']}"
        )


def _require_definition_fields(definition: dict[str, Any], name: str) -> None:
    for field in ("post_cut_expected", "renderable_expected"):
        if field not in definition:
            raise V3fInputError(f"{name}: held-out definition is missing {field}")


def _refuse_retired_gate(pin: dict[str, Any]) -> None:
    """The retired v3f definition is not a scoring gate. The message names the row id only."""
    if pin.get("status") == "retired":
        raise V3fInputError(f"refusing retired held-out definition {RETIRED_DEFINITION_ROW} as a scoring gate")


def load_heldout(path: str | Path | None = None, keys_path: str | Path | None = None, *, as_gate: bool = False) -> dict[str, Any]:
    """Returns {post_cut_keys:set, unrenderable:{key:info}, renderable:set, ...}.

    The default definition and key list live under eval/heldout/local/ and are not in git.
    Every path (default, env, explicit definition, explicit key file) checks eval/heldout/pin.json.
    A missing pin, a mismatched list, or a changed definition is an error.

    ``as_gate`` is the scoring path. A retired pin fails closed before the definition is read.
    Historical reporting calls this with ``as_gate`` left false and can still load the definition.
    """
    if as_gate:
        _refuse_retired_gate(_load_pin())
    explicit_def = path is not None
    if explicit_def:
        p = Path(path)
    else:
        env_def = _env_path(ENV_DEF)
        p = env_def if env_def is not None else DEFAULT_DEF
    if not p.is_file():
        raise V3fInputError(_missing_def_message(p))
    d = _read_json_object(p, "held-out definition")
    _require_definition_fields(d, p.name)
    key_file = _resolve_keys_path(p, d, keys_path, explicit_def=explicit_def)
    if not key_file.is_file():
        raise V3fInputError(_missing_keys_message(key_file))
    post = normalise_key_list(_read_text(key_file, "held-out key list"))
    un: dict[str, Any] = {}
    for entry in d.get("unrenderable") or []:
        if not isinstance(entry, dict) or "key" not in entry:
            raise V3fInputError("held-out definition: an unrenderable entry is missing its key")
        norm = str(entry["key"]).strip().lower()
        un[norm] = {**entry, "key": norm}
    if len(post) != d["post_cut_expected"]:
        raise V3fInputError(f"held-out definition: {len(post)} post-cut keys, expected {d['post_cut_expected']}")
    if not set(un) <= set(post):
        raise V3fInputError("held-out definition: an unrenderable key is not in the post-cut key list")
    renderable = set(post) - set(un)
    if len(renderable) != d["renderable_expected"]:
        raise V3fInputError(f"held-out definition: {len(renderable)} renderable keys, expected {d['renderable_expected']}")
    _verify_pin(post, d, renderable)
    return {
        "definition": d,
        "post_cut_keys": set(post),
        "unrenderable": un,
        "renderable": renderable,
        "footnote": d.get("footnote", FOOTNOTE),
        "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
    }


# ---------------------------------------------------------------- merge


def merge_eval(
    preds: list[dict[str, Any]], keys: list[dict[str, Any]] | None, *, split: str | None = "test", classes: list[str] = CLASSES
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One record per eval row: pred label + gold/source/record_type (from keys when given, else from predictions)."""
    d = _dups(p["id"] for p in preds)
    if d:
        raise V3fInputError(f"predictions: {len(d)} duplicate ids, e.g. {d[:3]}")
    if keys is not None:
        d = _dups(k["id"] for k in keys)
        if d:
            raise V3fInputError(f"keys: {len(d)} duplicate ids, e.g. {d[:3]}")
        check_key_scheme(keys, "keys")
    check_key_scheme(preds, "predictions")
    pby = {p["id"]: p for p in preds}
    universe = keys if keys is not None else preds
    problems: list[str] = []
    identity = ("source", "record_type", "gold", "split", "redteam_key", "auth_key")
    from_pred = ("label", "lanl_redteam", "injection", "latency", "pred_techniques", "pred_severity", "pred_confidence")
    from_either = ("gold_techniques", "gold_severity", "gold_confidence", "key_scheme")
    out = []
    for u in universe:
        p = pby.get(u["id"])
        rec = {"id": u["id"], "has_pred": p is not None}
        for f in identity:
            a, b = u.get(f), (p or {}).get(f)
            if keys is not None and a is not None and b is not None and a != b:
                problems.append(f"id {u['id'][:16]}: field {f} differs between keys and predictions")
            rec[f] = _first(a, b)
        for f in from_either:
            a, b = u.get(f), (p or {}).get(f)
            if a is not None and b is not None:
                differ = set(map(str, a)) != set(map(str, b)) if isinstance(a, list) and isinstance(b, list) else a != b
                if differ:
                    problems.append(f"id {u['id'][:16]}: field {f} differs between keys and predictions")
            rec[f] = a if a is not None else b
        for f in from_pred:
            rec[f] = (p or {}).get(f)
        if rec["label"] is None and rec["has_pred"]:
            rec["label"] = None  # invalid column
        out.append(rec)
    missing = {f: [r["id"] for r in out if r[f] is None] for f in ("source", "record_type", "gold")}
    for f, ids in missing.items():
        if ids:
            hint = "" if keys is not None else " (pass --keys with the prepared eval rows to infer it)"
            problems.append(f"{len(ids)} rows have no {f}, e.g. ids {[i[:16] for i in ids[:3]]}{hint}")
    bad = sorted({r["gold"] for r in out if r["gold"] is not None and r["gold"] not in classes})
    if bad:
        problems.append(f"gold labels outside {classes}: {bad[:5]}")
    if problems:
        raise V3fInputError("cannot score: " + "; ".join(problems[:6]) + (" ..." if len(problems) > 6 else ""))
    n_before = len(out)
    have_split = [r["split"] is not None for r in out]
    if split and any(have_split):
        if not all(have_split):
            raise V3fInputError("some rows have a split and some do not")
        out = [r for r in out if r["split"] == split]
        if not out:
            raise V3fInputError(f"no rows with split == {split!r}")
    extra = len(set(pby) - {u["id"] for u in universe}) if keys is not None else 0
    mismatches = sum(
        1
        for r in out
        if r.get("lanl_redteam") is True and not r.get("redteam_key") or r.get("lanl_redteam") is False and r.get("redteam_key")
    )
    info = {
        "n_rows_before_split_filter": n_before,
        "split": split if any(have_split) else None,
        "n_eval": len(out),
        "n_predictions": len(preds),
        "n_missing_predictions": sum(1 for r in out if not r["has_pred"]),
        "n_extra_predictions": extra,
        "n_invalid_labels": sum(1 for r in out if r["has_pred"] and r["label"] not in classes),
        "keys_provided": keys is not None,
        "n_lanl_redteam_flag_mismatch": mismatches,
    }
    return out, info


# ---------------------------------------------------------------- metrics


def _cm(gold: list[str], pred: list[str | None], classes: list[str]) -> np.ndarray:
    idx = {c: i for i, c in enumerate(classes)}
    k = len(classes)
    m = np.zeros((k, k + 1), dtype=np.int64)
    for g, p in zip(gold, pred, strict=True):
        m[idx[g], idx.get(p, k)] += 1
    return m


def _stats_from_cm(m: np.ndarray, classes: list[str]) -> dict[str, float]:
    k = len(classes)
    tp = np.diag(m[:, :k]).astype(float)
    fp = m[:, :k].sum(axis=0) - tp
    support = m.sum(axis=1).astype(float)
    with np.errstate(divide="ignore", invalid="ignore"):
        pr = np.where(tp + fp > 0, tp / (tp + fp), 0.0)
        rc = np.where(support > 0, tp / support, 0.0)
        f1 = np.where(pr + rc > 0, 2 * pr * rc / (pr + rc), 0.0)
    present = support > 0
    return {"macro_f1": float(f1[present].mean()) if present.any() else 0.0, "precision": pr, "recall": rc, "support": support}


def bootstrap_slice(
    gold: list[str], pred: list[str | None], classes: list[str], n_boot: int, seed: int, alpha: float = 0.05
) -> dict[str, Any]:
    n = len(gold)
    if n_boot <= 0 or n == 0:
        return {"n_boot": 0}
    idx = {c: i for i, c in enumerate(classes)}
    k = len(classes)
    g = np.array([idx[x] for x in gold])
    p = np.array([idx.get(x, k) for x in pred])
    pi = idx[POSITIVE]
    rng = np.random.default_rng(seed)
    mf, pp, rr = [], [], []
    for _ in range(n_boot):
        b = rng.integers(0, n, n)
        m = np.bincount(g[b] * (k + 1) + p[b], minlength=k * (k + 1)).reshape(k, k + 1)
        s = _stats_from_cm(m, classes)
        mf.append(s["macro_f1"])
        pp.append(s["precision"][pi])
        rr.append(s["recall"][pi] if s["support"][pi] > 0 else np.nan)
    lo, hi = 100 * alpha / 2, 100 * (1 - alpha / 2)

    def ci(v):
        v = np.asarray(v, dtype=float)
        v = v[~np.isnan(v)]
        return [_r(np.percentile(v, lo)), _r(np.percentile(v, hi))] if len(v) else None

    return {
        "n_boot": n_boot,
        "seed": seed,
        "ci_level": round(1 - alpha, 6),
        "macro_f1": ci(mf),
        f"precision_{POSITIVE}": ci(pp),
        f"recall_{POSITIVE}": ci(rr),
    }


def score_slice(gold: list[str], pred: list[str | None], classes: list[str], n_boot: int, seed: int) -> dict[str, Any]:
    m = _cm(gold, pred, classes)
    rep = prf_from_confusion(m, classes)
    pc = rep["per_class"]
    pos = pc[POSITIVE]
    return {
        "n": len(gold),
        "gold_counts": {c: int(m[i].sum()) for i, c in enumerate(classes)},
        "precision": {c: pc[c]["precision"] for c in classes},
        "recall": {c: pc[c]["recall"] if pc[c]["support"] else None for c in classes},
        "f1": {c: pc[c]["f1"] for c in classes},
        "macro": rep["macro"],
        "macro_f1": rep["macro"]["f1"],
        "average_labels": rep["average_labels"],
        "accuracy": rep["accuracy"],
        "invalid_predictions": rep["invalid_predictions"],
        f"precision_{POSITIVE}": pos["precision"],
        f"recall_{POSITIVE}": pos["recall"] if pos["support"] else None,
        "confusion_matrix": {
            "rows_are": "gold",
            "cols_are": "predicted",
            "row_labels": classes,
            "col_labels": classes + [INVALID],
            "matrix": m.tolist(),
        },
        "ci": bootstrap_slice(gold, pred, classes, n_boot, seed),
    }


# ---------------------------------------------------------------- dummies


def fit_dummy(train_gold: list[str], classes: list[str]) -> dict[str, Any] | None:
    if not train_gold:
        return None
    c = Counter(train_gold)
    n = len(train_gold)
    maj = max(classes, key=lambda x: (c.get(x, 0), -classes.index(x)))
    return {
        "n_train": n,
        "train_counts": {x: c.get(x, 0) for x in classes},
        "majority_class": maj,
        "prior": {x: c.get(x, 0) / n for x in classes},
    }


def eval_dummy(
    dummies: dict[str, dict[str, Any] | None] | dict[str, Any] | None,
    rows: list[dict[str, Any]],
    classes: list[str],
    *,
    per_type: bool,
) -> dict[str, Any] | None:
    """Majority and stratified (expected-value) dummies on `rows`.

    per_type=True: each row is scored by the dummy fitted on the train slice of ITS record type (dummies = {type: fit});
    per_type=False: one dummy (dummies = fit) is applied to every row (the global dummy).
    Returns None when a needed dummy is unavailable (no train rows for that record type).
    """
    if not rows or dummies is None:
        return None
    k = len(classes)
    idx = {c: i for i, c in enumerate(classes)}
    maj = np.zeros((k, k + 1))
    exp = np.zeros((k, k + 1))
    used: dict[str, dict[str, Any]] = {}
    for rt in sorted({r["record_type"] for r in rows}) if per_type else [None]:
        d = dummies.get(rt) if per_type else dummies  # type: ignore[union-attr]
        if d is None:
            return None
        sub = [r for r in rows if rt is None or r["record_type"] == rt]
        cnt = np.bincount(np.array([idx[r["gold"]] for r in sub]), minlength=k).astype(float)
        maj[:, idx[d["majority_class"]]] += cnt
        for c in classes:
            exp[:, idx[c]] += cnt * d["prior"][c]
        used[rt or "all"] = {"n_train": d["n_train"], "train_counts": d["train_counts"], "majority_class": d["majority_class"]}
    out: dict[str, Any] = {"fitted_on": used}
    pi = idx[POSITIVE]
    for name, mat in (("majority", maj), ("stratified", exp)):
        st = _stats_from_cm(mat, classes)
        out[name] = {"macro_f1": _r(st["macro_f1"]), f"recall_{POSITIVE}": _r(st["recall"][pi]) if st["support"][pi] else None}
    out["stratified_note"] = "expected value over the train class prior (deterministic, no sampling noise)"
    return out


# ---------------------------------------------------------------- aux metrics (techniques, severity, ECE, latency)


def expected_calibration_error(confidence: list[float], correct: list[int], n_bins: int = ECE_BINS) -> dict[str, Any]:
    """Equal-width ECE over [0, 1]. Values outside [0, 1] are excluded and counted."""
    in_range, skipped = [], 0
    for c, y in zip(confidence, correct, strict=True):
        if c is None or c < 0.0 or c > 1.0:
            skipped += 1
        else:
            in_range.append((float(c), int(y)))
    n = len(in_range)
    out: dict[str, Any] = {"n": n, "n_excluded": skipped, "n_bins": n_bins, "ece": None, "bins": []}
    if n == 0:
        return out
    edges = [i / n_bins for i in range(n_bins + 1)]
    ece = 0.0
    bins = []
    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        if i < n_bins - 1:
            pts = [p for p in in_range if lo <= p[0] < hi]
        else:
            pts = [p for p in in_range if lo <= p[0] <= hi]
        if not pts:
            bins.append({"lo": lo, "hi": hi, "n": 0, "accuracy": None, "confidence": None})
            continue
        acc = sum(y for _, y in pts) / len(pts)
        conf = sum(c for c, _ in pts) / len(pts)
        ece += (len(pts) / n) * abs(acc - conf)
        bins.append({"lo": lo, "hi": hi, "n": len(pts), "accuracy": _r(acc), "confidence": _r(conf)})
    out["ece"] = _r(ece)
    out["bins"] = bins
    return out


def latency_summary(values: list[float | None]) -> dict[str, Any]:
    xs = [float(v) for v in values if v is not None]
    if not xs:
        return {"n": 0, "n_missing": len(values), "p50": None, "p95": None, "mean": None}
    arr = np.array(xs, dtype=float)
    return {
        "n": len(xs),
        "n_missing": len(values) - len(xs),
        "p50": _r(float(np.percentile(arr, 50))),
        "p95": _r(float(np.percentile(arr, 95))),
        "mean": _r(float(arr.mean())),
    }


def severity_accuracy(rows: list[dict[str, Any]]) -> dict[str, Any]:
    pairs = [(r.get("gold_severity"), r.get("pred_severity")) for r in rows if r.get("has_pred")]
    both = [(g, p) for g, p in pairs if g and p]
    n_missing = sum(1 for g, p in pairs if not p)
    acc = (sum(g == p for g, p in both) / len(both)) if both else None
    return {"n_compared": len(both), "n_missing_pred": n_missing, "accuracy": _r(acc) if acc is not None else None}


def techniques_and_validity(rows: list[dict[str, Any]], catalog: AttackCatalog | None) -> dict[str, Any]:
    pred = [(r.get("pred_techniques") or []) if r.get("has_pred") else [] for r in rows]
    gold = [r.get("gold_techniques") for r in rows]
    match = set_match_report(pred, gold, include_empty_gold=True)
    val = validity_report(pred, catalog) if catalog is not None else None
    return {
        "match": match,
        "validity": val,
        "n_with_gold_techniques": sum(1 for g in gold if g is not None),
        "attack_version": catalog.version if catalog else None,
        "attack_sha256": catalog.sha256 if catalog else None,
        "attack_file": Path(catalog.source).name if catalog and catalog.source else None,
    }


def slice_aux(rows: list[dict[str, Any]], catalog: AttackCatalog | None) -> dict[str, Any]:
    tech = techniques_and_validity(rows, catalog)
    # verdict-confidence ECE: confidence in pred.verdict vs whether the verdict is correct
    conf, ok = [], []
    mal_conf, mal_ok = [], []
    for r in rows:
        if not r.get("has_pred") or r.get("label") not in CLASSES or r.get("pred_confidence") is None:
            continue
        c = r["pred_confidence"]
        conf.append(c)
        ok.append(int(r["label"] == r["gold"]))
        if r["label"] == POSITIVE:
            mal_conf.append(c)
            mal_ok.append(int(r["gold"] == POSITIVE))
        elif r["label"] in CLASSES:
            mal_conf.append(1.0 - c if 0.0 <= c <= 1.0 else c)
            mal_ok.append(int(r["gold"] == POSITIVE))
    return {
        "attack_techniques": {
            "mean_jaccard": (tech["match"].get("exact_id") or {}).get("mean_jaccard"),
            "exact_match_rate": (tech["match"].get("exact_id") or {}).get("exact_match_rate"),
            "micro_f1": (tech["match"].get("exact_id") or {}).get("micro_f1"),
            "parent_mean_jaccard": (tech["match"].get("parent") or {}).get("mean_jaccard"),
            "n_labelled": (tech["match"].get("exact_id") or {}).get("n_labelled"),
            "match": tech["match"],
            "validity": tech["validity"],
            "attack_version": tech["attack_version"],
            "attack_sha256": tech["attack_sha256"],
            "attack_file": tech["attack_file"],
        },
        "severity": severity_accuracy(rows),
        "calibration": {
            "verdict_ece": expected_calibration_error(conf, ok),
            "malicious_ece": expected_calibration_error(mal_conf, mal_ok),
            "n_scored": len(conf),
        },
        "latency": latency_summary([r.get("latency") for r in rows]),
    }


def resolve_attack(path: str | Path | None) -> AttackCatalog | None:
    if path:
        try:
            return from_any(path)
        except (OSError, ValueError, KeyError) as e:
            raise V3fInputError(f"cannot load ATT&CK catalog {Path(path).name}: {e}") from None
    for cand in (
        Path("data/attack/attack_index.json"),
        Path("data/attack/attack_catalog.json"),
        PKG_ROOT / "data/attack/attack_index.json",
        PKG_ROOT / "data/attack/attack_catalog.json",
    ):
        if cand.is_file():
            try:
                return from_any(cand)
            except (OSError, ValueError, KeyError):
                continue
    return None


# ---------------------------------------------------------------- slices


def _slices(rows: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any], list[dict[str, Any]]]]:
    """(slice name, selector, rows). Order: all, record_type=*, source=*, source x record_type, injection=*."""
    out: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = [("all", {}, rows)]
    types = sorted({r["record_type"] for r in rows})
    sources = sorted({r["source"] for r in rows})
    for t in types:
        out.append((f"record_type={t}", {"record_type": t}, [r for r in rows if r["record_type"] == t]))
    for s in sources:
        out.append((f"source={s}", {"source": s}, [r for r in rows if r["source"] == s]))
    for s in sources:
        for t in types:
            sub = [r for r in rows if r["source"] == s and r["record_type"] == t]
            if sub:
                out.append((f"source={s}|record_type={t}", {"source": s, "record_type": t}, sub))
    if any(r.get("injection") is True for r in rows):
        out.append(("injection=true", {"injection": True}, [r for r in rows if r.get("injection") is True]))
        out.append(("injection=false", {"injection": False}, [r for r in rows if r.get("injection") is False]))
    return out


def score_all(
    rows: list[dict[str, Any]],
    train: list[dict[str, Any]] | None,
    classes: list[str],
    n_boot: int,
    seed: int,
    probe: bool,
    catalog: AttackCatalog | None = None,
) -> dict[str, Any]:
    glob = fit_dummy([t["gold"] for t in train], classes) if train else None
    by_type: dict[str, dict[str, Any] | None] = {}
    if train:
        for t in {x["record_type"] for x in train}:
            by_type[t] = fit_dummy([x["gold"] for x in train if x["record_type"] == t], classes)
    slices: dict[str, Any] = {}
    for name, sel, sub in _slices(rows):
        gold = [r["gold"] for r in sub]
        pred = [r["label"] if r["label"] in classes else None for r in sub]
        s = score_slice(gold, pred, classes, n_boot, seed)
        s["selector"] = sel
        sd = eval_dummy(by_type, sub, classes, per_type=True) if train else None
        gd = eval_dummy(glob, sub, classes, per_type=False) if train else None
        s["dummy"] = {"fit_scope": "train slice of the same record type (per row)", "slice_dummy": sd, "global_dummy": gd}
        s["lift_over_majority"] = _r(s["macro_f1"] - sd["majority"]["macro_f1"]) if sd else None
        s["lift_over_stratified"] = _r(s["macro_f1"] - sd["stratified"]["macro_f1"]) if sd else None
        s["lift_over_global_majority"] = _r(s["macro_f1"] - gd["majority"]["macro_f1"]) if gd else None
        s["aux"] = slice_aux(sub, catalog)
        slices[name] = s
    return slices


# ---------------------------------------------------------------- held-out rule + headline


def heldout_check(
    rows: list[dict[str, Any]],
    preds: list[dict[str, Any]],
    keys: list[dict[str, Any]] | None,
    held: dict[str, Any],
    classes: list[str],
    n_boot: int,
    seed: int,
) -> dict[str, Any]:
    ren, unr = held["renderable"], held["unrenderable"]
    by_rt = {r["redteam_key"]: r for r in rows if r["redteam_key"]}
    seen_unr = sorted({r["redteam_key"] for r in (preds + (keys or [])) if r["redteam_key"] in unr})
    missing, outcomes, invalid, gold_wrong = [], [], 0, 0
    escal = 0
    for k in sorted(ren):
        r = by_rt.get(k)
        if r is None or not r["has_pred"]:
            missing.append(k)
            outcomes.append(0)
            continue
        if r["label"] not in classes:
            invalid += 1
        if r["gold"] != POSITIVE:
            gold_wrong += 1
        outcomes.append(1 if r["label"] == POSITIVE else 0)
        escal += 1 if r["label"] in (POSITIVE, "suspicious") else 0
    n = len(ren)
    tp = sum(outcomes)
    out: dict[str, Any] = {
        "definition_sha256": held["sha256"],
        "post_cut_keys": len(held["post_cut_keys"]),
        "unrenderable_keys": len(unr),
        "renderable_keys": n,
        "footnote": held["footnote"],
        "n_scored": n - len(missing),
        "missing_keys": len(missing),
        "missing_key_examples": [],
        "unrenderable_present": len(seen_unr),
        "unrenderable_present_examples": [],
        "invalid_labels": invalid,
        "gold_not_malicious": gold_wrong,
        "tp": tp,
        "recall": _r(tp / n) if n else None,
        "escalate_recall": _r(escal / n) if n else None,
    }
    arr = np.array(outcomes, dtype=float)
    if n and n_boot > 0:
        rng = np.random.default_rng(seed)
        vals = [arr[rng.integers(0, n, n)].mean() for _ in range(n_boot)]
        out["recall_ci"] = [_r(np.percentile(vals, 2.5)), _r(np.percentile(vals, 97.5))]
    else:
        out["recall_ci"] = None
    out["_outcomes"] = {k: o for k, o in zip(sorted(ren), outcomes, strict=True)}
    return out


def regression(cand: dict[str, Any], base: dict[str, Any], tol: float, n_boot: int, seed: int) -> dict[str, Any]:
    kc, kb = cand["_outcomes"], base["_outcomes"]
    keys = sorted(kc)
    a = np.array([kb[k] for k in keys], dtype=float)
    b = np.array([kc[k] for k in keys], dtype=float)
    delta = float(b.mean() - a.mean()) if len(keys) else 0.0
    ci = None
    if keys and n_boot > 0:
        rng = np.random.default_rng(seed + 1)
        d = []
        for _ in range(n_boot):
            i = rng.integers(0, len(keys), len(keys))
            d.append(b[i].mean() - a[i].mean())
        ci = [_r(np.percentile(d, 2.5)), _r(np.percentile(d, 97.5))]
    return {
        "baseline_recall": base["recall"],
        "candidate_recall": cand["recall"],
        "delta": _r(delta),
        "delta_ci": ci,
        "tolerance": tol,
        "regressed": delta < -tol - 1e-12,
        "lost_keys": int(((a == 1) & (b == 0)).sum()),
        "gained_keys": int(((a == 0) & (b == 1)).sum()),
    }


# ---------------------------------------------------------------- orchestration


def _check(cid: str, name: str, status: str, detail: str) -> dict[str, str]:
    return {"id": cid, "name": name, "status": status, "detail": detail}


def score_system(
    preds: list[dict[str, Any]],
    keys: list[dict[str, Any]] | None,
    train: list[dict[str, Any]] | None,
    held: dict[str, Any],
    *,
    split: str | None,
    classes: list[str],
    n_boot: int,
    seed: int,
    probe: bool,
    catalog: AttackCatalog | None = None,
) -> dict[str, Any]:
    rows, info = merge_eval(preds, keys, split=split, classes=classes)
    slices = score_all(rows, train, classes, n_boot, seed, probe, catalog)
    ho = heldout_check(rows, preds, keys, held, classes, n_boot, seed)
    return {"rows": rows, "info": info, "slices": slices, "heldout": ho}


def run_v3f(
    pred_path: str | Path,
    *,
    keys_path: str | Path | None = None,
    train_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    heldout_def: str | Path | None = None,
    heldout_keys: str | Path | None = None,
    probe: bool = False,
    split: str | None = "test",
    classes: list[str] | None = None,
    n_boot: int = 1000,
    seed: int = 0,
    regression_tol: float = 0.0,
    lanl_source: str = LANL_SOURCE,
    name: str | None = None,
    attack_path: str | Path | None = None,
    val_path: str | Path | None = None,
    novel_f: float = NOVEL_TUPLE_F,
    novel_g: float = NOVEL_TUPLE_G,
) -> dict[str, Any]:
    classes = list(classes or CLASSES)
    if POSITIVE not in classes:
        raise V3fInputError(f"classes must include {POSITIVE!r}")
    held = load_heldout(heldout_def, keys_path=heldout_keys, as_gate=True)
    catalog = resolve_attack(attack_path)
    preds = load_rows(pred_path, "pred")
    keys = load_rows(keys_path, "gold") if keys_path else None
    train = None
    if train_path:
        train = load_rows(train_path, "train")
        bad = [i for i, t in enumerate(train, 1) if t["gold"] is None or t["record_type"] is None]
        if bad:
            raise V3fInputError(f"train: {len(bad)} rows lack gold or record_type (first row {bad[0]})")
        if any(t["split"] not in (None, "train") for t in train):
            train = [t for t in train if t["split"] in (None, "train")]
    cand = score_system(
        preds, keys, train, held, split=split, classes=classes, n_boot=n_boot, seed=seed, probe=probe, catalog=catalog
    )
    base = None
    if baseline_path:
        bpred = load_rows(baseline_path, "pred")
        base = score_system(
            bpred, keys, train, held, split=split, classes=classes, n_boot=n_boot, seed=seed, probe=False, catalog=catalog
        )
        if {r["id"] for r in base["rows"]} != {r["id"] for r in cand["rows"]}:
            raise V3fInputError("baseline and candidate score different row sets; pass --keys to fix the eval universe")

    key_rows = read_jsonl(keys_path) if keys_path else None
    train_raw = read_jsonl(train_path) if train_path else None
    val_raw = read_jsonl(val_path) if val_path else None
    novel_gate = evaluate_novel_tuple_gate(
        cand["rows"],
        key_rows=key_rows,
        train_rows=train_raw,
        val_rows=val_raw,
        f=novel_f,
        g=novel_g,
        lanl_source=lanl_source,
    )

    # Headline is novel-tuple recall. Overall renderable-key recall stays in redteam_recall and heldout.
    ho = cand["heldout"]
    lanl_auth = cand["slices"].get(f"source={lanl_source}|record_type=auth")
    slice_recall = lanl_auth["recall_malicious"] if lanl_auth else None
    novel_subset = (novel_gate.get("subsets") or {}).get("novel_tuple") or {}
    headline = {
        "id": HEADLINE_ID,
        "metric": "novel_tuple_recall",
        "slice": "novel_tuple",
        "split": split,
        "n_keys": novel_subset.get("n"),
        "n_scored": novel_subset.get("n"),
        "tp": novel_subset.get("caught"),
        "value": novel_gate.get("novel_tuple_recall"),
        "ci": novel_gate.get("novel_tuple_wilson95"),
        "escalate_recall": None,
        "footnote": ho["footnote"],
        "slice_recall_crosscheck": slice_recall,
        "gate_status": novel_gate["status"],
    }
    redteam_recall = {
        "id": REDTEAM_RECALL_ID,
        "metric": "recall_malicious",
        "slice": f"source={lanl_source}|record_type=auth",
        "split": split,
        "n_keys": ho["renderable_keys"],
        "n_scored": ho["n_scored"],
        "tp": ho["tp"],
        "value": ho["recall"],
        "ci": ho["recall_ci"],
        "escalate_recall": ho["escalate_recall"],
        "footnote": ho["footnote"],
        "slice_recall_crosscheck": slice_recall,
    }

    checks = []
    h1_detail = f"{ho['renderable_keys'] - ho['missing_keys']}/{ho['renderable_keys']} present"
    if ho["missing_keys"]:
        h1_detail += f"; missing {ho['missing_keys']}"
        if not cand["info"].get("keys_provided"):
            h1_detail += "; pass --keys (prepared test rows with meta.redteam_key) to join the held-out keys"
    checks.append(
        _check(
            "H1",
            f"all {ho['renderable_keys']} renderable red-team keys have a prediction",
            "PASS" if ho["missing_keys"] == 0 else "FAIL",
            h1_detail,
        )
    )
    checks.append(
        _check(
            "H2",
            "neither unrenderable key appears",
            "PASS" if ho["unrenderable_present"] == 0 else "FAIL",
            f"{ho['unrenderable_present']} of {ho['unrenderable_keys']} present",
        )
    )
    checks.append(
        _check(
            "H3",
            "renderable keys are gold-malicious",
            "PASS" if ho["gold_not_malicious"] == 0 else "FAIL",
            f"{ho['gold_not_malicious']} keys with a non-malicious gold label",
        )
    )
    if lanl_auth is None:
        checks.append(_check("H4", "LANL test/auth slice present", "FAIL", f"no rows for source={lanl_source}, record_type=auth"))
    elif slice_recall is not None and ho["missing_keys"] == 0 and abs(slice_recall - (ho["recall"] or 0)) > 1e-6:
        checks.append(
            _check(
                "H4",
                "slice recall equals key recall",
                "WARN",
                f"slice {slice_recall} vs keys {ho['recall']} (slice has rows beyond the 298 or invalid labels)",
            )
        )
    else:
        checks.append(_check("H4", "LANL test/auth slice present", "PASS", f"n={lanl_auth['n']}"))
    if ho["invalid_labels"]:
        checks.append(_check("H5", "invalid labels on red-team keys", "WARN", f"{ho['invalid_labels']} counted as misses"))
    reg = None
    if base:
        reg = regression(ho, base["heldout"], regression_tol, n_boot, seed)
        reg["overall_macro_f1"] = {"baseline": base["slices"]["all"]["macro_f1"], "candidate": cand["slices"]["all"]["macro_f1"]}
        reg["overall_macro_f1"]["delta"] = _r(reg["overall_macro_f1"]["candidate"] - reg["overall_macro_f1"]["baseline"])
        reg["masked_by_overall_gain"] = bool(reg["regressed"] and reg["overall_macro_f1"]["delta"] > 0)
        reg["per_slice_macro_f1_delta"] = {
            k: _r(cand["slices"][k]["macro_f1"] - base["slices"][k]["macro_f1"]) for k in cand["slices"] if k in base["slices"]
        }
        detail = (
            f"LANL red-team recall {reg['baseline_recall']} -> {reg['candidate_recall']} (delta {reg['delta']}, "
            f"tol {regression_tol}); overall macro-F1 delta {reg['overall_macro_f1']['delta']}"
        )
        if reg["masked_by_overall_gain"]:
            detail += "; REGRESSION MASKED BY OVERALL MACRO-F1 GAIN"
        checks.append(
            _check(
                "R1",
                "no regression of LANL red-team recall vs baseline",
                "FAIL" if reg["regressed"] else "PASS",
                detail,
            )
        )
    # shortcut probe rule (per record type, plus all)
    if probe:
        for sname, s in cand["slices"].items():
            if sname == "all" or sname.startswith("record_type="):
                if s["lift_over_majority"] is None:
                    checks.append(
                        _check(
                            f"P:{sname}",
                            "shortcut probe lift",
                            "FAIL",
                            "no train slice to fit the dummy (pass --train)",
                        )
                    )
                else:
                    ok = s["lift_over_majority"] <= PROBE_MAX_LIFT + 1e-12
                    checks.append(
                        _check(
                            f"P:{sname}",
                            f"shortcut probe lift <= {PROBE_MAX_LIFT}",
                            "PASS" if ok else "FAIL",
                            f"macro-F1 {s['macro_f1']}, slice-majority dummy "
                            f"{s['dummy']['slice_dummy']['majority']['macro_f1']}, lift {s['lift_over_majority']}",
                        )
                    )
    elif not train:
        checks.append(_check("D0", "dummy baselines", "WARN", "no --train file: dummies and lift not computed"))
    if cand["info"]["n_missing_predictions"]:
        checks.append(
            _check(
                "I1", "eval rows without a prediction", "WARN", f"{cand['info']['n_missing_predictions']} rows scored as invalid"
            )
        )
    if cand["info"]["n_extra_predictions"]:
        checks.append(
            _check(
                "I2",
                "predictions for ids not in the eval set",
                "WARN",
                f"{cand['info']['n_extra_predictions']} ignored",
            )
        )
    if cand["info"].get("n_lanl_redteam_flag_mismatch"):
        checks.append(
            _check(
                "H6",
                "lanl_redteam flag agrees with joined meta.redteam_key",
                "WARN",
                f"{cand['info']['n_lanl_redteam_flag_mismatch']} rows disagree",
            )
        )
    if catalog is None:
        checks.append(
            _check(
                "A0",
                "ATT&CK catalog for technique validity",
                "WARN",
                "no attack_index/catalog found; pass --attack (Jaccard is still computed)",
            )
        )
    elif catalog.version and catalog.version != "20.1":
        checks.append(_check("A0", "ATT&CK catalog version", "WARN", f"catalog version is {catalog.version}, expected 20.1"))
    if novel_gate["status"] == "FAIL" and novel_gate.get("lanl_slice"):
        nt_status = "FAIL"
    elif novel_gate["status"] == "PASS":
        nt_status = "PASS"
    elif novel_gate.get("affects_verdict"):
        nt_status = "NOT EVALUABLE"
    else:
        nt_status = "INFO"
    checks.append(_check("NT", "novel-tuple recall gate", nt_status, novel_gate["detail"]))
    if any(c["status"] == "FAIL" for c in checks):
        verdict = "FAIL"
    elif any(c["status"] == "NOT EVALUABLE" for c in checks):
        verdict = "NOT EVALUABLE"
    else:
        verdict = "PASS"

    ho_pub = {k: v for k, v in ho.items() if k != "_outcomes"}
    result = {
        "name": name or Path(pred_path).stem,
        "verdict": verdict,
        "checks": checks,
        "headline": headline,
        "redteam_recall": redteam_recall,
        "heldout": ho_pub,
        "regression": reg,
        "novel_tuple_gate": novel_gate,
        "slices": cand["slices"],
        "info": cand["info"],
        "classes": classes,
        "probe": probe,
        "eval_ids_sha256": hashlib.sha256("\n".join(sorted(r["id"] for r in cand["rows"])).encode()).hexdigest(),
        "baseline_slices": ({"all": base["slices"]["all"]} if base else None),
        "baseline_info": base["info"] if base else None,
        "inputs": {
            "predictions": Path(pred_path).name,
            "keys": Path(keys_path).name if keys_path else None,
            "train": Path(train_path).name if train_path else None,
            "baseline": Path(baseline_path).name if baseline_path else None,
            "val": Path(val_path).name if val_path else None,
            "heldout_definition": Path(heldout_def or DEFAULT_DEF).name,
            "attack": Path(catalog.source).name if catalog and catalog.source else None,
        },
        "params": {
            "n_boot": n_boot,
            "seed": seed,
            "split": split,
            "regression_tol": regression_tol,
            "novel_f": novel_f,
            "novel_g": novel_g,
            "probe_max_lift": PROBE_MAX_LIFT,
            "lanl_source": lanl_source,
            "key_scheme": KEY_SCHEME,
            "ece_bins": ECE_BINS,
        },
    }
    result["attack"] = (
        {"version": catalog.version, "sha256": catalog.sha256, "file": Path(catalog.source).name} if catalog else None
    )
    if base:
        result["baseline_heldout"] = {k: v for k, v in base["heldout"].items() if k != "_outcomes"}
    return result


# ---------------------------------------------------------------- text report


def _fmt4(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.4f}"


def _novel_report_lines(gate: dict[str, Any]) -> list[str]:
    """Novel-tuple recall is the report headline, ahead of overall red-team recall."""
    recall = gate.get("novel_tuple_recall")
    wilson = gate.get("novel_tuple_wilson95") or [None, None]
    subset = (gate.get("subsets") or {}).get("novel_tuple") or {}
    n = int(subset.get("n") or 0)
    if recall is None or n == 0:
        why = gate.get("why") or "not evaluable"
        head = f"HEADLINE  novel-tuple recall: NOT EVALUABLE ({why})"
    else:
        head = (
            f"HEADLINE  novel-tuple recall: {_fmt4(recall)} "
            f"(Wilson 95% {_fmt4(wilson[0])}-{_fmt4(wilson[1])})  [{subset.get('caught')}/{n} caught]"
        )
    lines = [head, f"  novel-tuple gate: {gate.get('status')}"]
    detail = gate.get("detail")
    if detail and gate.get("status") != "NOT EVALUABLE":
        lines.append(f"  {detail}")
    subsets = gate.get("subsets") or {}
    if not subsets:
        return lines
    lines.append(f"  {'subset':16s} {'n':>5s} {'caught':>6s} {'recall':>8s} {'wilson95':>19s} {'hits_for_F':>10s}")
    hits = gate.get("hits_needed_for_lb_gt_F") or {}
    for name in ("novel_tuple", "repeated_tuple", "novel_user", "novel_src_host", "far_nn", "near_nn", "all"):
        block = subsets.get(name) or {}
        bounds = block.get("wilson95") or [None, None]
        needed = hits.get(name)
        needed_txt = "n/a" if needed is None else str(needed)
        note = "  reported, not a gate" if name in ("novel_user", "novel_src_host") else ""
        lines.append(
            f"  {name:16s} {int(block.get('n') or 0):5d} {int(block.get('caught') or 0):6d} "
            f"{_fmt4(block.get('recall')):>8s} {_fmt4(bounds[0]) + '-' + _fmt4(bounds[1]):>19s} {needed_txt:>10s}{note}"
        )
    return lines


def format_report(res: dict[str, Any]) -> str:
    h = res["headline"]
    gate = res.get("novel_tuple_gate") or {"status": "NOT EVALUABLE", "why": "novel-tuple gate was not computed"}
    L = [f"v3f scoring: {res['name']}  ->  {res['verdict']}", ""]
    L.extend(_novel_report_lines(gate))
    ci = f" (95% CI {h['ci'][0]:.3f}-{h['ci'][1]:.3f})" if h["ci"] else ""
    v = "n/a" if h["value"] is None else f"{h['value']:.4f}"
    L.append(f"overall LANL red-team recall, {h['split']}/auth: {v}{ci}  [{h['tp']}/{h['n_keys']} keys]")
    L.append(f"  footnote: {h['footnote']}")
    if res["regression"]:
        g = res["regression"]
        L.append(
            f"  vs baseline: {g['baseline_recall']} -> {g['candidate_recall']} (delta {g['delta']}); "
            f"overall macro-F1 delta {g['overall_macro_f1']['delta']}" + ("  ** REGRESSION **" if g["regressed"] else "")
        )
    L += ["", "Checks:"] + [f"  [{c['status']}] {c['id']}: {c['name']} - {c['detail']}" for c in res["checks"]]
    header = (
        f"{'slice':58s} {'n':>5s} {'macroF1':>8s} {'P(mal)':>7s} {'R(mal)':>7s} "
        f"{'maj':>6s} {'strat':>6s} {'glob':>6s} {'lift':>7s}"
    )
    L += ["", header]
    for name, s in res["slices"].items():
        sd = s["dummy"]["slice_dummy"] or {}
        maj = sd.get("majority", {}).get("macro_f1")
        st = sd.get("stratified", {}).get("macro_f1")
        gl = ((s["dummy"]["global_dummy"] or {}).get("majority") or {}).get("macro_f1")
        f = lambda x: "  -  " if x is None else f"{x:.3f}"  # noqa: E731
        L.append(
            f"{name:58s} {s['n']:5d} {s['macro_f1']:8.3f} {f(s['precision_malicious']):>7s} {f(s['recall_malicious']):>7s} "
            f"{f(maj):>6s} {f(st):>6s} {f(gl):>6s} {f(s['lift_over_majority']):>7s}"
        )
    dummy_note = (
        "maj/strat = per-record-type dummies fitted on the train slice of the same record type; "
        "glob = global majority dummy (transparency); lift = macro-F1 - maj"
    )
    if res["probe"]:
        dummy_note += f" (shortcut probe rule: lift <= {PROBE_MAX_LIFT})"
    L += ["", dummy_note]
    L += ["", f"{'slice':58s} {'jacc':>6s} {'sevAcc':>6s} {'ECE':>6s} {'p50s':>6s} {'p95s':>6s} {'valid':>6s}"]
    for name, s in res["slices"].items():
        ax = s.get("aux") or {}
        j = (ax.get("attack_techniques") or {}).get("mean_jaccard")
        sev = (ax.get("severity") or {}).get("accuracy")
        ece = ((ax.get("calibration") or {}).get("verdict_ece") or {}).get("ece")
        lat = ax.get("latency") or {}
        val = ((ax.get("attack_techniques") or {}).get("validity") or {}).get("valid_share")
        f = lambda x: "  -  " if x is None else f"{x:.3f}"  # noqa: E731
        L.append(f"{name:58s} {f(j):>6s} {f(sev):>6s} {f(ece):>6s} {f(lat.get('p50')):>6s} {f(lat.get('p95')):>6s} {f(val):>6s}")
    atk = res.get("attack") or {}
    L += [
        "",
        "jacc = mean Jaccard of attack_techniques vs gold; sevAcc = exact severity match; "
        "ECE = verdict-confidence expected calibration error (10 equal-width bins); "
        "valid = share of predicted technique IDs active in ATT&CK "
        + (f"v{atk['version']}" if atk.get("version") else "v20.1 (pass --attack)"),
        f"* {h['footnote']}",
    ]
    return "\n".join(L)


# ---------------------------------------------------------------- summary (triton-eval-summary 1.2.0)


def _view(s: dict[str, Any], classes: list[str]) -> dict[str, Any]:
    cm = s["confusion_matrix"]
    e_p = e_r = e_f = e_a = e_mf = 0.0
    ebcm = None
    m = np.array(cm["matrix"], dtype=float)
    k = len(classes)
    pos_idx = [i for i, c in enumerate(classes) if c != "benign"]
    ben = classes.index("benign") if "benign" in classes else None
    if ben is not None:
        g_e = m[pos_idx].sum()
        g_b = m[ben].sum()
        tp = m[np.ix_(pos_idx, pos_idx)].sum()
        fp = m[ben, pos_idx].sum()
        e_p = tp / (tp + fp) if tp + fp else 0.0
        e_r = tp / g_e if g_e else 0.0
        e_f = 2 * e_p * e_r / (e_p + e_r) if e_p + e_r else 0.0
        tb = m[ben, ben]
        fb = m[pos_idx, ben].sum()
        pb = tb / (tb + fb) if tb + fb else 0.0
        rb = tb / g_b if g_b else 0.0
        fb1 = 2 * pb * rb / (pb + rb) if pb + rb else 0.0
        e_a = (tp + tb) / m.sum() if m.sum() else 0.0
        e_mf = (e_f + fb1) / 2
        ebcm = [
            [int(tp), int(g_e - tp - m[pos_idx, k].sum()), int(m[pos_idx, k].sum())],
            [int(fp), int(m[ben, ben]), int(m[ben, k])],
        ]
    ci = s["ci"].get("macro_f1") if s.get("ci") else None
    present = [c for c in classes if s["gold_counts"][c] > 0]
    return {
        "available": True,
        "unavailable_reason": None,
        "headline": {
            "metric": "macro_f1",
            "classes": present,
            "value": s["macro_f1"],
            "ci": ci,
            "per_class_f1": [{"label": c, "f1": s["f1"][c]} for c in present],
        },
        "escalate_vs_benign": (
            {
                "positive_classes": [classes[i] for i in pos_idx],
                "precision": _r(e_p),
                "recall": _r(e_r),
                "f1": _r(e_f),
                "macro_f1": _r(e_mf),
                "accuracy": _r(e_a),
                "confusion_matrix": {
                    "row_labels": ["escalate", "benign"],
                    "col_labels": ["escalate", "benign", INVALID],
                    "matrix": ebcm,
                    "rows_are": "gold",
                    "cols_are": "predicted",
                },
            }
            if ben is not None
            else None
        ),
        "multiclass": {
            "accuracy": s["accuracy"],
            "accuracy_ci": None,
            "macro_f1": s["macro_f1"],
            "macro_f1_ci": ci,
            "micro_f1": s["accuracy"] if not s["invalid_predictions"] else s["accuracy"],
            "weighted_f1": s["macro"]["f1"],
            "average_labels": s["average_labels"],
            "invalid_predictions": s["invalid_predictions"],
            "n": s["n"],
            "per_class": [
                {
                    "label": c,
                    "precision": s["precision"][c],
                    "recall": s["recall"][c] or 0.0,
                    "f1": s["f1"][c],
                    "support": s["gold_counts"][c],
                    "predicted": int(sum(r[i] for r in cm["matrix"])),
                }
                for i, c in enumerate(classes)
            ],
            "confusion_matrix": {
                "row_labels": cm["row_labels"],
                "col_labels": cm["col_labels"],
                "matrix": cm["matrix"],
                "rows_are": "gold",
                "cols_are": "predicted",
            },
        },
        "scores": None,
        "guardrails": None,
    }


def _null_view() -> dict[str, Any]:
    return {
        "available": False,
        "unavailable_reason": "not computed in v3f scoring",
        "headline": None,
        "escalate_vs_benign": None,
        "multiclass": None,
        "scores": None,
        "guardrails": None,
    }


def _system(name: str, role: str, s_all: dict[str, Any], info: dict[str, Any], classes: list[str]) -> dict[str, Any]:
    zeros = {k: 0 for k in ("strict_valid", "active", "needed_normalisation", "malformed", "revoked", "deprecated", "unknown")}
    val = ((s_all.get("aux") or {}).get("attack_techniques") or {}).get("validity") or {}
    match = ((s_all.get("aux") or {}).get("attack_techniques") or {}).get("match") or {}
    gold_m = match.get("exact_id") or {}
    par_m = match.get("parent") or {}
    avail = bool(gold_m.get("n_labelled"))
    av = {
        "measured_on": "raw_ids",
        "n_predicted_ids": val.get("n_predicted_ids") or 0,
        "n_alerts_with_ids": val.get("n_alerts_with_ids") or 0,
        "valid_share": val.get("valid_share"),
        "strict_valid_share": val.get("strict_valid_share"),
        "revoked_share": val.get("revoked_share"),
        "deprecated_share": val.get("deprecated_share"),
        "unknown_share": val.get("unknown_share"),
        "malformed_share": val.get("format_failure_share"),
        "needed_normalisation_share": val.get("needed_normalisation_share"),
        "counts": val.get("counts") or zeros,
    }
    am_gold = {
        "label_source": "gold",
        "available": avail,
        "n_labelled": gold_m.get("n_labelled"),
        "exact_match_rate": gold_m.get("exact_match_rate"),
        "mean_jaccard": gold_m.get("mean_jaccard"),
        "micro_precision": gold_m.get("micro_precision"),
        "micro_recall": gold_m.get("micro_recall"),
        "micro_f1": gold_m.get("micro_f1"),
        "parent_exact_match_rate": par_m.get("exact_match_rate"),
    }
    am_weak = {
        "label_source": "weak",
        "available": False,
        "n_labelled": None,
        "exact_match_rate": None,
        "mean_jaccard": None,
        "micro_precision": None,
        "micro_recall": None,
        "micro_f1": None,
        "parent_exact_match_rate": None,
    }
    return {
        "name": name,
        "role": role,
        "ablation_of": None,
        "adapter": {"type": "file", "live": False, "use_attack_candidates": None},
        "n": s_all["n"],
        "failures": info["n_missing_predictions"] + info["n_invalid_labels"],
        "views": {"raw": _view(s_all, classes), "as_shipped": _null_view()},
        "attack_validity": av,
        "attack_match": [am_weak, am_gold],
    }


def build_summary(res: dict[str, Any], *, created_at: str, run_id: str | None = None) -> dict[str, Any]:
    classes = res["classes"]
    allr = res["slices"]["all"]
    cfg_sha = sha256_text(canonical_json({"inputs": res["inputs"], "params": res["params"], "probe": res["probe"]}))
    rid = run_id or f"v3f-{created_at[:10].replace('-', '')}-{cfg_sha[:10]}"
    systems = [_system(res["name"], "fine_tune", allr, res["info"], classes)]
    comps: list[dict[str, Any]] = []
    if res.get("baseline_slices"):
        bi = res["baseline_info"]
        systems.insert(0, _system("baseline", "baseline", res["baseline_slices"]["all"], bi, classes))
        reg = res["regression"]
        comps.append(
            {
                "a": "baseline",
                "b": res["name"],
                "delta_is": "b_minus_a",
                "kind": "primary",
                "views": {
                    "raw": {
                        "available": True,
                        "headline_delta": reg["overall_macro_f1"]["delta"],
                        "headline_delta_ci": None,
                        "accuracy_delta": _r(allr["accuracy"] - res["baseline_slices"]["all"]["accuracy"]),
                        "accuracy_delta_ci": None,
                        "mcnemar": None,
                    },
                    "as_shipped": {
                        "available": False,
                        "headline_delta": None,
                        "headline_delta_ci": None,
                        "accuracy_delta": None,
                        "accuracy_delta_ci": None,
                        "mcnemar": None,
                    },
                },
            }
        )
    counts = allr["gold_counts"]
    ids_sha = res["eval_ids_sha256"]
    run = {
        "run_id": rid,
        "created_at": created_at,
        "harness": harness_info(),
        "config_sha256": cfg_sha,
        "seed": res["params"]["seed"],
        "mode": "file",
        "live": False,
        "synthetic_fixture": bool(res.get("synthetic_fixture")),
        "secondary_experiment": False,
        "split": {
            "name": res["params"]["split"] or "all",
            "time_ranges": None,
            "neg_sample_rate": 0,
            "max_negatives": None,
            "max_positives": None,
            "filters": {},
            "context_window_s": 0,
        },
        "dataset": {
            "id": "triton-v3f-test",
            "key_scheme": "per-row id",
            "n_rows": allr["n"],
            "counts_per_class": counts,
            "eval_sha256": ids_sha,
            "event_keys_sha256": res["heldout"]["definition_sha256"],
            "manifest_sha256": None,
            "sources": [],
        },
        "attack": (
            {
                "version": res["attack"]["version"] or "20.1",
                "modified": None,
                "sha256": res["attack"]["sha256"],
                "file": res["attack"]["file"],
            }
            if res.get("attack")
            else {"version": "none (pass --attack)", "modified": None, "sha256": "0" * 64, "file": None}
        ),
        "training_manifest": None,
        "overlap_check": None,
        "input_format": {
            "name": "v3f-masked-prompt",
            "spec_id": "v3f-masked-prompt",
            "matches_training": None,
            "training_spec_id": None,
            "inputs_sha256": None,
        },
        "labels": {
            "classes": classes,
            "headline_classes": [c for c in classes if c != "suspicious"] if "suspicious" in classes else classes,
            "binary_positive": [c for c in classes if c != "benign"],
        },
        "attack_labels": {
            "weak": {"available": False, "label_source": "weak", "labels": None},
            "gold": {
                "available": False,
                "label_source": "gold",
                "file": None,
                "sha256": None,
                "n_rows": None,
                "n_labellers": None,
                "attack_version": None,
            },
        },
        "bootstrap": {"n_boot": res["params"]["n_boot"], "seed": res["params"]["seed"], "ci_level": 0.95},
        "artifacts": [],
    }
    v3f = {
        "verdict": res["verdict"],
        "checks": res["checks"],
        "headline": res["headline"],
        "redteam_recall": res.get("redteam_recall"),
        "heldout": res["heldout"],
        "regression": res["regression"],
        "novel_tuple_gate": res.get("novel_tuple_gate"),
        "slices": res["slices"],
        "probe": res["probe"],
        "params": res["params"],
        "inputs": res["inputs"],
        "info": res["info"],
        "classes": classes,
        "compatible_with": COMPATIBLE_WITH,
        "notes": [
            "dummies are fitted on the train slice of the same record type; "
            "lift = model macro-F1 minus slice-majority dummy macro-F1",
            f"shortcut probes must have lift <= {PROBE_MAX_LIFT}",
            "macro-F1 averages classes with gold support in the slice",
            "report headline is novel-tuple recall; F and G were decided by the project owner on 13 Dec 2026 23:27 UK",
            "novel_user and novel_src_host are reported and are not gates",
            res["headline"]["footnote"],
        ],
    }
    return {
        "schema": SUMMARY_SCHEMA,
        "schema_version": SUMMARY_VERSION,
        "task": TASK,
        "run": run,
        "systems": systems,
        "comparisons": comps,
        "v3f": v3f,
    }
