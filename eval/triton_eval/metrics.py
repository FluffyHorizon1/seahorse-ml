"""Classification metrics (pure numpy), bootstrap CIs and McNemar. Identical scoring for every system.

Conventions (match sklearn with zero_division=0 and an explicit `labels` list):
- A prediction that is not one of the classes (model error / schema failure) is INVALID: it is a false negative
  for the gold class and a false positive for no class. It gets its own confusion-matrix column.
- macro/weighted average over `average_labels` = classes with gold support > 0 (same for all systems).
- micro P/R/F1 over the configured classes (so INVALID lowers micro recall but not micro precision).
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

import numpy as np

INVALID = "__invalid__"


def _r(x: float) -> float:
    return round(float(x), 6)


def confusion(y_true: list[str], y_pred: list[str | None], classes: list[str]) -> np.ndarray:
    """Rows = gold class, columns = predicted class + INVALID (last column)."""
    idx = {c: i for i, c in enumerate(classes)}
    m = np.zeros((len(classes), len(classes) + 1), dtype=np.int64)
    for t, p in zip(y_true, y_pred, strict=False):
        if t not in idx:
            raise ValueError(f"gold label {t!r} not in classes {classes}")
        m[idx[t], idx.get(p, len(classes))] += 1
    return m


def prf_from_confusion(m: np.ndarray, classes: list[str]) -> dict[str, Any]:
    k = len(classes)
    tp = np.diag(m[:, :k]).astype(float)
    fp = m[:, :k].sum(axis=0) - tp
    fn = m.sum(axis=1) - tp
    support = m.sum(axis=1).astype(float)
    with np.errstate(divide="ignore", invalid="ignore"):
        p = np.where(tp + fp > 0, tp / (tp + fp), 0.0)
        r = np.where(tp + fn > 0, tp / (tp + fn), 0.0)
        f = np.where(p + r > 0, 2 * p * r / (p + r), 0.0)
    per = {
        c: {
            "precision": _r(p[i]),
            "recall": _r(r[i]),
            "f1": _r(f[i]),
            "support": int(support[i]),
            "predicted": int(m[:, i].sum()),
        }
        for i, c in enumerate(classes)
    }
    present = support > 0
    avg_labels = [c for c, ok in zip(classes, present, strict=False) if ok]
    w = support[present] / support[present].sum() if present.any() else np.array([])
    TP, FP, FN = tp.sum(), fp.sum(), fn.sum()
    mp = TP / (TP + FP) if TP + FP else 0.0
    mr = TP / (TP + FN) if TP + FN else 0.0
    n = m.sum()
    return {
        "per_class": per,
        "average_labels": avg_labels,
        "macro": {
            "precision": _r(p[present].mean()) if present.any() else 0.0,
            "recall": _r(r[present].mean()) if present.any() else 0.0,
            "f1": _r(f[present].mean()) if present.any() else 0.0,
        },
        "weighted": {
            "precision": _r((p[present] * w).sum()),
            "recall": _r((r[present] * w).sum()),
            "f1": _r((f[present] * w).sum()),
        },
        "micro": {"precision": _r(mp), "recall": _r(mr), "f1": _r(2 * mp * mr / (mp + mr) if mp + mr else 0.0)},
        "accuracy": _r(TP / n) if n else 0.0,
        "invalid_predictions": int(m[:, k].sum()),
        "n": int(n),
    }


def classification_report(y_true: list[str], y_pred: list[str | None], classes: list[str]) -> dict[str, Any]:
    m = confusion(y_true, y_pred, classes)
    rep = prf_from_confusion(m, classes)
    rep["confusion_matrix"] = {"rows_gold": classes, "cols_pred": classes + [INVALID], "matrix": m.tolist()}
    return rep


def to_binary(labels: list[str | None], positive: list[str], classes: list[str]) -> list[str | None]:
    """Collapse to escalate/benign. Invalid/None stays invalid."""
    out: list[str | None] = []
    for x in labels:
        if x in positive:
            out.append("escalate")
        elif x in classes:
            out.append("benign")
        else:
            out.append(None)
    return out


def bootstrap(
    y_true: list[str],
    preds: dict[str, list[str | None]],
    classes: list[str],
    n_boot: int = 1000,
    seed: int = 0,
    alpha: float = 0.05,
    stats: tuple[str, ...] = ("headline_macro_f1", "macro_f1", "micro_f1", "accuracy"),
    headline_classes: list[str] | None = None,
) -> dict[str, Any]:
    """Paired percentile bootstrap (same resampled indices for every system) + CI of pairwise differences."""
    if n_boot <= 0 or not y_true:
        return {}
    rng = np.random.default_rng(seed)
    idx = {c: i for i, c in enumerate(classes)}
    k = len(classes)
    t = np.array([idx[x] for x in y_true])
    P = {s: np.array([idx.get(x, k) for x in v]) for s, v in preds.items()}
    n = len(t)
    getters: dict[str, Callable[[dict], float]] = {
        "macro_f1": lambda r: r["macro"]["f1"],
        "micro_f1": lambda r: r["micro"]["f1"],
        "accuracy": lambda r: r["accuracy"],
        "headline_macro_f1": lambda r: float(np.mean([r["per_class"][c]["f1"] for c in (headline_classes or classes)])),
    }
    samples: dict[str, dict[str, list[float]]] = {s: {st: [] for st in stats} for s in P}
    for _ in range(n_boot):
        b = rng.integers(0, n, n)
        for s, p in P.items():
            m = np.zeros((k, k + 1), dtype=np.int64)
            np.add.at(m, (t[b], p[b]), 1)
            r = prf_from_confusion(m, classes)
            for st in stats:
                samples[s][st].append(getters[st](r))
    lo, hi = 100 * alpha / 2, 100 * (1 - alpha / 2)
    out: dict[str, Any] = {
        "n_boot": n_boot,
        "seed": seed,
        "alpha": alpha,
        "headline_classes": headline_classes,
        "systems": {},
        "differences": {},
    }
    for s in P:
        out["systems"][s] = {st: [_r(np.percentile(v, lo)), _r(np.percentile(v, hi))] for st, v in samples[s].items()}
    names = list(P)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b_ = names[i], names[j]
            out["differences"][f"{b_}-{a}"] = {
                st: [
                    _r(np.percentile(np.subtract(samples[b_][st], samples[a][st]), lo)),
                    _r(np.percentile(np.subtract(samples[b_][st], samples[a][st]), hi)),
                ]
                for st in stats
            }
    return out


def mcnemar(correct_a: list[bool], correct_b: list[bool]) -> dict[str, Any]:
    """Paired test on per-alert correctness. b = A right & B wrong, c = A wrong & B right. Exact two-sided binomial."""
    b = sum(1 for x, y in zip(correct_a, correct_b, strict=False) if x and not y)
    c = sum(1 for x, y in zip(correct_a, correct_b, strict=False) if y and not x)
    n = b + c
    if n == 0:
        p = 1.0
    else:
        k = min(b, c)
        p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2**n)
    chi2 = ((abs(b - c) - 1) ** 2 / n) if n else 0.0
    return {"a_right_b_wrong": b, "a_wrong_b_right": c, "exact_p": _r(p), "chi2_cc": _r(chi2)}


def average_precision(y: list[int], s: list[float]) -> float | None:
    """sklearn-compatible AP (step-wise PR-AUC): sum over thresholds of (R_k - R_{k-1}) * P_k; ties grouped."""
    y_a, s_a = np.asarray(y, dtype=int), np.asarray(s, dtype=float)
    P = int(y_a.sum())
    if P == 0 or len(y_a) == 0:
        return None
    order = np.argsort(-s_a, kind="mergesort")
    y_a, s_a = y_a[order], s_a[order]
    last = np.r_[np.where(np.diff(s_a) != 0)[0], len(s_a) - 1]  # last index of each tie group
    tp = np.cumsum(y_a)[last]
    fp = (last + 1) - tp
    prec = tp / (tp + fp)
    rec = tp / P
    rec_prev = np.r_[0.0, rec[:-1]]
    return _r(np.sum((rec - rec_prev) * prec))


def roc_auc(y: list[int], s: list[float]) -> float | None:
    """Mann-Whitney U / (n_pos * n_neg), ties count 1/2."""
    y_a, s_a = np.asarray(y, dtype=int), np.asarray(s, dtype=float)
    pos, neg = s_a[y_a == 1], s_a[y_a == 0]
    if len(pos) == 0 or len(neg) == 0:
        return None
    gt = (pos[:, None] > neg[None, :]).sum()
    eq = (pos[:, None] == neg[None, :]).sum()
    return _r((gt + 0.5 * eq) / (len(pos) * len(neg)))


def score_report(gold_pos: list[bool], scores: list[float | None]) -> dict[str, Any]:
    """PR-AUC/ROC-AUC over alerts that have a score. Score-less outputs are counted, never imputed."""
    pairs = [(int(g), float(s)) for g, s in zip(gold_pos, scores, strict=False) if s is not None]
    n = len(gold_pos)
    out: dict[str, Any] = {
        "n": n,
        "n_scored": len(pairs),
        "coverage": _r(len(pairs) / n) if n else 0.0,
        "pr_auc": None,
        "roc_auc": None,
        "positive_rate": None,
        "note": "",
    }
    if not pairs:
        out["note"] = "adapter returned no scores; PR-AUC not computed"
        return out
    y, s = [p[0] for p in pairs], [p[1] for p in pairs]
    out["pr_auc"], out["roc_auc"] = average_precision(y, s), roc_auc(y, s)
    out["positive_rate"] = _r(sum(y) / len(y))
    if len(pairs) < n:
        out["note"] = f"{n - len(pairs)} alerts without a score were excluded (failures/score-less outputs)"
    return out


def headline(report: dict[str, Any], classes: list[str]) -> dict[str, Any]:
    """Macro F1 over a fixed class pair from the 3-class confusion (other predictions count as errors)."""
    f1s = [report["per_class"][c]["f1"] for c in classes]
    return {"classes": classes, "macro_f1": _r(sum(f1s) / len(f1s)), **{f"f1_{c}": report["per_class"][c]["f1"] for c in classes}}
