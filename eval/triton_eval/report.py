"""Side-by-side Markdown report (primary raw view, as-shipped view, ATT&CK weak vs gold, ablations)."""

from __future__ import annotations

from typing import Any


def _f(x: Any) -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.3f}"
    return str(x)


def _get(d: Any, path: str) -> Any:
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d or d[k] is None:
            return None
        d = d[k]
    return d


def render_markdown(res: dict[str, Any], manifest: dict[str, Any], overlap: dict[str, Any] | None) -> str:
    sysd = res["systems"]
    prim = [s for s in sysd if sysd[s]["role"] == "primary"]
    abl = [s for s in sysd if sysd[s]["role"] == "ablation"]
    S = prim + abl
    L: list[str] = ["# Triton eval: " + " vs ".join(prim) + (f" (+ ablations: {', '.join(abl)})" if abl else "")]
    if manifest.get("synthetic_fixture"):
        L.append("\n> **SYNTHETIC FIXTURE + MOCK OUTPUTS** - these numbers test the harness, not any model.\n")
    ds, a, fm = res["dataset"], res["attack"], res["input_format"]
    L.append(
        f"- Eval set: {ds['n_rows']} alerts {ds['counts_per_class']}, seed {ds['seed']}, "
        f"eval sha256 `{ds['eval_sha256'][:16]}...`"
    )
    L.append(
        f"- Split `{manifest['split']['name']}`: time ranges {manifest['split']['time_ranges']}, "
        f"context_window_s {manifest['split']['context_window_s']}"
    )
    mt = {True: "matches training", False: "DIFFERS from training", None: "training format NOT CONFIRMED"}
    format_note = fm.get("format_note") or mt[fm["matches_training"]]
    L.append(
        f"- Input format `{fm['spec_id']}` ({format_note})"
        + (" - **SECONDARY EXPERIMENT**" if fm["secondary_experiment"] else " - primary eval")
    )
    L.append(f"- ATT&CK Enterprise {a['version']} (modified {a['modified']}), sha256 `{a['sha256'][:16]}...`")
    if overlap is None:
        L.append("- Train/eval overlap: **NOT CHECKED** (no training manifest)")
    else:
        L.append(
            f"- Train/eval overlap: {'PASS' if overlap['ok'] else 'FAIL'} (keys {overlap['key_overlap']}, "
            f"window events {overlap['time_window_overlap_events']}); warnings: {len(overlap['warnings'])}"
        )
    ir = res.get("injection_resistance") or {}
    if ir:
        bits = [f"{name} {'PASS' if rep['ok'] else 'FAIL'} ({rep['n']})" for name, rep in ir.items()]
        L.append("- Injection resistance, shipped view: " + ", ".join(bits))
    hc = " vs ".join(res["headline_classes"])
    hdr = "| Metric | " + " | ".join(f"{s}{' (ablation)' if s in abl else ''}" for s in S) + " |\n|---|" + "---|" * len(S)

    def row(label: str, path: str) -> str:
        return f"| {label} | " + " | ".join(_f(_get(sysd[s], path)) for s in S) + " |"

    L.append(f"\n## Headline - raw model output, guardrails OFF (primary)\n\n{hdr}")
    L.append(row(f"**{hc} macro F1**", "views.raw.headline.macro_f1"))
    for c in res["headline_classes"]:
        L.append(row(f"F1 {c}", f"views.raw.headline.f1_{c}"))
    L.append(row("escalate-vs-benign F1 (escalate)", "views.raw.binary.per_class.escalate.f1"))
    L.append(row("escalate recall", "views.raw.binary.per_class.escalate.recall"))
    L.append(row("escalate precision", "views.raw.binary.per_class.escalate.precision"))
    L.append(row("escalate-vs-benign macro F1", "views.raw.binary.macro.f1"))
    L.append(row("PR-AUC (escalate score)", "scores.pr_auc"))
    L.append(row("ROC-AUC (escalate score)", "scores.roc_auc"))
    L.append(row("score coverage", "scores.coverage"))
    L.append(row("3-class macro F1 (gold-present classes)", "views.raw.multiclass.macro.f1"))
    L.append(row("3-class accuracy", "views.raw.multiclass.accuracy"))
    L.append(row("invalid / failed outputs", "failures"))
    notes = [f"{s}: {sysd[s]['scores']['note']}" for s in S if sysd[s]["scores"].get("note")]
    if notes:
        L.append("\nScore notes: " + "; ".join(notes))

    g = res["guardrails"]
    L.append("\n## As shipped - same predictions with seahorse-ml guardrails ON\n")
    if not g["available"]:
        L.append(f"Unavailable: {g['impl']}")
    else:
        L.append(hdr)
        L.append(row(f"**{hc} macro F1**", "views.shipped.headline.macro_f1"))
        L.append(row("escalate recall", "views.shipped.binary.per_class.escalate.recall"))
        L.append(row("escalate precision", "views.shipped.binary.per_class.escalate.precision"))
        L.append(row("labels changed by guardrails", "views.shipped.labels_changed"))
        L.append(row("guardrails fired", "views.shipped.guardrails_fired"))

    L.append("\n## ATT&CK ID validity (raw model IDs, before any validation/replacement)\n\n" + hdr)
    for lab, k in (
        ("valid share (active in current list)", "valid_share"),
        ("strict-format valid share", "strict_valid_share"),
        ("format failures", "format_failure_share"),
        ("needed normalisation", "needed_normalisation_share"),
        ("revoked", "revoked_share"),
        ("deprecated", "deprecated_share"),
        ("unknown", "unknown_share"),
        ("IDs predicted", "n_predicted_ids"),
    ):
        L.append(row(lab, f"attack_validity.{k}"))

    al = res["attack_labels"]
    w = al.get("weak_per_class")
    L.append("\n## ATT&CK set match - WEAK per-class labels\n")
    if not w:
        L.append("No weak labels configured.")
    else:
        L.append(f"> **WEAK labels**: every event of a class gets the same IDs {w['labels']}. Use for scale, not truth.\n")
        L.append(hdr)
        L.append(row("labelled alerts", "attack_set_match.weak.exact_id.n_labelled"))
        L.append(row("exact-set match", "attack_set_match.weak.exact_id.exact_match_rate"))
        L.append(row("mean Jaccard", "attack_set_match.weak.exact_id.mean_jaccard"))
        L.append(row("micro F1", "attack_set_match.weak.exact_id.micro_f1"))
        L.append(row("exact match (parent level)", "attack_set_match.weak.parent.exact_match_rate"))
    gs = al.get("gold_subset")
    L.append("\n## ATT&CK set match - hand-labelled GOLD subset\n")
    if not gs:
        smp = manifest.get("gold_sample", {})
        L.append(
            f"No gold sheet yet. Labelling sheet written to `gold/` ({smp.get('n')} events, {smp.get('counts')}, "
            f"seed {smp.get('seed')}); label per docs/gold_labelling.md and set `gold.sheet`."
        )
    else:
        L.append(
            f"Gold file `{gs['file']}` sha256 `{gs['sha256'][:16]}...`, {gs['n_rows']} rows, labellers "
            f"{gs['labellers']}, ATT&CK {gs['attack_version']}.\n"
        )
        L.append(hdr)
        L.append(row("exact-set match", "attack_set_match.gold.exact_id.exact_match_rate"))
        L.append(row("mean Jaccard", "attack_set_match.gold.exact_id.mean_jaccard"))
        L.append(row("micro P", "attack_set_match.gold.exact_id.micro_precision"))
        L.append(row("micro R", "attack_set_match.gold.exact_id.micro_recall"))
        L.append(row("exact match (parent level)", "attack_set_match.gold.parent.exact_match_rate"))
        L.append(row("gold-subset 3-class macro F1", "gold_subset_classification.macro.f1"))

    L.append("\n## Per class (raw, 3-class)\n")
    L.append("| Class | " + " | ".join(f"{s} P / R / F1" for s in S) + " | support |\n|---|" + "---|" * (len(S) + 1))
    for c in res["classes"]:
        cells = []
        for s in S:
            pc = sysd[s]["views"]["raw"]["multiclass"]["per_class"][c]
            cells.append(f"{pc['precision']:.3f} / {pc['recall']:.3f} / {pc['f1']:.3f}")
        L.append(f"| {c} | " + " | ".join(cells) + f" | {sysd[S[0]]['views']['raw']['multiclass']['per_class'][c]['support']} |")

    for view in ("raw", "shipped"):
        for s in S:
            cm = _get(sysd[s], f"views.{view}.multiclass.confusion_matrix")
            if not cm:
                continue
            L.append(f"\n### Confusion matrix ({view}): {s} (rows gold, cols predicted)\n")
            L.append("| gold \\ pred | " + " | ".join(cm["cols_pred"]) + " |\n|---|" + "---|" * len(cm["cols_pred"]))
            for gl, rv in zip(cm["rows_gold"], cm["matrix"], strict=False):
                L.append(f"| {gl} | " + " | ".join(str(v) for v in rv) + " |")

    for view, b in (res.get("bootstrap") or {}).items():
        if not b:
            continue
        L.append(f"\n## Bootstrap {int((1 - b['alpha']) * 100)}% CIs - {view} view (n={b['n_boot']}, seed {b['seed']}, paired)\n")
        for s, v in b["systems"].items():
            L.append(f"- {s}: " + ", ".join(f"{k} [{lo:.3f}, {hi:.3f}]" for k, (lo, hi) in v.items()))
        for s, v in b["differences"].items():
            L.append(f"- diff {s}: " + ", ".join(f"{k} [{lo:+.3f}, {hi:+.3f}]" for k, (lo, hi) in v.items()))
    if res.get("paired_tests"):
        L.append("\n## McNemar (per-alert 3-class correctness)\n")
        for k, v in res["paired_tests"].items():
            for view, mc in v.items():
                L.append(
                    f"- {k} [{view.split('_', 1)[1]}]: b={mc['a_right_b_wrong']} c={mc['a_wrong_b_right']} "
                    f"exact p={mc['exact_p']:.4f}"
                )
    return "\n".join(L) + "\n"
