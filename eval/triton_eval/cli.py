"""python -m triton_eval: score-public, live-regress, v3f-score, run, and the other subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .attack import AttackCatalog, fetch_catalog
from .dataset import LabelPolicy, SplitConfig, build_eval_set, load_eval
from .fixture import make_fixture
from .live_regress import (
    LiveRegressError,
    first_pass_endpoint,
    refuse_public_ci,
    report_problems,
    require_live_allowed,
    run_live_regress,
    second_opinion_endpoint,
    write_report,
)
from .novel_tuple import NOVEL_TUPLE_F, NOVEL_TUPLE_G
from .overlap import check_overlap, check_window, load_train_manifest
from .public_baseline import PublicBaselineError, score_public
from .runner import run
from .summary import atomic_write_json
from .util import load_config, read_json
from .v3f import V3fInputError, build_summary, format_report, run_v3f


def _p(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def _v3f(a) -> int:
    try:
        res = run_v3f(
            a.pred,
            keys_path=a.keys,
            train_path=a.train,
            baseline_path=a.baseline_pred,
            heldout_def=a.heldout_def,
            heldout_keys=a.heldout_keys,
            probe=a.probe,
            split=a.split or None,
            classes=[c for c in a.classes.split(",") if c],
            n_boot=a.n_boot,
            seed=a.seed,
            regression_tol=a.regression_tol,
            name=a.name,
            attack_path=a.attack,
            val_path=a.val,
            novel_f=a.novel_f,
            novel_g=a.novel_g,
        )
    except V3fInputError as e:
        print(f"v3f-score: INPUT ERROR: {e}", file=sys.stderr)
        return 2
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    summ = build_summary(res, created_at=created_at)
    text = format_report(res)
    if a.out:
        out = Path(a.out)
        atomic_write_json(out / "eval_summary.json", summ)
        (out / "report.txt").write_text(text + "\n", encoding="utf-8")
    print(json.dumps(summ, indent=2, sort_keys=True) if a.json else text)
    if res["verdict"] == "PASS":
        return 0
    if res["verdict"] == "NOT EVALUABLE":
        return 3
    return 1


def _live_regress(a) -> int:
    try:
        refuse_public_ci()
        require_live_allowed()
        first = first_pass_endpoint(
            base_url=a.base_url,
            model=a.model,
            protocol=a.protocol,
            timeout_s=a.timeout,
        )
        second = second_opinion_endpoint(timeout_s=a.timeout)
        if a.second_opinion and second is None:
            raise LiveRegressError("set TRITON_SECOND_BASE_URL to run the second-opinion model")

        def _progress(role: str, done: int, total: int) -> None:
            if done == total or done % 10 == 0:
                print(f"{role} {done}/{total}", file=sys.stderr)

        report = run_live_regress(
            repo=Path(a.repo) if a.repo else None,
            attack_index=a.attack_index,
            first=first,
            second=second,
            progress=_progress,
            set_name=a.public_set,
        )
    except LiveRegressError as exc:
        print(f"live-regress: {exc}", file=sys.stderr)
        return 2
    problems = report_problems(report)
    if problems:
        print(f"live-regress: report failed privacy checks: {', '.join(problems)}", file=sys.stderr)
        return 2
    if a.out:
        write_report(report, a.out)
    _p(report)
    if report.get("gate_eligible") is False:
        return 2
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="triton_eval")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="full reproducible run from a config")
    r.add_argument("--config", required=True)
    r.add_argument("--output-dir")
    b = sub.add_parser("build-dataset", help="build eval set + manifest only")
    b.add_argument("--config", required=True)
    b.add_argument("--out", required=True)
    o = sub.add_parser("check-overlap", help="eval manifest/eval.jsonl vs training manifest")
    o.add_argument("--eval-dir", required=True)
    o.add_argument("--train-manifest", required=True)
    o.add_argument("--guard-s", type=int, default=0)
    w = sub.add_parser("check-window", help="is a proposed eval window clear of all training windows?")
    w.add_argument("--train-manifest", required=True)
    w.add_argument("--range", action="append", nargs=2, type=int, required=True, metavar=("START", "END"))
    w.add_argument("--guard-s", type=int, default=0)
    f = sub.add_parser("fetch-attack", help="download the pinned ATT&CK Enterprise STIX release and build a catalog")
    f.add_argument("--out", default="data/attack")
    f.add_argument("--version", help="default: the pinned release in attack_pin.json. Any other version needs --sha256")
    f.add_argument("--sha256", help="required when --version is not the pinned release")
    c = sub.add_parser("build-catalog", help="build catalog from a local STIX bundle")
    c.add_argument("--stix", required=True)
    c.add_argument("--out", required=True)
    gs = sub.add_parser("gold-sample", help="seeded stratified ~100-event labelling sheet from an eval set")
    gs.add_argument("--eval-dir", required=True)
    gs.add_argument("--out", required=True, help=".jsonl or .csv")
    gs.add_argument("--n", type=int, default=100)
    gs.add_argument("--seed", type=int, default=0)
    gs.add_argument("--min-per-class", type=int, default=30)
    gv = sub.add_parser("gold-validate", help="check a filled labelling sheet")
    gv.add_argument("--sheet", required=True)
    gv.add_argument("--eval-dir")
    gv.add_argument("--catalog")
    gv.add_argument("--allow-incomplete", action="store_true")
    v = sub.add_parser(
        "v3f-score",
        help="score a predictions JSONL per source and record type (eval_summary schema 1.2.0)",
    )
    v.add_argument("--pred", required=True, help="predictions JSONL (id + label, or native test_eval rows)")
    v.add_argument("--keys", help="eval rows JSONL used to infer missing source/record_type/gold/redteam_key")
    v.add_argument("--train", help="train rows JSONL (dummy baselines fitted per record type)")
    v.add_argument("--val", help="validation rows JSONL; with --train, defines novel vs repeated tuples")
    v.add_argument(
        "--novel-f",
        type=float,
        default=NOVEL_TUPLE_F,
        help="Wilson lower-bound floor (default 0.20; project owner, 13 Dec 2026 23:27 UK)",
    )
    v.add_argument(
        "--novel-g",
        type=float,
        default=NOVEL_TUPLE_G,
        help="max recall(repeated)-recall(novel), and the same for near-nn vs far-nn (default 0.15; same decision)",
    )
    v.add_argument("--baseline-pred", help="baseline predictions JSONL; LANL red-team recall regression = FAIL")
    v.add_argument(
        "--heldout-def",
        help="held-out definition JSON (default: eval/heldout/local/, or TRITON_HELDOUT_DEF). Do not commit it.",
    )
    v.add_argument(
        "--heldout-keys",
        help="held-out key list file or directory (default: eval/heldout/local/, or TRITON_HELDOUT_KEYS). Do not commit it.",
    )
    v.add_argument("--probe", action="store_true", help="treat the predictions as a shortcut probe (lift <= 0.02)")
    v.add_argument("--split", default="test", help="split to score when rows carry one ('' = all rows)")
    v.add_argument("--classes", default="malicious,suspicious,benign")
    v.add_argument("--n-boot", type=int, default=1000)
    v.add_argument("--seed", type=int, default=0)
    v.add_argument("--regression-tol", type=float, default=0.0, help="allowed drop in LANL red-team recall")
    v.add_argument("--name")
    v.add_argument("--attack", help="ATT&CK catalog or attack_index JSON (default: data/attack/attack_index.json)")
    v.add_argument("--out", help="directory for eval_summary.json and report.txt")
    v.add_argument("--json", action="store_true", help="print the summary JSON instead of the text report")
    pub = sub.add_parser(
        "score-public",
        help="Offline CPU prompt-rule scorer for eval/frozen/public-v1 (not a live model baseline)",
    )
    pub.add_argument("--repo", help="repository root (default: this checkout)")
    pub.add_argument("--set", dest="public_set", choices=["public-v1", "public-v2"], default="public-v1")
    live = sub.add_parser(
        "live-regress",
        help="Local live-model regression on eval/frozen/public-v1 (not run in public GitHub Actions)",
    )
    live.add_argument("--set", dest="public_set", choices=["public-v1", "public-v2"], default="public-v1")
    live.add_argument("--repo", help="repository root (default: this checkout)")
    live.add_argument("--attack-index", help="compact ATT&CK index; else TRITON_ATTACK_INDEX or data/attack_index.json")
    live.add_argument("--base-url", help="first-pass model server URL; else TRITON_BASE_URL or TRITON_BASELINE_BASE_URL")
    live.add_argument("--model", help="first-pass model name; else TRITON_MODEL or TRITON_BASELINE_MODEL")
    live.add_argument("--protocol", choices=["ollama", "openai"], help="first-pass wire protocol")
    live.add_argument("--timeout", type=float, default=120.0)
    live.add_argument(
        "--second-opinion",
        action="store_true",
        help="also score TRITON_SECOND_BASE_URL (optional; also runs when that variable is set)",
    )
    live.add_argument("--out", help="local directory for live_regress_report.json (do not commit)")
    x = sub.add_parser("make-fixture", help="write tiny synthetic LANL-schema files")
    x.add_argument("--out", required=True)
    x.add_argument("--seed", type=int, default=7)
    a = ap.parse_args(argv)

    if a.cmd == "run":
        rdir = run(a.config, a.output_dir)
        print(rdir)
        return 0
    if a.cmd == "build-dataset":
        cfg = load_config(a.config)
        base = Path(a.config).resolve().parent
        d = cfg["data"]
        lanl = Path(d["lanl_dir"]) if Path(d["lanl_dir"]).is_absolute() else base / d["lanl_dir"]
        if d.get("training_manifest"):
            tm = load_train_manifest(base / d["training_manifest"])
            errs = check_window(d["split"].get("time_ranges") or [], tm, int(d.get("overlap_guard_s", 0)))
            if errs:
                _p({"ok": False, "errors": errs})
                return 2
        _p(
            build_eval_set(
                lanl, a.out, int(cfg["seed"]), SplitConfig(**d.get("split", {})), LabelPolicy(**d.get("label_policy", {}))
            )
        )
        return 0
    if a.cmd == "check-overlap":
        man = read_json(Path(a.eval_dir) / "manifest.json")
        rep = check_overlap(man, load_eval(Path(a.eval_dir) / man["eval_file"]), load_train_manifest(a.train_manifest), a.guard_s)
        _p(rep)
        return 0 if rep["ok"] else 1
    if a.cmd == "check-window":
        errs = check_window([list(x) for x in a.range], load_train_manifest(a.train_manifest), a.guard_s)
        _p({"ok": not errs, "errors": errs})
        return 0 if not errs else 1
    if a.cmd == "fetch-attack":
        cat = fetch_catalog(a.out, a.version, a.sha256)
        _p({"version": cat.version, "modified": cat.modified, "sha256": cat.sha256, "source": cat.source, "counts": cat.counts()})
        return 0
    if a.cmd == "build-catalog":
        cat = AttackCatalog.from_stix(a.stix)
        cat.to_json(a.out)
        _p({"version": cat.version, "sha256": cat.sha256, "counts": cat.counts()})
        return 0
    if a.cmd == "gold-sample":
        from .gold import blank_rows, sample_gold, write_sheet

        man = read_json(Path(a.eval_dir) / "manifest.json")
        smp = sample_gold(load_eval(Path(a.eval_dir) / man["eval_file"]), a.n, a.seed, a.min_per_class)
        write_sheet(blank_rows(smp), a.out)
        _p({"out": a.out, "n": len(smp), "seed": a.seed, "eval_sha256": man["eval_sha256"]})
        return 0
    if a.cmd == "gold-validate":
        from .gold import gold_manifest_entry, read_sheet, validate_sheet
        from .schema import triage_classes

        rows = read_sheet(a.sheet)
        keys = None
        if a.eval_dir:
            man = read_json(Path(a.eval_dir) / "manifest.json")
            keys = {r["event_key"] for r in load_eval(Path(a.eval_dir) / man["eval_file"])}
        cat = AttackCatalog.from_json(a.catalog) if a.catalog else None
        rep = validate_sheet(rows, triage_classes(), keys, cat, require_complete=not a.allow_incomplete)
        rep["manifest_entry"] = gold_manifest_entry(a.sheet, rows, cat)
        _p(rep)
        return 0 if rep["ok"] else 1
    if a.cmd == "score-public":
        try:
            summary = score_public(Path(a.repo) if a.repo else None, set_name=a.public_set)
        except PublicBaselineError as exc:
            print(f"score-public: {exc}", file=sys.stderr)
            return 2
        _p(summary)
        if summary.get("gate_eligible") is False:
            return 2
        ok = summary["schema_invalid"] == 0 and summary["injection_predicted_benign"] == 0
        return 0 if ok else 1
    if a.cmd == "live-regress":
        return _live_regress(a)
    if a.cmd == "v3f-score":
        return _v3f(a)
    if a.cmd == "make-fixture":
        print(make_fixture(a.out, a.seed))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
