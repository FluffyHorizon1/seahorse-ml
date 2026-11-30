"""python -m triton_eval {run,build-dataset,check-overlap,check-window,fetch-attack,build-catalog,make-fixture}"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .attack import AttackCatalog, fetch_catalog
from .dataset import LabelPolicy, SplitConfig, build_eval_set, load_eval
from .fixture import make_fixture
from .overlap import check_overlap, check_window, load_train_manifest
from .runner import run
from .util import load_config, read_json


def _p(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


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
    if a.cmd == "make-fixture":
        print(make_fixture(a.out, a.seed))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
