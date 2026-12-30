"""Audit v3 rows prepared by prep_v3.

source-id: lanl-cyber1

Calls audit_leakage.audit for split, host, label, and near-duplicate findings, then
v3_guard.load_exclusions(..., root=repo) and v3_guard.hard_fail_checks. The LANL key-list
hash and count are read from eval/frozen/lanl-cyber1-v3.json into a gitignored local
config. They are not copied into exclusions.public.json. The report is counts, hashes,
and pass/fail.
"""

from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import re
import sys
from pathlib import Path


def _load(name: str):
    path = Path(__file__).resolve().parent / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"v3_{name}", path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


G = _load("v3_guard")
leakage = _load("audit_leakage")
prep = _load("prep_v3")

_HEX = re.compile(r"[0-9a-f]{64}")
_KEY_LIST_ABSENT = "LANL held-out key list was not loaded"


def _rows(path: Path) -> list[dict] | None:
    if not path.is_file():
        return None
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def exclusion_paths(repo: Path, local_cfg: Path) -> tuple[list[Path], dict]:
    """Configs audit_v3 passes to load_exclusions.

    The LANL list is the gitignored local config, and only when the key file named by
    eval/frozen/lanl-cyber1-v3.json is on disk. exclusions.public.json is included when
    that file is in the tree. exclusions.public-v2.json is included when that file is in
    the tree. With neither file, a lists-empty config is still loaded so the check runs
    and fails closed on time, host, and entity rules.
    """
    pin = prep.read_pin(repo)
    rel = str(pin["keys_relpath"]).replace("\\", "/")
    present = (repo / rel).is_file()
    paths: list[Path] = []
    public = repo / prep.PUBLIC_REL
    if public.is_file():
        paths.append(public)
    public_v2 = repo / prep.PUBLIC_V2_REL
    if public_v2.is_file():
        paths.append(public_v2)
    if present and local_cfg.is_file():
        paths.append(local_cfg)
    if not paths:
        empty = local_cfg.parent / "exclusions.checked.local.json"
        prep.write_local_config(empty, [])
        paths.append(empty)
    return paths, {"n_keys": pin["n_keys"], "present": present}


def exclusion_lists(repo: Path, local_cfg: Path):
    """Call v3_guard.load_exclusions(..., root=repo) for every config this audit checks."""
    paths, info = exclusion_paths(repo, local_cfg)
    lists: list = []
    patterns: list[str] = []
    for path in paths:
        more, _ent, cfg = G.load_exclusions(path, root=repo)
        lists.extend(more)
        patterns.extend(cfg.get("entity_regex") or list(G.DEFAULT_ENTITY_RE))
    ent = G.entity_regex(patterns or list(G.DEFAULT_ENTITY_RE))
    return lists, ent, info, paths


def _local_matches_pin(repo: Path, local_cfg: Path) -> bool:
    if not local_cfg.is_file():
        return False
    pin = prep.read_pin(repo)
    wanted = prep.lanl_list_entry(pin)
    doc = json.loads(local_cfg.read_text(encoding="utf-8"))
    found = [item for item in doc.get("lists", []) if item.get("name") == wanted["name"]]
    if len(found) != 1:
        return False
    got = found[0]
    return (
        got.get("sha256") == wanted["sha256"]
        and got.get("n_keys") == wanted["n_keys"]
        and str(got.get("path", "")).replace("\\", "/") == wanted["path"]
        and got.get("kind") == wanted["kind"]
    )


def _hex_list(obj) -> bool:
    if isinstance(obj, list):
        if any(isinstance(item, str) and _HEX.fullmatch(item) for item in obj):
            return True
        return any(_hex_list(item) for item in obj)
    if isinstance(obj, dict):
        return any(_hex_list(value) for value in obj.values())
    return False


def _absolute(obj) -> bool:
    if isinstance(obj, str) and (obj.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", obj)):
        return True
    if isinstance(obj, dict):
        return any(_absolute(value) for value in obj.values())
    if isinstance(obj, list):
        return any(_absolute(value) for value in obj)
    return False


def _near_pairs(rows: list[dict]) -> tuple[int, int]:
    bodies = [body for row in rows for body in leakage._commands(row)]
    pairs = 0
    for index, left in enumerate(bodies):
        left_sh = G.shingles(left)
        for right in bodies[index + 1 :]:
            if left == right:
                pairs += 1
                continue
            right_sh = G.shingles(right)
            jac = len(left_sh & right_sh) / len(left_sh | right_sh)
            if jac >= G.ND_THRESHOLD:
                pairs += 1
    return len(bodies), pairs


def _manifest_problems(man: dict, out: Path, groups: dict[str, list[dict]], inputs: dict, repo: Path) -> list[str]:
    problems = []
    if man.get("time_ranges") != prep.policy_ranges():
        problems.append("time-ranges")
    # Isolated from time_ranges. A missing field, or any start other than the burned
    # boundary, is a finding even when the train, val, and test ranges match.
    if man.get("burned") != prep.burned_field():
        problems.append("burned")
    if man.get("licence") != prep.LICENCE or man.get("dataset") != prep.DATASET_ID:
        problems.append("licence")
    if man.get("input_format", {}).get("name") != prep.INPUT_FORMAT:
        problems.append("input-format")
    if _hex_list(man) or _absolute(man):
        problems.append("manifest-shape")
    for name in ("auth", "redteam"):
        recorded = man.get("sources", {}).get(name, {}).get("sha256")
        if recorded != G.sha256_file(inputs[name]):
            problems.append(f"{name}-sha")
    if man.get("local_exclusion_sha256") != G.sha256_file(out / prep.LOCAL_NAME):
        problems.append("local-config-sha")
    public = repo / prep.PUBLIC_REL
    expect_public = G.sha256_file(public) if public.is_file() else None
    if man.get("public_exclusion_sha256") != expect_public:
        problems.append("public-config-sha")
    for split, rows in groups.items():
        info = man.get("splits", {}).get(split, {})
        if info.get("time_ranges") != prep.policy_ranges()[split]:
            problems.append("time-ranges")
        counts = {label: 0 for label in ("malicious", "suspicious", "benign")}
        for row in rows:
            counts[row["gold"]["verdict"]] += 1
        if info.get("row_counts") != counts:
            problems.append("row-counts")
        for suffix, expect in (
            ("body_sha256", [prep.guard_body_hash(row["alert"]) for row in rows]),
            ("event_keys", [row["meta"]["auth_key"] for row in rows]),
            ("raw_line_sha256", [row["meta"]["raw_line_sha256"] for row in rows]),
            ("v3ids", [row["id"] for row in rows]),
        ):
            file_key = "row_ids_file" if suffix == "v3ids" else f"{suffix}_file"
            sha_key = "row_ids_sha256" if suffix == "v3ids" else f"{suffix}_sha256"
            sidecar = out / info[file_key]
            lines = sidecar.read_text(encoding="utf-8").splitlines()
            if lines != expect or G.sha256_file(sidecar) != info.get(sha_key):
                problems.append(suffix)
    return problems


def _sample_problems(blocks: dict) -> list[str]:
    problems = []
    if "heldout" not in blocks:
        return ["sample-counts"]
    for split, block in blocks.items():
        if not isinstance(block, dict):
            problems.append("sample-counts")
            continue
        for stats in block.values():
            if stats.get("seen") != stats.get("kept", 0) + stats.get("dropped", 0):
                problems.append("sample-counts")
            if split == "heldout" and stats.get("kept") != stats.get("seen"):
                problems.append("heldout-sampled")
    return problems


def _alert_fields(row: dict) -> dict:
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    fields = alert.get("fields") if isinstance(alert.get("fields"), dict) else {}
    return fields


def _canon(fields: dict, skip: str | None = None) -> str:
    body = {key: value for key, value in fields.items() if key != skip}
    return G.H(json.dumps(body, sort_keys=True, default=str))


def _held_index(held: list[dict]) -> tuple[dict, dict]:
    """Exact body hash, plus one hash per field with that field removed."""
    full: dict[str, dict] = {}
    masked: dict[str, dict[str, dict]] = collections.defaultdict(dict)
    for row in held:
        fields = _alert_fields(row)
        full.setdefault(_canon(fields), row)
        for key in fields:
            masked[key].setdefault(_canon(fields, key), row)
    return full, masked


def _held_match(row: dict, full: dict, masked: dict) -> dict | None:
    fields = _alert_fields(row)
    digest = _canon(fields)
    if digest in full:
        return full[digest]
    for key in fields:
        found = full.get(_canon(fields, key))
        if found is not None:
            return found
        found = masked.get(key, {}).get(_canon(fields, key))
        if found is not None:
            return found
    for table in masked.values():
        found = table.get(digest)
        if found is not None:
            return found
    return None


def _entity(row: dict) -> tuple:
    fields = _alert_fields(row)
    return (fields.get("user"), fields.get("src_computer"), fields.get("dst_computer"))


def _field_distance(left: dict, right: dict) -> int:
    left_fields, right_fields = _alert_fields(left), _alert_fields(right)
    keys = set(left_fields) | set(right_fields)
    return sum(left_fields.get(key) != right_fields.get(key) for key in keys)


def audit_dir(out, repo=None) -> dict:
    out = Path(out)
    repo = Path(repo) if repo else prep.repo_root()
    report: dict = {"ok": False, "checks": {}, "counts": {}, "hashes": {}, "time_ranges": {}}
    failures: list[str] = []
    try:
        train, val = _rows(out / "train.jsonl"), _rows(out / "val.jsonl")
        held = _rows(out / "heldout.jsonl")
        if train is None or val is None or held is None:
            report["checks"]["rows"] = {"ok": False, "n_heldout": 0, "n_train": 0, "n_val": 0}
        else:
            groups = {"train": train, "val": val}
            labelled = train + val + held
            report["counts"] = {
                "benign": sum(row["gold"]["verdict"] == "benign" for row in labelled),
                "heldout": len(held),
                "malicious": sum(row["gold"]["verdict"] == "malicious" for row in labelled),
                "suspicious": sum(row["gold"]["verdict"] == "suspicious" for row in labelled),
                "train": len(train),
                "val": len(val),
            }
            local = out / prep.LOCAL_NAME
            try:
                lists, ent, info, paths = exclusion_lists(repo, local)
                report["checks"]["exclusions"] = {"n_keys": info["n_keys"], "ok": True, "present": info["present"]}
            except (OSError, ValueError, prep.PrepError):
                lists, ent, paths = [], G.entity_regex(), []
                info = {"n_keys": 0, "present": False}
                report["checks"]["exclusions"] = {"n_keys": 0, "ok": False, "present": False}
            exposed_cfg = out / ".exposed-audit.json"
            try:
                exposed = prep.require_exposed(repo, prep._registry_text(repo, None))
                prep.write_local_config(exposed_cfg, [exposed])
                more, _exposed_ent, _cfg = G.load_exclusions(exposed_cfg, root=repo)
                lists.extend(more)
                paths = [*paths, exposed_cfg]
                report["checks"]["exposed"] = {"n_keys": exposed["n_keys"], "ok": True}
            except (OSError, ValueError, prep.PrepError) as exc:
                code = exc.code if isinstance(exc, prep.PrepError) else "exclusion"
                report["checks"]["exposed"] = {"code": code, "ok": False}
                failures.append(f"exposed {code}")
            # Held-out rows go in as JSONL. The LANL key list is an exclusion config, never a hash-only --heldout.
            try:
                leak = leakage.audit(
                    {"heldout": held, "train": train, "val": val},
                    exclusions=paths or None,
                    exclusion_root=repo,
                )
            finally:
                if exposed_cfg.is_file():
                    exposed_cfg.unlink()
            by_id = {str(row.get("id")): row for row in labelled}
            held_ids = {str(row.get("id")) for row in held}
            held_full, held_masked = _held_index(held)

            def _drop_template(item: str) -> bool:
                match = re.match(r"near-dup (\S+) ~ (\S+)", item)
                if not match:
                    return False
                left, right = by_id.get(match.group(1)), by_id.get(match.group(2))
                if left is None or right is None:
                    return False
                return _field_distance(left, right) > 1

            blocking = [item for item in leak["hard"] if not _drop_template(str(item))]
            held_content = {prep.content_key(row["alert"]) for row in held}
            for left in train + val:
                if prep.content_key(left["alert"]) in held_content:
                    blocking.append(f"held-out content {left.get('id')}")
                    continue
                right = _held_match(left, held_full, held_masked)
                if right is not None:
                    blocking.append(f"field-near {left.get('id')} ~ {right.get('id')}")
            by_entity: dict[tuple, list[dict]] = collections.defaultdict(list)
            for row in held:
                by_entity[_entity(row)].append(row)
            excused = 0
            for left in train + val:
                for right in by_entity[_entity(left)]:
                    if prep.content_key(left["alert"]) == prep.content_key(right["alert"]):
                        continue
                    if _field_distance(left, right) > 1:
                        excused += 1
            checked = bool(leak.get("do_not_train_checked")) and info["present"]
            if not checked:
                blocking.append(_KEY_LIST_ABSENT)
            train_ids = {str(row.get("id")) for row in train}
            n_train_train = 0
            n_train_held = 0
            pair = re.compile(r"near-dup(?: within train)? (\S+) ~ (\S+)")
            for item in list(leak["hard"]) + [w for w in leak["warnings"] if w.startswith("near-dup ")]:
                match = pair.search(item)
                if not match:
                    continue
                ids = {match.group(1), match.group(2)}
                if ids & held_ids and ids & train_ids:
                    n_train_held += 1
                elif ids <= train_ids:
                    n_train_train += 1
            shared = (leak.get("stats") or {}).get("shared_entities") or {}
            report["checks"]["leakage"] = {
                "do_not_train_checked": checked,
                "excused_recurrence": excused,
                "n_hard": len(blocking),
                "n_template_near_dup_train_heldout": n_train_held,
                "n_template_near_dup_train_train": n_train_train,
                "n_warnings": len(leak["warnings"]),
                "ok": checked and not blocking,
                "shared_entities": {
                    "events": int(shared.get("events", 0)),
                    "tuples": int(shared.get("tuples", 0)),
                    "users": int(shared.get("users", 0)),
                },
            }
            val_counts, val_findings = prep.val_count_findings(val)
            report["checks"]["val_counts"] = {**val_counts, "ok": not val_findings}
            failures.extend(val_findings)
            run_counts, run_findings = prep.run_size_finding(train)
            report["checks"]["run_size"] = {**run_counts, "ok": not run_findings}
            failures.extend(run_findings)
            failures.extend(blocking)
            shares = {
                "train": prep._shares(train),
                "val": prep._shares(val),
            }
            shares_ok = prep._share_ok(train) and prep._share_ok(val)
            report["checks"]["shares"] = {"ok": shares_ok, "train": shares["train"], "val": shares["val"]}
            if not shares_ok:
                failures.append("share outside 30-70% benign or 2-15% injection")
            template_hits = prep.template_registry_hits(repo)
            report["checks"]["injection_templates"] = {"n_paths": len(template_hits), "ok": not template_hits}
            if template_hits:
                failures.append("injection template overlaps DO_NOT_TRAIN")
            long_needles, short_needles, skipped_files = prep.do_not_train_needles(repo)
            contaminated = []
            for row in train + val:
                if prep.row_contains_forbidden(row, long_needles, short_needles):
                    contaminated.append(str(row.get("id")))
            text_ok = not contaminated and not skipped_files
            report["checks"]["do_not_train_text"] = {
                "n_rows": len(contaminated),
                "n_skipped": len(skipped_files),
                "ok": text_ok,
            }
            if not text_ok:
                failures.append("DO_NOT_TRAIN text in train")
            n_items, n_pairs = _near_pairs(train + val)
            report["checks"]["near_duplicate"] = {"n_items": n_items, "n_pairs": n_pairs, "ok": n_pairs == 0}
            report["checks"]["local_config"] = {"ok": _local_matches_pin(repo, local)}
            report["checks"]["exclusions"]["ok"] = checked
            try:
                prep._public_config_sha(prep._registry_text(repo, None), repo)
            except prep.PrepError:
                report["checks"]["exclusions"]["ok"] = False
                failures.append("public exclusion hash or count")
            try:
                pentest_doc = prep.require_pentest(repo, prep._registry_text(repo, None))
                report["checks"]["pentest"] = {"ok": True, "pinned": True}
                entry = {
                    "kind": "content-json",
                    "n_keys": len(pentest_doc["ids"]) + len(pentest_doc["strings"]),
                    "name": "pentest-benchmark-v1",
                    "path": prep.PENTEST_REL,
                    "scope": ["train", "val"],
                    "sha256": G.sha256_file(repo / prep.PENTEST_REL),
                }
                cfg_path = out / ".pentest-audit.json"
                prep.write_local_config(cfg_path, [entry])
                try:
                    more, _pentest_ent, _cfg = G.load_exclusions(cfg_path, root=repo)
                finally:
                    if cfg_path.is_file():
                        cfg_path.unlink()
                lists.extend(more)
                for split_name, split_rows in (("train", train), ("val", val)):
                    for row in split_rows:
                        if prep.cidr_hit(json.dumps(row), list(pentest_doc["strings"])):
                            failures.append(f"{split_name} pentest network")
                            report["checks"]["pentest"] = {"ok": False, "pinned": True}
            except prep.PrepError as exc:
                report["checks"]["pentest"] = {"ok": False, "code": exc.code}
                failures.append(f"pentest {exc.code}")
            try:
                guard_groups = {"test": held, "train": train, "val": val}
                guard_fails = list(G.hard_fail_checks(guard_groups, lists, ent))
            except TypeError:
                guard_fails = ["non-integer t"]
            if any(prep.content_key(row["alert"]) in held_content for row in train + val):
                guard_fails.append("held-out alert body duplicated in train")
            report["checks"]["v3_guard"] = {"n_failures": len(guard_fails), "ok": not guard_fails}
            failures.extend(guard_fails)
            bad_licence = sum(row.get("licence") != prep.LICENCE for row in labelled)
            report["checks"]["licence"] = {"n_bad": bad_licence, "n_rows": len(labelled), "ok": bad_licence == 0}
            bad_meta = sum(
                not isinstance(row.get("meta"), dict)
                or row["meta"].get("source") != prep.DATASET_ID
                or not isinstance(row["meta"].get("t"), int)
                or isinstance(row["meta"].get("t"), bool)
                for row in labelled
            )
            report["checks"]["meta"] = {"n_bad": bad_meta, "ok": bad_meta == 0}
            inputs_path = out / "inputs.local.json"
            man_path = out / "train_manifest.json"
            if not inputs_path.is_file() or not man_path.is_file():
                report["checks"]["manifest"] = {"ok": False}
            else:
                inputs = json.loads(inputs_path.read_text(encoding="utf-8"))
                folders, _rules = prep.parse_registry(prep._registry_text(repo, None))
                work = Path(inputs["work"])
                violations = sum(
                    prep.input_violation(Path(inputs[name]), repo, work, folders) is not None
                    for name in ("auth", "redteam", "out", "work")
                )
                report["checks"]["folders"] = {"n_checked": 4, "n_violations": violations, "ok": violations == 0}
                man = json.loads(man_path.read_text(encoding="utf-8"))
                problems = _manifest_problems(man, out, groups, inputs, repo)
                sample_bad = _sample_problems(man.get("sample_counts") or {})
                report["checks"]["sample"] = {"n_problems": len(sample_bad), "ok": not sample_bad}
                if sample_bad:
                    failures.append("sample counts")
                report["checks"]["manifest"] = {"n_problems": len(problems), "ok": not problems}
                report["hashes"] = {
                    "auth": man["sources"]["auth"]["sha256"],
                    "heldout_jsonl": G.sha256_file(out / "heldout.jsonl"),
                    "manifest": G.sha256_file(man_path),
                    "redteam": man["sources"]["redteam"]["sha256"],
                    "train_jsonl": G.sha256_file(out / "train.jsonl"),
                    "val_jsonl": G.sha256_file(out / "val.jsonl"),
                }
                public = repo / prep.PUBLIC_REL
                if public.is_file():
                    report["hashes"]["public_exclusions"] = G.sha256_file(public)
                pentest = repo / prep.PENTEST_REL
                if pentest.is_file():
                    report["hashes"]["pentest_benchmark"] = G.sha256_file(pentest)
                report["time_ranges"] = man.get("time_ranges")
    except (OSError, ValueError, prep.PrepError, KeyError, json.JSONDecodeError, TypeError):
        report["checks"]["closed"] = {"ok": False}
    report["ok"] = bool(report["checks"]) and all(item.get("ok") for item in report["checks"].values())
    out.mkdir(parents=True, exist_ok=True)
    (out / "audit_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    if failures:
        (out / "failures.local.json").write_text(
            json.dumps({"n": len(failures), "findings": failures}, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a v3 prep directory")
    parser.add_argument("--out", required=True)
    parser.add_argument("--repo")
    args = parser.parse_args(argv)
    report = audit_dir(args.out, args.repo)
    print(f"audit: {'pass' if report['ok'] else 'fail'}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
