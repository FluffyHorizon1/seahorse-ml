"""Fail CI when a dataset source is unlisted or not cleared for fine-tuning.

The inventory is docs/audits/dataset_sources.json. This script is stdlib-only and offline.

  python scripts/check_dataset_licences.py
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "docs" / "audits" / "dataset_sources.json"
AUDIT = ROOT / "docs" / "audits" / "dataset-licence-audit.md"
CARD = ROOT / "docs" / "audits" / "MODEL_CARD_STUB.md"

VERDICTS = {"ok", "needs-owner-legal-review", "exclude"}
FINE = {"allow", "deny", "review"}
MENTIONS = {"allowed", "audit-only"}
STATUSES = {"in-use", "planned", "eval-only", "watchlist"}
REQUIRED = (
    "id",
    "name",
    "licence",
    "licence_url",
    "fine_tune",
    "attribution",
    "verdict",
    "mention",
    "status",
    "aliases",
    "detect",
    "path_tokens",
    "card",
    "where",
)
# Rules and the audit itself. A new file under finetune/ must name an allowed source.
FINETUNE_ALLOW = {
    "finetune/v3/README.md",
    "finetune/v3/v3_guard.py",
    "finetune/v3/audit_leakage.py",
}
SKIP_PREFIX = "docs/audits/"
DECL = re.compile(
    r"""(?ix)
    (?:
        ["']dataset["']\s*:\s*["']([a-z0-9][a-z0-9._-]{1,80})["']
      | \bDATASET_ID\s*=\s*["']([a-z0-9][a-z0-9._-]{1,80})["']
      | \bsource-id\s*:\s*([a-z0-9][a-z0-9._-]{1,80})
    )
    """
)


def load_inventory(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _norm(path: str) -> str:
    return path.replace("\\", "/")


def inventory_errors(inv: dict) -> list[str]:
    bad = []
    sources = inv.get("sources")
    if not isinstance(sources, list) or not sources:
        return ["inventory has no sources"]
    seen: set[str] = set()
    aliases: dict[str, str] = {}
    for src in sources:
        if not isinstance(src, dict):
            bad.append("inventory source is not an object")
            continue
        sid = str(src.get("id", ""))
        for key in REQUIRED:
            if key not in src:
                bad.append(f"{sid or '?'}: missing {key}")
        verdict, tune, mention = src.get("verdict"), src.get("fine_tune"), src.get("mention")
        if verdict not in VERDICTS:
            bad.append(f"{sid}: verdict {verdict!r} is not ok / needs-owner-legal-review / exclude")
        if tune not in FINE:
            bad.append(f"{sid}: fine_tune {tune!r} is not allow / deny / review")
        if mention not in MENTIONS:
            bad.append(f"{sid}: mention {mention!r} is not allowed / audit-only")
        if src.get("status") not in STATUSES:
            bad.append(f"{sid}: status {src.get('status')!r} is not a known status")
        if verdict == "exclude" and tune != "deny":
            bad.append(f"{sid}: exclude requires fine_tune deny")
        if verdict == "needs-owner-legal-review" and tune != "review":
            bad.append(f"{sid}: needs-owner-legal-review requires fine_tune review")
        if verdict == "ok" and tune not in {"allow", "review"}:
            bad.append(f"{sid}: ok requires fine_tune allow or review")
        if not isinstance(src.get("card"), str) or not src.get("card", "").strip():
            bad.append(f"{sid}: card attribution line is empty")
        key = sid.casefold()
        if key in seen:
            bad.append(f"duplicate inventory id {sid}")
        seen.add(key)
        names = [sid, *list(src.get("aliases") or [])]
        for name in names:
            prev = aliases.get(str(name).casefold())
            if prev and prev != sid:
                bad.append(f"alias {name!r} is used by both {prev} and {sid}")
            aliases[str(name).casefold()] = sid
        for pattern in src.get("detect") or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                bad.append(f"{sid}: detect regex {pattern!r} does not compile ({exc})")
    return bad


def _index(inv: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for src in inv.get("sources") or []:
        if not isinstance(src, dict):
            continue
        for name in [src.get("id", ""), *list(src.get("aliases") or [])]:
            if name:
                out[str(name).casefold()] = src
    return out


def _declarations(text: str) -> list[str]:
    found = []
    for match in DECL.finditer(text):
        token = next(g for g in match.groups() if g)
        found.append(token)
    return found


def _exempt(rel: str) -> bool:
    """Guard, audit, and DO_NOT_TRAIN configs are not training loaders."""
    if rel in FINETUNE_ALLOW:
        return True
    name = PurePosixPath(rel).name
    return name.startswith("exclusions.") and name.endswith(".json")


def _holdout_ok(src: dict, rel: str) -> bool:
    """An eval-only id may be named from the eval tree or from tests. That is not a training use."""
    return src.get("status") == "eval-only" and rel.startswith(("eval/", "tests/"))


def _path_hit(path: str, tokens: list) -> str | None:
    pure = PurePosixPath(path.casefold())
    parts = set(pure.parts)
    for token in tokens:
        t = str(token).casefold()
        if not t:
            continue
        if t in parts or t in pure.name.casefold():
            return str(token)
    return None


def problems(files: dict[str, str | None], inv: dict) -> list[str]:
    """files maps a repo-relative path to its text, or None when the file is binary."""
    bad = []
    index = _index(inv)
    for src in inv.get("sources") or []:
        if not isinstance(src, dict):
            continue
        for pattern in src.get("detect") or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                bad.append(f"{src.get('id')}: detect regex {pattern!r} does not compile ({exc})")
    for path, text in files.items():
        rel = _norm(path)
        if rel.startswith(SKIP_PREFIX):
            continue
        for src in inv.get("sources") or []:
            if not isinstance(src, dict) or src.get("fine_tune") == "allow":
                continue
            hit = _path_hit(rel, list(src.get("path_tokens") or []))
            if hit:
                bad.append(f"{rel}: path matches {src['id']} ({hit}), which is not cleared for use")
            if text and src.get("mention") == "audit-only":
                for pattern in src.get("detect") or []:
                    if re.search(pattern, text):
                        bad.append(f"{rel}: mentions {src['id']}, which is listed as {src['verdict']}")
                        break
        if text is None:
            declared: list[str] = []
        else:
            declared = _declarations(text)
        allowed = False
        seen: set[str] = set()
        for token in declared:
            key = token.casefold()
            if key in seen:
                continue
            seen.add(key)
            src = index.get(key)
            if src is None:
                bad.append(f"{rel}: unlisted dataset source {token!r}")
                continue
            if src.get("fine_tune") == "allow":
                allowed = True
                continue
            if _holdout_ok(src, rel):
                continue
            if src.get("verdict") == "exclude":
                bad.append(f"{rel}: excluded dataset source {token!r} must not be declared")
            else:
                bad.append(f"{rel}: dataset source {token!r} is {src.get('verdict')} and is not cleared for fine-tuning")
        if rel.startswith("finetune/") and not _exempt(rel) and not allowed:
            bad.append(f"{rel}: finetune file has no source-id for a dataset cleared to fine-tune")
    return bad


def tracked_files(root: Path) -> dict[str, str | None]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True).stdout
    files: dict[str, str | None] = {}
    for name in out.decode("utf-8", "surrogateescape").split("\0"):
        if not name:
            continue
        data = (root / name).read_bytes()
        files[name] = None if b"\0" in data else data.decode("utf-8", "replace")
    return files


def documentation_gaps(root: Path) -> list[str]:
    inv = load_inventory(root / "docs" / "audits" / "dataset_sources.json")
    bad = inventory_errors(inv)
    audit = (root / "docs" / "audits" / "dataset-licence-audit.md").read_text(encoding="utf-8")
    card = (root / "docs" / "audits" / "MODEL_CARD_STUB.md").read_text(encoding="utf-8")
    for src in inv.get("sources") or []:
        sid, verdict = src["id"], src["verdict"]
        if not any(sid in line and verdict in line for line in audit.splitlines()):
            bad.append(f"dataset-licence-audit.md has no row for {sid} with verdict {verdict}")
        if src["card"] not in card:
            bad.append(f"MODEL_CARD_STUB.md is missing the attribution line for {sid}")
    return bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check dataset sources against the licence inventory")
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    root = args.root
    bad = problems(tracked_files(root), load_inventory(root / "docs" / "audits" / "dataset_sources.json"))
    bad += documentation_gaps(root)
    for item in bad:
        print(f"LICENCE FAIL: {item}")
    print(f"licence inventory: {len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
