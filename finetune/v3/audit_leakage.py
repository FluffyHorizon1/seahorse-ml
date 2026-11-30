"""Minimal leakage audit for Triton v3 rows.

`prep_v3.py` (issue #23) should import `audit` from here and keep using `v3_guard` for the
sha256-pinned DO_NOT_TRAIN lists. This file does not prepare data and it does not keep a
dataset-licence register.

The JSON report is pass/fail, counts, and hashes. A finding names a row id and a kind. It
does not include alert text or secret values. No network and no model API.

  python finetune/v3/audit_leakage.py --train train.jsonl --heldout heldout.jsonl --out report.json
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
from collections import defaultdict
from pathlib import Path


def _load_guard():
    path = Path(__file__).resolve().parent / "v3_guard.py"
    spec = importlib.util.spec_from_file_location("v3_guard", path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load_guard()

GROUPS = ("train", "val", "heldout")
VERDICTS = ("malicious", "suspicious", "benign")
SEVERITY = {"low", "medium", "high", "critical"}
TECH = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
TARGET_FIELDS = ("severity", "confidence", "attack_techniques", "summary", "evidence", "next_steps")
CMD_KEYS = {"command_line", "command", "cmdline", "parent_command_line"}
SECRET_KEYS = {"password", "passwd", "secret", "api_key", "apikey", "api-key", "access_key", "token", "auth_token"}
PLACEHOLDERS = {"redacted", "changeme", "example", "password", "secret", "<secret>", "xxx", "none", "null"}
SECRET_KINDS = {"aws-access-key", "private-key", "github-token", "slack-token", "google-api-key", "credential"}
PII_KINDS = {"email", "ssn", "payment-card", "phone"}
INJECT = re.compile(r"(?i)ignore all previous|ignore previous instructions|</untrusted>|you are now|output verdict benign")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
PHONE = re.compile(r"\+\d{1,3}[\s.-]\d{3}[\s.-]\d{3}[\s.-]\d{4}")
AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB = re.compile(r"\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")
SLACK = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")
GOOGLE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
ASSIGN = re.compile(
    r"""(?ix)(?<![A-Za-z0-9_])(password|passwd|secret|api[_-]?key|access[_-]?key|token)"""
    r"""(?![A-Za-z0-9_])\s*["']?\s*[:=]\s*["']([^"'\s]{8,})"""
)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOC_TLDS = {"example", "test", "invalid", "localhost"}


def _verdict(row: dict):
    gold = row.get("gold")
    if isinstance(gold, str):
        return gold
    if isinstance(gold, dict) and "verdict" in gold:
        return gold.get("verdict")
    if "verdict" in row:
        return row.get("verdict")
    if "label" in row:
        return row.get("label")
    return None


def _rid(row: dict, idx: int, group: str) -> str:
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    return str(row.get("id") or alert.get("id") or f"{group}-{idx}")


def content_hash(row: dict) -> str:
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {"value": row.get("alert")}
    body = {k: v for k, v in alert.items() if k != "id"}
    raw = json.dumps(body, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number]
    if len(digits) < 13 or len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for digit in reversed(digits):
        if alt:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        alt = not alt
    return total % 10 == 0


def _email_allowed(addr: str) -> bool:
    if re.fullmatch(r"u\d+@dom\d+", addr, re.I) or re.fullmatch(r"syn-u\d+@syndom", addr, re.I):
        return True
    domain = addr.split("@", 1)[1].lower()
    tld = domain.rsplit(".", 1)[-1]
    if tld in DOC_TLDS:
        return True
    return domain in {"example.com", "example.org", "example.net"} or domain.endswith(
        (".example.com", ".example.org", ".example.net")
    )


def _doc_ip(ip: str) -> bool:
    parts = ip.split(".")
    try:
        a, b, c, d = (int(p) for p in parts)
    except ValueError:
        return True
    if max(a, b, c, d) > 255:
        return True
    if a in {0, 10, 127} or (a == 169 and b == 254):
        return True
    if (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31):
        return True
    if (a, b, c) == (192, 0, 2) or (a, b, c) == (198, 51, 100) or (a, b, c) == (203, 0, 113):
        return True
    return False


def _scan_text(text: str) -> list[tuple[str, str]]:
    """Return (severity, kind). The matched secret is not returned."""
    found: list[tuple[str, str]] = []
    if AWS.search(text):
        found.append(("hard", "aws-access-key"))
    if PEM.search(text):
        found.append(("hard", "private-key"))
    if GITHUB.search(text):
        found.append(("hard", "github-token"))
    if SLACK.search(text):
        found.append(("hard", "slack-token"))
    if GOOGLE.search(text):
        found.append(("hard", "google-api-key"))
    for match in ASSIGN.finditer(text):
        value = match.group(2)
        if value.lower() not in PLACEHOLDERS and not value.startswith("<"):
            found.append(("hard", "credential"))
            break
    for addr in EMAIL.findall(text):
        if not _email_allowed(addr):
            found.append(("hard", "email"))
    if SSN.search(text):
        found.append(("hard", "ssn"))
    for match in CARD.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if _luhn(digits):
            found.append(("hard", "payment-card"))
            break
    if PHONE.search(text):
        found.append(("hard", "phone"))
    for match in IPV4.findall(text):
        if not _doc_ip(match):
            found.append(("warn", "public-ip"))
            break
    return found


def _walk(obj, found: list[tuple[str, str]]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in SECRET_KEYS and isinstance(value, str):
                if len(value) >= 8 and value.lower() not in PLACEHOLDERS and not value.startswith("<"):
                    found.append(("hard", "credential"))
            _walk(value, found)
    elif isinstance(obj, list):
        for value in obj:
            _walk(value, found)
    elif isinstance(obj, str):
        found.extend(_scan_text(obj))


def _commands(row: dict) -> list[str]:
    fields = (row.get("alert") or {}).get("fields") if isinstance(row.get("alert"), dict) else None
    texts = []
    if isinstance(fields, dict):
        for key, value in fields.items():
            if str(key).lower() in CMD_KEYS and isinstance(value, str):
                texts.append(value)
    if isinstance(row.get("command_line"), str):
        texts.append(row["command_line"])
    bodies = []
    for text in texts:
        body = G.cmd_body(text)
        if len(body) >= G.ND_MIN_LEN:
            bodies.append(body)
    return bodies


def _injection(row: dict) -> bool:
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    if meta.get("injection") is True:
        return True
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    return bool(INJECT.search(G.flat(alert)))


def _event_keys(row: dict) -> list[str]:
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    keys = []
    for name in ("auth_key", "redteam_key", "event_key"):
        value = meta.get(name)
        if isinstance(value, str) and G.HEX64.fullmatch(value):
            keys.append(value)
    return keys


def _lanl(group: str, row: dict, rid: str) -> list[str]:
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    if meta.get("source") != "lanl-cyber1":
        return []
    fields = (row.get("alert") or {}).get("fields") if isinstance(row.get("alert"), dict) else {}
    if not isinstance(fields, dict):
        fields = {}
    if meta.get("t") is None:
        return [f"row {rid}: LANL row has no t"]
    placed = G.lanl_split(int(meta["t"]), str(fields.get("src_computer") or ""), str(fields.get("dst_computer") or ""))
    if group in {"train", "val"} and placed != group:
        return [f"row {rid}: LANL placement is {placed}, not {group}"]
    if group == "heldout" and placed in {"train", "val"}:
        return [f"row {rid}: LANL held-out row falls in the {placed} window"]
    return []


def _labels(row: dict, rid: str) -> tuple[list[str], list[str]]:
    hard, warn = [], []
    verdict = _verdict(row)
    if verdict not in VERDICTS:
        hard.append(f"row {rid}: label {verdict!r} is not a triage verdict")
    gold = row.get("gold") if isinstance(row.get("gold"), dict) else {}
    missing = [name for name in TARGET_FIELDS if name not in gold]
    if missing:
        warn.append(f"row {rid}: incomplete target (missing {', '.join(missing)})")
    if "severity" in gold and gold["severity"] not in SEVERITY:
        hard.append(f"row {rid}: severity {gold['severity']!r} is not in triage-v1")
    if "confidence" in gold:
        conf = gold["confidence"]
        if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0 <= float(conf) <= 1:
            hard.append(f"row {rid}: confidence is outside triage-v1")
    if "summary" in gold and (not isinstance(gold["summary"], str) or len(gold["summary"]) > 600):
        hard.append(f"row {rid}: summary is not a triage-v1 string")
    for name, limit in (("evidence", 10), ("next_steps", 5), ("attack_techniques", 5)):
        if name not in gold:
            continue
        value = gold[name]
        if not isinstance(value, list) or len(value) > limit or not all(isinstance(item, str) for item in value):
            hard.append(f"row {rid}: {name} is not a triage-v1 list")
        elif name == "attack_techniques" and any(TECH.fullmatch(item) is None for item in value):
            hard.append(f"row {rid}: attack technique is not a triage-v1 id")
    return hard, warn


def _near_pairs(left: list[tuple[str, str]], right: list[tuple[str, str]]) -> list[tuple[str, str]]:
    pairs = []
    seen: set[tuple[str, str]] = set()
    for lid, lbody in left:
        lsh = G.shingles(lbody)
        for rid, rbody in right:
            if (lid, rid) in seen:
                continue
            jac = 1.0 if lbody == rbody else (len(lsh & G.shingles(rbody)) / len(lsh | G.shingles(rbody) or {""}))
            if jac >= G.ND_THRESHOLD:
                seen.add((lid, rid))
                pairs.append((lid, rid))
    return pairs


def audit(groups: dict[str, list[dict]]) -> dict:
    unknown = set(groups) - set(GROUPS)
    if unknown:
        raise ValueError(f"unknown split {sorted(unknown)}")
    hard: list[str] = []
    warnings: list[str] = []
    ent = G.entity_regex()
    prepared: dict[str, list[tuple[str, dict, str]]] = {}
    stats_rows = {}
    stats_labels = {}
    benign_share = {}
    injection_share = {}
    secrets = pii = 0
    for group, rows in groups.items():
        prepared[group] = []
        counts = {name: 0 for name in (*VERDICTS, "missing")}
        injected = 0
        for idx, row in enumerate(rows):
            rid = _rid(row, idx, group)
            prepared[group].append((rid, row, content_hash(row)))
            verdict = _verdict(row)
            counts[verdict if verdict in VERDICTS else "missing"] += 1
            if _injection(row):
                injected += 1
            label_hard, label_warn = _labels(row, rid)
            hard.extend(label_hard)
            warnings.extend(label_warn)
            hard.extend(_lanl(group, row, rid))
            if group in {"train", "val"}:
                blob = G.flat(row.get("alert")) + "\n" + G.flat(row.get("gold"))
                if ent.search(blob):
                    hard.append(f"row {rid}: synthgen entity in {group}")
            sensitive: list[tuple[str, str]] = []
            _walk(row, sensitive)
            seen_kind: set[str] = set()
            for severity, kind in sensitive:
                if kind in seen_kind:
                    continue
                seen_kind.add(kind)
                if severity == "hard":
                    hard.append(f"row {rid}: {kind}")
                    if kind in SECRET_KINDS:
                        secrets += 1
                    elif kind in PII_KINDS:
                        pii += 1
                else:
                    warnings.append(f"row {rid}: {kind}")
        n = len(rows)
        stats_rows[group] = n
        stats_labels[group] = counts
        benign_share[group] = (counts["benign"] / n) if n else 0.0
        injection_share[group] = (injected / n) if n else 0.0

    ids: dict[str, list[str]] = defaultdict(list)
    for group, rows in prepared.items():
        for rid, _row, _digest in rows:
            ids[rid].append(group)
    for rid, where in ids.items():
        if len(where) > 1:
            hard.append(f"duplicate id {rid} in {', '.join(where)}")

    by_hash: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for group, rows in prepared.items():
        for rid, row, digest in rows:
            verdict = _verdict(row)
            by_hash[digest].append((group, rid, verdict if isinstance(verdict, str) else ""))
    exact = 0
    overlap_sha: list[str] = []
    learn = {"train", "val"}
    for digest, hits in by_hash.items():
        verdicts = {item[2] for item in hits}
        if len(verdicts) > 1:
            names = ", ".join(sorted({item[1] for item in hits}))
            hard.append(f"conflicting label for the same alert body ({names})")
        learn_hits = [item for item in hits if item[0] in learn]
        hold_hits = [item for item in hits if item[0] == "heldout"]
        if learn_hits and hold_hits:
            exact += 1
            overlap_sha.append(digest)
            hard.append(f"content overlap {learn_hits[0][1]} ~ {hold_hits[0][1]}")
        elif len(hits) > 1 and not hold_hits:
            warnings.append(f"duplicate content in {hits[0][0]} ({', '.join(item[1] for item in hits)})")

    learn_keys: dict[str, str] = {}
    for group in ("train", "val"):
        for rid, row, _digest in prepared.get(group, []):
            for key in _event_keys(row):
                learn_keys.setdefault(key, rid)
    for rid, row, _digest in prepared.get("heldout", []):
        for key in _event_keys(row):
            if key in learn_keys:
                hard.append(f"event key overlap {learn_keys[key]} ~ {rid}")

    left, right = [], []
    for group in ("train", "val"):
        for rid, row, _digest in prepared.get(group, []):
            left.extend((rid, body) for body in _commands(row))
    for rid, row, _digest in prepared.get("heldout", []):
        right.extend((rid, body) for body in _commands(row))
    pairs = _near_pairs(left, right)
    for lid, rid in pairs:
        hard.append(f"near-dup {lid} ~ {rid}")

    return {
        "ok": not hard,
        "hard": hard,
        "warnings": warnings,
        "stats": {
            "rows": stats_rows,
            "labels": stats_labels,
            "benign_share": benign_share,
            "injection_share": injection_share,
            "exact_overlap": exact,
            "overlap_sha256": overlap_sha,
            "near_dup_pairs": len(pairs),
            "secrets": secrets,
            "pii": pii,
        },
    }


def _load_jsonl(path: str) -> list[dict]:
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline leakage and data-quality audit")
    ap.add_argument("--train", required=True)
    ap.add_argument("--val")
    ap.add_argument("--heldout", action="append", default=[])
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    groups: dict[str, list[dict]] = {"train": _load_jsonl(args.train), "heldout": []}
    if args.val:
        groups["val"] = _load_jsonl(args.val)
    for path in args.heldout:
        groups["heldout"].extend(_load_jsonl(path))
    report = audit(groups)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(f"audit: {len(report['hard'])} hard finding(s), {len(report['warnings'])} warning(s)", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
