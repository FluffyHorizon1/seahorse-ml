"""Minimal leakage audit for Triton v3 rows.

`prep_v3.py` (issue #23) should import `audit` from here. Pass `--exclusions` so
`v3_guard.load_exclusions` and `hard_fail_checks` run. Without that, `do_not_train_checked`
is false and `ok` is false. The only licence register is `docs/audits/dataset_sources.json`.

The JSON report is pass/fail, counts, and hashes. A finding names a row id and a kind. It
does not include alert text or secret values. No network and no model API.

  python finetune/v3/audit_leakage.py --train train.jsonl --heldout heldout.jsonl --out report.json
"""

from __future__ import annotations

import argparse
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
CARD = re.compile(r"(?<![0-9A-Fa-f])(?:\d[ -]?){12,18}\d(?![0-9A-Fa-f])")
_HEX = frozenset("0123456789abcdefABCDEF")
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


def alert_body_sha256(alert: dict) -> str:
    """Same digest as v3_guard text-sha256 lists and the frozen public-v1 body list.

    sha256 of the default JSON of source, rule and fields, with keys sorted.
    """
    payload = json.dumps({k: (alert or {}).get(k) for k in ("source", "rule", "fields")}, sort_keys=True)
    return G.H(payload)


def content_hash(row: dict) -> str:
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    return alert_body_sha256(alert)


def _inside_hex_token(text: str, start: int, end: int) -> bool:
    """True when a digit run sits inside a long hex token such as a sha256 event key."""
    i, j = start, end
    while i > 0 and text[i - 1] in _HEX:
        i -= 1
    while j < len(text) and text[j] in _HEX:
        j += 1
    token = text[i:j]
    return len(token) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", token) is not None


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
        if _inside_hex_token(text, match.start(), match.end()):
            continue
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


def _hosts(fields: dict) -> tuple[str, str]:
    return str(fields.get("src_computer") or ""), str(fields.get("dst_computer") or "")


def _row_entity(row: dict) -> tuple[str, str, str]:
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    fields = alert.get("fields") if isinstance(alert.get("fields"), dict) else {}
    user = fields.get("user")
    if not isinstance(user, str) or not user:
        raw = fields.get("src_user")
        user = raw if isinstance(raw, str) else ""
    src = fields.get("src_computer") if isinstance(fields.get("src_computer"), str) else ""
    dst = fields.get("dst_computer") if isinstance(fields.get("dst_computer"), str) else ""
    return user, src, dst


def _shared_entity_counts(prepared: dict[str, list]) -> dict[str, int]:
    """Counts of users and (user, source, destination) tuples shared by train/val and held-out.

    The returned object is three integers. It does not contain names or tuple values.
    """
    learn: list[tuple[str, str, str]] = []
    for group in ("train", "val"):
        for _rid, row, _digest in prepared.get(group, []):
            learn.append(_row_entity(row))
    held = [_row_entity(row) for _rid, row, _digest in prepared.get("heldout", [])]
    learn_users = {user for user, _src, _dst in learn if user}
    held_users = {user for user, _src, _dst in held if user}
    learn_tuples = {item for item in learn if all(item)}
    held_tuples = {item for item in held if all(item)}
    shared_users = learn_users & held_users
    shared_tuples = learn_tuples & held_tuples
    events = 0
    for user, src, dst in learn + held:
        if (user and user in shared_users) or ((user, src, dst) in shared_tuples):
            events += 1
    return {"events": events, "tuples": len(shared_tuples), "users": len(shared_users)}


def _time_findings(group: str, row: dict, rid: str, lanl: bool) -> tuple[list[str], list[str]]:
    """LANL window and held-out host, for every train/val row. Not gated on a source tag."""
    hard, warn = [], []
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    fields = alert.get("fields") if isinstance(alert.get("fields"), dict) else {}
    text = G.flat(row)
    src, dst = _hosts(fields)
    if group in {"train", "val"} and G.HOLD_HOST in text:
        hard.append(f"row {rid}: held-out host {G.HOLD_HOST}")
    raw_t = meta.get("t")
    if raw_t is None and not lanl:
        return hard, warn
    if raw_t is None:
        hard.append(f"row {rid}: LANL row has no t")
        return hard, warn
    try:
        t = int(raw_t)
    except (TypeError, ValueError):
        hard.append(f"row {rid}: LANL t is not an integer")
        return hard, warn
    benign = _verdict(row) == "benign"
    placed = G.lanl_split(t, src, dst, benign=benign)
    if G.HOLD_HOST in (src, dst):
        why = "held-out host"
    elif placed == "burned":
        why = "burned"
    elif placed is None:
        why = "buffer gap"
    else:
        why = f"window {placed}"
    if group in {"train", "val"} and placed != group:
        hard.append(f"row {rid}: LANL placement is {placed} ({why}), not {group}")
    elif group == "heldout" and placed != "test":
        hard.append(f"row {rid}: LANL held-out row is outside the test block ({why})")
    return hard, warn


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


EXACT_PAIR_CAP = 5000
_PROV = ("origin_url", "version", "sha256")


def salient_text(alert: dict) -> str:
    """Normalised source, rule and fields. Near-dup looks at this, not only command lines."""
    body = {k: (alert or {}).get(k) for k in ("source", "rule", "fields")}
    return G.norm_cmd(G.flat(body))


def _long(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(i, t) for i, t in items if len(t) >= G.ND_MIN_LEN]


def _near_pairs(left: list[tuple[str, str]], right: list[tuple[str, str]]) -> list[tuple[str, str]]:
    left, right = _long(left), _long(right)
    if not left or not right:
        return []
    if len(left) * len(right) > EXACT_PAIR_CAP:
        found = G.minhash_pairs(left + right, thr=G.ND_THRESHOLD)
        left_ids = {i for i, _ in left}
        out, seen = [], set()
        for a, b, _jac in found:
            if (a in left_ids) == (b in left_ids):
                continue
            if a not in left_ids:
                a, b = b, a
            if (a, b) not in seen:
                seen.add((a, b))
                out.append((a, b))
        return out
    right_sh = [(rid, body, G.shingles(body)) for rid, body in right]
    pairs, seen = [], set()
    for lid, lbody in left:
        lsh = G.shingles(lbody)
        for rid, rbody, rsh in right_sh:
            if (lid, rid) in seen:
                continue
            union = lsh | rsh
            jac = 1.0 if lbody == rbody else len(lsh & rsh) / len(union)
            if jac >= G.ND_THRESHOLD:
                seen.add((lid, rid))
                pairs.append((lid, rid))
    return pairs


def _within_pairs(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    items = _long(items)
    found = []
    shingles = [(i, t, G.shingles(t)) for i, t in items]
    seen: set[tuple[str, str]] = set()
    for n, (lid, lbody, lsh) in enumerate(shingles):
        for rid, rbody, rsh in shingles[n + 1 :]:
            if lid == rid:
                continue
            pair = tuple(sorted((lid, rid)))
            if pair in seen:
                continue
            union = lsh | rsh
            jac = 1.0 if lbody == rbody else len(lsh & rsh) / len(union)
            if jac >= G.ND_THRESHOLD:
                seen.add(pair)
                found.append((lid, rid))
    return found


def load_register(path: str | Path) -> dict:
    """Load the licence register. The source of truth is docs/audits/dataset_sources.json."""
    file = Path(path)
    text = file.read_text(encoding="utf-8")
    if file.suffix == ".json":
        return json.loads(text)
    match = re.search(r"```json\s*\n(\{.*?\n\})\n```", text, re.S)
    if not match:
        raise ValueError(f"HARD FAIL: {file} has no ```json register block")
    return json.loads(match.group(1))


def register_errors(reg: dict) -> list[str]:
    sources = reg.get("sources") if isinstance(reg, dict) else None
    if not isinstance(sources, list) or not sources:
        return ["licence register has no sources"]
    bad = []
    for src in sources:
        if not isinstance(src, dict):
            bad.append("licence register source is not an object")
            continue
        sid = str(src.get("id") or "?")
        for key in ("id", "fine_tune", *_PROV):
            if not str(src.get(key) or "").strip():
                bad.append(f"licence record {sid} missing {key}")
        sha = str(src.get("sha256") or "")
        if sha and not (G.HEX64.fullmatch(sha) or sha.startswith("n/a:")):
            bad.append(f"licence record {sid} sha256 must be 64 hex or n/a: reason")
        url = str(src.get("origin_url") or "")
        if url and not url.startswith(("https://", "http://")):
            bad.append(f"licence record {sid} origin_url is not a URL")
        tune, verdict = src.get("fine_tune"), src.get("verdict")
        if tune not in {"allow", "deny", "review"}:
            bad.append(f"licence record {sid} fine_tune must be allow, deny, or review")
        if verdict == "exclude" and tune != "deny":
            bad.append(f"licence record {sid} verdict exclude requires fine_tune deny")
        if verdict == "ok" and tune not in {"allow", "review"}:
            bad.append(f"licence record {sid} verdict ok requires fine_tune allow or review")
        if tune == "allow":
            for key in ("licence", "licence_url", "attribution"):
                if not str(src.get(key) or "").strip():
                    bad.append(f"licence record {sid} missing {key}")
            licence_url = str(src.get("licence_url") or "")
            if licence_url and not licence_url.startswith(("https://", "http://")):
                bad.append(f"licence record {sid} licence_url is not a URL")
    return bad


def _index_register(reg: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for src in reg.get("sources") or []:
        if not isinstance(src, dict):
            continue
        names = [src.get("id", ""), *list(src.get("aliases") or [])]
        for name in names:
            if name:
                out[str(name).casefold()] = src
    return out


def _dataset_source(row: dict) -> str | None:
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    for key in ("source", "dataset"):
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _sha_file(path: str | Path) -> str:
    return G.sha256_file(path)


def _read_rows(path: str | Path) -> tuple[list[dict], set[str]]:
    """JSONL rows, or a hash-only list (one sha256 per line) like public-v1 body_sha256.txt."""
    lines = [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    if lines and all(G.HEX64.fullmatch(ln) for ln in lines):
        return [], set(lines)
    return [json.loads(ln) for ln in lines], set()


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_register_path() -> Path:
    return _repo_root() / "docs" / "audits" / "dataset_sources.json"


def _shaped(row: dict) -> dict:
    alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    gold = row.get("gold") if isinstance(row.get("gold"), dict) else {}
    return {"id": row.get("id") or alert.get("id"), "alert": alert, "gold": gold, "meta": meta}


def _salient_items(rows: list[tuple[str, dict, str]]) -> list[tuple[str, str]]:
    items = []
    for rid, row, _digest in rows:
        alert = row.get("alert") if isinstance(row.get("alert"), dict) else {}
        items.append((rid, salient_text(alert)))
        items.extend((rid, body) for body in _commands(row))
    return items


def audit(
    groups: dict[str, list[dict]],
    *,
    exclusions=None,
    exclusion_root=None,
    register=None,
    heldout_hashes: set[str] | None = None,
    input_sha256: dict | None = None,
) -> dict:
    """Audit train/val against held-out data.

    ``exclusions`` is a path, or a list of paths, to DO_NOT_TRAIN configs for
    ``v3_guard.load_exclusions``. Without one, ``do_not_train_checked`` is false
    and ``ok`` is false. ``register`` defaults to ``docs/audits/dataset_sources.json``.
    """
    unknown = set(groups) - set(GROUPS)
    if unknown:
        raise ValueError(f"unknown split {sorted(unknown)}")
    hard: list[str] = []
    warnings: list[str] = []
    ent = G.entity_regex()
    excl_lists = None
    excl_sha: list[str] = []
    paths = []
    if exclusions:
        paths = [exclusions] if isinstance(exclusions, (str, Path)) else list(exclusions)
    if not paths:
        hard.append("DO_NOT_TRAIN exclusions were not checked")
    else:
        try:
            merged = []
            for path in paths:
                loaded, ent, _cfg = G.load_exclusions(path, root=exclusion_root)
                merged.extend(loaded)
                excl_sha.append(_sha_file(path))
            excl_lists = merged
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            hard.append(f"DO_NOT_TRAIN exclusion list: {exc}")
    lanl_heldout_loaded = bool(excl_lists) and any(item[0].get("kind") == "lanl-cyber1-v1" for item in excl_lists)
    checked = lanl_heldout_loaded
    if excl_lists is not None and not lanl_heldout_loaded:
        hard.append("LANL held-out key list was not loaded")

    reg = register
    reg_sha = None
    index: dict[str, dict] = {}
    if reg is None:
        reg = default_register_path()
    if isinstance(reg, (str, Path)):
        try:
            reg_sha = _sha_file(reg)
            reg = load_register(reg)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            hard.append(f"licence register: {exc}")
            reg = {"sources": []}
    if isinstance(reg, dict):
        hard.extend(register_errors(reg))
        index = _index_register(reg)
        if reg_sha is None:
            reg_sha = G.H(json.dumps(reg, sort_keys=True))

    held_hashes = set(heldout_hashes or ())
    prepared: dict[str, list[tuple[str, dict, str]]] = {}
    shaped_groups: dict[str, list[dict]] = {}
    stats_rows, stats_labels = {}, {}
    benign_share, injection_share = {}, {}
    secrets = pii = 0
    for group, rows in groups.items():
        prepared[group] = []
        shaped_groups[group] = []
        counts = {name: 0 for name in (*VERDICTS, "missing")}
        injected = 0
        for idx, raw in enumerate(rows):
            row = _shaped(raw)
            shaped_groups[group].append(row)
            rid = _rid(row, idx, group)
            prepared[group].append((rid, row, content_hash(row)))
            verdict = _verdict(row)
            counts[verdict if verdict in VERDICTS else "missing"] += 1
            if _injection(row):
                injected += 1
            label_hard, label_warn = _labels(row, rid)
            hard.extend(label_hard)
            warnings.extend(label_warn)
            token = _dataset_source(row)
            resolved = index.get(token.casefold()) if token else None
            lanl = bool(resolved and str(resolved.get("id")) == "lanl-cyber1")
            if group in {"train", "val"}:
                if not token:
                    hard.append(f"row {rid}: untagged source")
                elif resolved is None:
                    hard.append(f"row {rid}: unlisted source {token}")
                elif resolved.get("fine_tune") != "allow":
                    hard.append(f"row {rid}: denied source {resolved.get('id')}")
                blob = G.flat(row.get("alert")) + "\n" + G.flat(row.get("gold"))
                if ent.search(blob):
                    hard.append(f"row {rid}: synthgen entity in {group}")
            t_hard, t_warn = _time_findings(group, row, rid, lanl)
            hard.extend(t_hard)
            warnings.extend(t_warn)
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

    if not prepared.get("train"):
        hard.append("empty train")
    held_rows = prepared.get("heldout") or []
    if not held_rows and not held_hashes:
        hard.append("empty held-out")

    if excl_lists is not None:

        def _guard_row(row: dict) -> dict:
            meta = dict(row["meta"])
            t = meta.get("t")
            if t is not None and (isinstance(t, bool) or not isinstance(t, int)):
                meta.pop("t", None)
            return {**row, "meta": meta}

        guard_groups = {
            "train": [_guard_row(r) for r in shaped_groups.get("train", [])],
            "val": [_guard_row(r) for r in shaped_groups.get("val", [])],
        }
        if shaped_groups.get("heldout"):
            guard_groups["test"] = shaped_groups["heldout"]
        hard.extend(G.hard_fail_checks(guard_groups, excl_lists, ent))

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
        if digest in held_hashes and learn_hits:
            exact += 1
            overlap_sha.append(digest)
            hard.append(f"content overlap {learn_hits[0][1]} ~ held-out hash")
        elif learn_hits and hold_hits:
            exact += 1
            overlap_sha.append(digest)
            hard.append(f"content overlap {learn_hits[0][1]} ~ {hold_hits[0][1]}")
        elif len(hits) > 1 and not hold_hits and digest not in held_hashes:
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
    for key, rid in learn_keys.items():
        if key in held_hashes:
            hard.append(f"event key overlap {rid} ~ held-out hash")

    learn_items, hold_items = [], []
    for group in ("train", "val"):
        learn_items.extend(_salient_items(prepared.get(group, [])))
    hold_items.extend(_salient_items(prepared.get("heldout", [])))
    pairs = _near_pairs(learn_items, hold_items)
    for lid, rid in pairs:
        hard.append(f"near-dup {lid} ~ {rid}")
    if held_hashes:
        hard.append("near-dup was not run: a held-out input is hash-only")
    for lid, rid in _within_pairs(learn_items):
        warnings.append(f"near-dup within train {lid} ~ {rid}")

    shared = _shared_entity_counts(prepared)
    warnings.append(
        "shared entities: users={users} tuples={tuples} events={events}".format(
            users=shared["users"], tuples=shared["tuples"], events=shared["events"]
        )
    )
    report_hard = list(dict.fromkeys(hard))
    return {
        "ok": not report_hard and checked,
        "do_not_train_checked": checked,
        "hard": report_hard,
        "warnings": warnings,
        "inputs": {"files": input_sha256 or {}, "exclusion_sha256": excl_sha, "register_sha256": reg_sha},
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
            "shared_entities": shared,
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
    ap.add_argument("--exclusions", action="append", default=[], help="DO_NOT_TRAIN config; repeatable")
    ap.add_argument("--root", help="repository root for exclusion list paths")
    ap.add_argument("--register", help="licence register JSON (default: docs/audits/dataset_sources.json)")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    files: dict[str, str] = {"train": _sha_file(args.train)}
    groups: dict[str, list[dict]] = {"train": [], "heldout": []}
    train_rows, _train_hashes = _read_rows(args.train)
    groups["train"] = train_rows
    held_hashes: set[str] = set()
    if args.val:
        files["val"] = _sha_file(args.val)
        val_rows, _val_hashes = _read_rows(args.val)
        groups["val"] = val_rows
    for path in args.heldout:
        files[f"heldout:{path}"] = _sha_file(path)
        rows, hashes = _read_rows(path)
        # A hash-only file contributes no rows. Keep its hashes even when another
        # --heldout file is JSONL, so near-dup cannot pass on the text file alone.
        groups["heldout"].extend(rows)
        held_hashes |= hashes
    report = audit(
        groups,
        exclusions=args.exclusions or None,
        exclusion_root=args.root,
        register=args.register,
        heldout_hashes=held_hashes,
        input_sha256=files,
    )
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    flag = "checked" if report["do_not_train_checked"] else "NOT checked"
    print(
        f"audit: {len(report['hard'])} hard finding(s), {len(report['warnings'])} warning(s); DO_NOT_TRAIN {flag}",
        file=sys.stderr,
    )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
