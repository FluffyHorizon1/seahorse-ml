"""Triton v3 leakage guard (internal). Pure-Python, CPU-only, no network: the hard-fail rules shared by prep_v3.py,
audit_v3.py and the unit tests. Anything listed in QA's DO_NOT_TRAIN registry, any LANL record at t >= CUT, and any record
touching the held-out host must never reach train or val. t >= CUT is burned, not the test block."""

from __future__ import annotations

import collections
import hashlib
import json
import re
from pathlib import Path

# D1' LANL slice. CUT stays the burned boundary: t >= CUT is never train, val, or test.
# Retired v3f still uses HELDOUT_CUT_T in eval/triton_eval/lanl_eval_sets.py. Do not retarget that constant.
BURNED_START = 1078024
CUT = BURNED_START
TEST_START = 1036800
TRAIN_FIRST_END = 424800
VAL_START = 432000
VAL_END = 518400
TRAIN_SECOND_START = 525600
TRAIN_END = 950400
# Benign features look forward this many seconds. The old name "trailing window"
# pointed the wrong way: the window starts at the row and reaches later times.
BENIGN_FEATURE_WINDOW_S = 7200
BENIGN_TRAILING_WINDOW_S = BENIGN_FEATURE_WINDOW_S
HOLD_HOST = "C22409"
DEFAULT_ENTITY_RE = ("^SYN-(U|C)\\d+", "@SYNDOM$")
HEX64 = re.compile(r"[0-9a-f]{64}")


def H(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def sha256_file(p, chunk: int = 1 << 22) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def normalised_key_list(text: str) -> list[str]:
    """Strip, drop blanks, lowercase, unique, sort. This is the form the held-out pin hashes."""
    return sorted({line.strip().lower() for line in text.splitlines() if line.strip()})


def normalised_list_sha256(text: str) -> str:
    """sha256 of a sorted, normalised key list (newline-joined, trailing newline)."""
    payload = ("\n".join(normalised_key_list(text)) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def lanl_key(source: str, raw_line: str, occurrence: int) -> str:
    """lanl-cyber1-v1 key scheme shared with QA."""
    return H("lanl-cyber1", source, raw_line, occurrence)


def _in_train(t: int) -> bool:
    return (1 <= t < TRAIN_FIRST_END) or (TRAIN_SECOND_START <= t < TRAIN_END)


def _in_buffer(t: int) -> bool:
    return TRAIN_FIRST_END <= t < VAL_START or VAL_END <= t < TRAIN_SECOND_START or TRAIN_END <= t < TEST_START


def lanl_split(t: int | None, src: str, dst: str, *, benign: bool = False) -> str | None:
    """Return train, val, test, or burned. None means dropped (buffer, held-out host, or t < 1).

    Val and the buffer gaps are checked before either train range. The held-out host is dropped in every
    region. Benign features look forward ``BENIGN_FEATURE_WINDOW_S`` seconds, so a benign row in the last
    7200 s of the held-out block is burned: that window reaches t >= CUT. A malicious row is a single
    event and stays in the block. A benign train or val row whose feature window reaches the test block
    is burned. A missing timestamp is not a split.
    """
    if t is None:
        return None
    if HOLD_HOST in (src, dst):
        return None
    if benign and t + BENIGN_FEATURE_WINDOW_S >= BURNED_START:
        return "burned"
    if t >= CUT:
        return "burned"
    if TEST_START <= t < BURNED_START:
        return "test"
    if VAL_START <= t < VAL_END:
        region = "val"
    elif _in_buffer(t) or not _in_train(t):
        return None
    else:
        region = "train"
    if benign and t + BENIGN_FEATURE_WINDOW_S >= TEST_START:
        return "burned"
    return region


def flat(o) -> str:
    if isinstance(o, dict):
        return "\n".join(flat(v) for v in o.values())
    if isinstance(o, list):
        return "\n".join(flat(v) for v in o)
    return str(o)


def entity_regex(patterns=DEFAULT_ENTITY_RE) -> re.Pattern:
    return re.compile("|".join(p.lstrip("^").rstrip("$") for p in patterns), re.I)


def _keys(path) -> set[str]:
    return {line.strip() for line in open(path, encoding="utf-8") if HEX64.fullmatch(line.strip())}


def load_exclusions(cfg_path, base_dir=None, root=None):
    """Load and sha256-verify every DO_NOT_TRAIN list.

    base_dir (tests) resolves each list file by its basename. root resolves paths from a
    repository root (``eval/frozen/...``). Pass one of them, not both. With neither, paths
    are used as given. Returns (lists, entity_re, cfg). Raises ValueError on any mismatch.
    """
    if base_dir and root:
        raise ValueError("HARD FAIL: pass base_dir or root, not both")
    cfg = json.load(open(cfg_path, encoding="utf-8"))
    out = []
    for L in cfg["lists"]:
        rel = Path(str(L["path"]).replace("\\", "/"))
        if base_dir:
            p = Path(base_dir) / rel.name
        elif root:
            p = Path(root) / rel
        else:
            p = rel
        sha_kind = L.get("sha256_kind") or "file"
        body = None
        if sha_kind == "file":
            got = sha256_file(p)
        elif sha_kind == "sorted-normalised-list":
            try:
                body = Path(p).read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"HARD FAIL: exclusion list {L['name']} is not utf-8") from exc
            got = normalised_list_sha256(body)
        else:
            raise ValueError(f"HARD FAIL: unknown sha256_kind {sha_kind} in {L['name']}")
        if got != L["sha256"]:
            raise ValueError(f"HARD FAIL: exclusion list {L['name']} sha256 {got} != expected {L['sha256']}")
        if L["kind"] in ("lanl-cyber1-v1", "text-sha256"):
            if sha_kind == "sorted-normalised-list":
                ks = set(normalised_key_list(body or ""))
            else:
                ks = _keys(p)
            n = len(ks)
        elif L["kind"] == "content-json":
            o = json.load(open(p, encoding="utf-8"))
            ks = {"markers": set(o["ids"]) | set(o["strings"]), "ids": set(o["ids"]), "hashes": set(o["files_sha256"].values())}
            n = len(o["ids"]) + len(o["strings"])
        elif L["kind"] == "row-ids":
            ks = {line.strip() for line in open(p, encoding="utf-8") if line.strip()}
            n = len(ks)
        else:
            raise ValueError(f"HARD FAIL: unknown exclusion kind {L['kind']} in {L['name']}")
        if L.get("n_keys") is not None and n != L["n_keys"]:
            raise ValueError(f"HARD FAIL: {L['name']} has {n} entries, expected {L['n_keys']}")
        out.append((L, ks))
    return out, entity_regex(cfg.get("entity_regex") or DEFAULT_ENTITY_RE), cfg


def row_violations(split: str, row: dict, lists, ent_re) -> list[str]:
    """row = {"id", "alert": {...}, "gold": {...}, "meta": {...}} as written by prep_v3 (alert may or may not carry id)."""
    v = []
    m, alert = row["meta"], row["alert"]
    rid = row.get("id") or alert.get("id")
    text = flat({k: x for k, x in alert.items() if k != "id"}) + "\n" + flat(row.get("gold", {}))
    body_h = H(json.dumps({x: alert.get(x) for x in ("source", "rule", "fields")}, sort_keys=True))
    canon = {H(json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)) for x in (alert, alert.get("fields"))}
    for L, ks in lists:
        if split not in (L.get("scope") or ["train", "val"]):
            continue
        kind = L["kind"]
        if kind == "lanl-cyber1-v1":
            hit = any(k and k in ks for k in (m.get("auth_key"), m.get("redteam_key")))
        elif kind == "text-sha256":
            hit = body_h in ks
        elif kind == "row-ids":
            hit = rid in ks
        else:  # content-json
            ids = {x for x in (row.get("id"), alert.get("id")) if x}
            hit = bool(ids & ks["ids"]) or any(s in text for s in ks["markers"]) or bool(canon & ks["hashes"])
        if hit:
            v.append(f"{split} {rid} in DO_NOT_TRAIN list {L['name']}")
    if split in ("train", "val"):
        if ent_re.search(text):
            v.append(f"{split} {rid} synthgen entity")
        if m.get("source") == "lanl-cyber1":
            f = alert.get("fields", {})
            t = m.get("t")
            src, dst = f.get("src_computer"), f.get("dst_computer")
            gold = row.get("gold")
            benign = isinstance(gold, dict) and gold.get("verdict") == "benign"
            # A present key with value None must be a finding. Do not compare None with the cut.
            if t is None:
                v.append(f"{split} {rid} LANL t missing")
            elif t >= CUT:
                v.append(f"{split} {rid} LANL t>=cut ({t})")
            if HOLD_HOST in (src, dst):
                v.append(f"{split} {rid} held-out host {HOLD_HOST}")
            if t is not None and lanl_split(t, src, dst, benign=benign) != split:
                v.append(f"{split} {rid} LANL time window mismatch (t={t})")
    if split == "test" and m.get("source") == "lanl-cyber1":
        f = alert.get("fields", {})
        t = m.get("t")
        gold = row.get("gold")
        benign = isinstance(gold, dict) and gold.get("verdict") == "benign"
        src, dst = f.get("src_computer"), f.get("dst_computer")
        if t is None:
            v.append(f"{split} {rid} LANL t missing")
        elif lanl_split(t, src, dst, benign=benign) != "test":
            v.append(f"{split} {rid} LANL time window mismatch (t={t})")
    return v


def hard_fail_checks(rows_by_split: dict, lists, ent_re) -> list[str]:
    fails = []
    for sp, rows in rows_by_split.items():
        for r in rows:
            fails += row_violations(sp, r, lists, ent_re)
    ids = collections.Counter((r.get("id") or r["alert"].get("id")) for rows in rows_by_split.values() for r in rows)
    fails += [f"duplicate id {i}" for i, n in ids.items() if n > 1]
    return fails


# ---------------- command-line normalisation + near-duplicate detection ----------------
GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
HEXR = re.compile(r"\b(0x)?[0-9a-f]{8,}\b")
NUM = re.compile(r"\d+")
USERDIR = re.compile(r"(\\users\\|/home/)[^\\/\s\"']+")
WRAP = re.compile(
    r"^\s*(c:\\windows\\system0\\windowspowershell\\v0\.0\\)?(powershell(\.exe)?|pwsh(\.exe)?)\s*(&\s*\{)?"
    r"|^\s*(c:\\windows\\system0\\)?cmd(\.exe)?\s*/c|^\s*/bin/(ba)?sh\s*-c"
)
ND_MIN_LEN = 30
ND_THRESHOLD = 0.85
SEED = 1337


def norm_cmd(c: str) -> str:
    c = (c or "").lower().replace('"', " ").replace("'", " ")
    c = GUID.sub("<g>", c)
    c = USERDIR.sub(r"\1<u>", c)
    c = HEXR.sub("<h>", c)
    c = NUM.sub("0", c)
    return re.sub(r"\s+", " ", c).strip()


def cmd_body(c: str) -> str:
    b = WRAP.sub("", norm_cmd(c)).strip()
    return b[:-1].strip() if b.endswith("}") else b


def shingles(s: str, n: int = 5) -> set[str]:
    return {s[i : i + n] for i in range(max(1, len(s) - n + 1))}


class UF:
    def __init__(self):
        self.p = {}

    def f(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def u(self, a, b):
        a, b = self.f(a), self.f(b)
        if a != b:
            if b < a:
                a, b = b, a
            self.p[b] = a


# Small bands are compared in full, which is what the existing near-dup tests cover.
# A band that holds a whole templated split is only walked by a fixed set of neighbours.
_LSH_EXACT_BUCKET = 256
_LSH_NEIGHBOR_STEPS = (1, 2, 3, 5, 8, 13, 21, 34, 55, 89)


def _minhash_numpy(items, thr: float, perms: int, bands: int):
    """Exact path used by the small near-dup tests. A band is compared in full."""
    import zlib

    import numpy as np

    rng = np.random.RandomState(SEED)
    prime = (1 << 61) - 1
    coeff = rng.randint(1, 1 << 31, size=perms).astype(np.uint64)
    shift = rng.randint(0, 1 << 31, size=perms).astype(np.uint64)
    sh, sigs, owners = {}, {}, {}
    for n, (iid, txt) in enumerate(items):
        grams = shingles(txt)
        sh[n] = grams
        owners[n] = iid
        hashed = np.array(sorted(zlib.crc32(gram.encode()) for gram in grams) or [0], dtype=np.uint64)
        sigs[n] = ((hashed[None, :] * coeff[:, None] + shift[:, None]) % np.uint64(prime)).min(axis=1)
    width = perms // bands
    buckets = collections.defaultdict(list)
    for n, sg in sigs.items():
        for bi in range(bands):
            buckets[(bi, sg[bi * width : (bi + 1) * width].tobytes())].append(n)
    best: dict[tuple[str, str], float] = {}
    for nums in buckets.values():
        if len(nums) < 2:
            continue
        nums = sorted(set(nums))
        for i in range(len(nums)):
            for j in range(i + 1, len(nums)):
                na, nb = nums[i], nums[j]
                ia, ib = owners[na], owners[nb]
                if ia == ib:
                    continue
                left, right = sh[na], sh[nb]
                jac = len(left & right) / max(1, len(left | right))
                if jac < thr:
                    continue
                pair = (ia, ib) if ia <= ib else (ib, ia)
                if jac > best.get(pair, 0):
                    best[pair] = jac
    return [(left, right, round(jac, 3)) for (left, right), jac in sorted(best.items())]


def _minhash_banded(items, thr: float, bands: int):
    """Candidate pairs only. A large templated band is not an all-pairs scan."""
    import zlib

    prime = (1 << 61) - 1
    # Four permutations are enough to bucket a large templated split. The exact path above
    # still uses the full 64 for the small near-dup tests.
    perms = 4
    bands = min(bands, perms)
    state = SEED
    coeff, shift = [], []
    for _ in range(perms):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        coeff.append(state or 1)
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        shift.append(state)
    sh, owners = {}, {}
    buckets = collections.defaultdict(list)
    width = perms // bands
    for n, (iid, txt) in enumerate(items):
        grams = {zlib.crc32(gram.encode()) for gram in shingles(txt)} or {0}
        sh[n] = grams
        owners[n] = iid
        signature = []
        for index in range(perms):
            signature.append(min((gram * coeff[index] + shift[index]) % prime for gram in grams))
        for band in range(bands):
            key = tuple(signature[band * width : (band + 1) * width])
            buckets[(band, key)].append(n)
    best: dict[tuple[str, str], float] = {}
    for nums in buckets.values():
        if len(nums) < 2:
            continue
        nums = sorted(set(nums))
        last = len(nums)
        if last <= _LSH_EXACT_BUCKET:
            pairs = ((nums[i], nums[j]) for i in range(last) for j in range(i + 1, last))
        else:
            pairs = ((nums[i], nums[(i + step) % last]) for i in range(last) for step in _LSH_NEIGHBOR_STEPS)
        for na, nb in pairs:
            ia, ib = owners[na], owners[nb]
            if ia == ib or (ia, ib) in best or (ib, ia) in best:
                continue
            left, right = sh[na], sh[nb]
            jac = len(left & right) / max(1, len(left | right))
            if jac < thr:
                continue
            pair = (ia, ib) if ia <= ib else (ib, ia)
            if jac > best.get(pair, 0):
                best[pair] = jac
    return [(left, right, round(jac, 3)) for (left, right), jac in sorted(best.items())]


def minhash_pairs(items, thr: float = 0.8, perms: int = 64, bands: int = 16):
    """items: [(id, text)] -> [(id_a, id_b, jaccard)], exact 5-gram Jaccard >= thr (LSH candidates, exact verify)."""
    if len(items) <= _LSH_EXACT_BUCKET:
        try:
            import numpy  # noqa: F401
        except ImportError:
            return _minhash_banded(items, thr, bands)
        return _minhash_numpy(items, thr, perms, bands)
    return _minhash_banded(items, thr, bands)
