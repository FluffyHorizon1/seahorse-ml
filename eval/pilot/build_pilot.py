"""PILOT bundle builder (baseline-only, NOT reusable for the fine-tune comparison).

- positives: all 749 redteam.txt events (rendered from redteam fields; partial auth prefix does not reach t>=150885)
- negatives: seeded reservoir sample (same size) of LogOn auth lines from a snapshot of the partial auth.txt.gz prefix,
  excluding any line matching a red-team (time,user,src,dst) key.
- Both classes are rendered with the SAME reduced field set {time, src_user, src_computer, dst_computer} so the
  model can't tell classes apart from missing fields.
- Requests are fully rendered with seahorse-ml build_messages (system prompt), triage-v1 schema, k=8 ATT&CK candidates.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import random
import sys
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from triton_eval.lanl import KEY_SCHEME, LICENCE, event_key, parse_line, raw_line_hash
from triton_eval.util import canonical_json, sha256_file, sha256_text

from triton_triage.attack import AttackIndex
from triton_triage.schema import load_schema, load_system_prompt
from triton_triage.triage import build_messages, retrieval_query

SEED = 20261129
MODEL = sys.argv[1] if len(sys.argv) > 1 else "seahorse-triage:v0"
SNAP = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("/tmp/auth_prefix_snapshot.gz")
OUT = ROOT / "pilot" / "bundle"
OUT.mkdir(parents=True, exist_ok=True)
RT = ROOT / "data/lanl/redteam.txt.gz"
FIELDS = ["time", "src_user", "src_computer", "dst_computer"]
WEAK = {"malicious": ["T1078", "T1021"]}


def gunzip_tolerant(path):
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    buf = b""
    with open(path, "rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            buf += d.decompress(c)
            *lines, buf = buf.split(b"\n")
            for l in lines:
                yield l.decode("utf-8", "replace").rstrip("\r")
    # drop trailing partial line (truncated stream)


# red team
rt_rows, seen = [], Counter()
with gzip.open(RT, "rt", encoding="utf-8", newline="") as f:
    for raw in f:
        raw = raw.rstrip("\r\n")
        if not raw:
            continue
        r = parse_line("redteam", raw)
        occ = seen[raw]
        seen[raw] += 1
        rt_rows.append((raw, occ, r))
rt_keys = {(int(r["time"]), r["user"], r["src_computer"], r["dst_computer"]) for _, _, r in rt_rows}
N = len(rt_rows)

# benign reservoir sample
rng = random.Random(SEED)
res, n_seen, n_lines, excluded, tmax, tmin = [], 0, 0, 0, None, None
cur_t, occs = None, {}
for raw in gunzip_tolerant(SNAP):
    if not raw:
        continue
    r = parse_line("auth", raw)
    if r is None:
        continue
    n_lines += 1
    t = int(r["time"])
    tmin = t if tmin is None else tmin
    tmax = t
    if t != cur_t:
        cur_t, occs = t, {}
    occ = occs.get(raw, 0)
    occs[raw] = occ + 1
    if r["auth_orientation"] != "LogOn":
        continue
    if (t, r["src_user"], r["src_computer"], r["dst_computer"]) in rt_keys:
        excluded += 1
        continue
    n_seen += 1
    item = (raw, occ, r)
    if len(res) < N:
        res.append(item)
    else:
        j = rng.randrange(n_seen)
        if j < N:
            res[j] = item

records = []
for label, src, rows in (("malicious", "redteam", rt_rows), ("benign", "auth", res)):
    for raw, occ, r in rows:
        ev = {
            "time": int(r["time"]),
            "src_user": r.get("src_user", r.get("user")),
            "src_computer": r["src_computer"],
            "dst_computer": r["dst_computer"],
        }
        k = event_key(src, raw, occ)
        records.append(
            {
                "event_key": k,
                "source_file": src,
                "raw_line": raw,
                "raw_line_sha256": raw_line_hash(src, raw),
                "time": ev["time"],
                "label": label,
                "weak_techniques": WEAK.get(label),
                "event": ev,
                "alert": {"id": k[:16], "source": "lanl-cyber1", "rule": "Windows authentication event", "fields": ev},
            }
        )
records.sort(key=lambda r: (r["time"], r["event_key"]))
# seeded stratified stage assignment
srng = random.Random(SEED + 1)
for lab in ("malicious", "benign"):
    idx = [i for i, r in enumerate(records) if r["label"] == lab]
    srng.shuffle(idx)
    for rank, i in enumerate(idx):
        records[i]["stage"] = "smoke" if rank < 5 else "stage1" if rank < 150 else "remainder"
assert len({r["alert"]["id"] for r in records}) == len(records)

idx = AttackIndex.from_json(ROOT / "pilot/attack_index.json")
schema = load_schema()
order = {"smoke": 0, "stage1": 1, "remainder": 2}
reqs = []
for r in sorted(
    records, key=lambda r: (order[r["stage"]], unit := hashlib.sha256((str(SEED) + r["event_key"]).encode()).hexdigest())
):
    cands = idx.candidates_block(retrieval_query(r["alert"]), 8)
    body = {
        "model": MODEL,
        "messages": build_messages(r["alert"], cands, True),
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 700},
        "format": schema,
        "think": False,
    }
    reqs.append({"alert_id": r["alert"]["id"], "stage": r["stage"], "body": body})

(OUT / "eval.jsonl").write_text("".join(canonical_json(r) + "\n" for r in records), encoding="utf-8")
(OUT / "requests.jsonl").write_text("".join(json.dumps(q, ensure_ascii=False) + "\n" for q in reqs), encoding="utf-8")
manifest = {
    "label": "pilot, baseline-only, NOT reusable for the fine-tune comparison",
    "status": "not-final",
    "notes": [
        "all 749 red-team events are leak-prone for the fine-tune (516 in train; all red-team hosts/users in train)",
        f"benign auth sample has max time {tmax} <= 121129, i.e. inside the fine-tune training range",
        "prompt-based baseline only; train overlap irrelevant for the base model but set is unusable for the fine-tune",
        "partial auth prefix does not reach red-team times (min 150885): red-team alerts rendered from redteam fields; "
        "benign rendered with the same reduced field set {time, src_user, src_computer, dst_computer}",
        "input format is a pilot rendering, NOT the training input_format (triton_lanl_auth_features_v1)",
        "benign = LogOn auth lines only; time ranges of classes do not overlap (benign t<=%d, red team t>=150885)" % tmax,
    ],
    "seed": SEED,
    "stage_seed": SEED + 1,
    "key_scheme": KEY_SCHEME,
    "licence": LICENCE,
    "model": MODEL,
    "attack_candidates_k": 8,
    "attack_index_sha256": sha256_file(ROOT / "pilot/attack_index.json"),
    "system_prompt_sha256": sha256_text(load_system_prompt()),
    "schema_sha256": sha256_text(canonical_json(schema)),
    "seahorse_ml": "origin/main @5e8a227 (/tmp/seahorse-ml)",
    "sources": {
        "redteam": {"file": "redteam.txt.gz", "sha256": sha256_file(RT), "rows": N},
        "auth_prefix": {
            "file": "auth.txt.gz (partial download snapshot)",
            "byte_range": [0, SNAP.stat().st_size],
            "sha256_of_prefix": sha256_file(SNAP),
            "complete_lines_read": n_lines,
            "time_range": [tmin, tmax],
            "max_auth_time_used": tmax,
            "logon_candidates": n_seen,
            "excluded_redteam_matches": excluded,
            "full_file_expected_sha256": "9c6b0cc261b0edd19324f6fd1839743224938a7f644ed202ca70bd70a89bf672",
        },
    },
    "counts": dict(Counter(r["label"] for r in records)),
    "stages": {s: dict(Counter(r["label"] for r in records if r["stage"] == s)) for s in order},
    "eval_sha256": sha256_file(OUT / "eval.jsonl"),
    "requests_sha256": sha256_file(OUT / "requests.jsonl"),
}
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
print(json.dumps({k: manifest[k] for k in ("counts", "stages")}), manifest["sources"]["auth_prefix"])
