"""Builders for the three LANL eval sets (A1 phase 2). All honour the t>=1078024 held-out cut.

- v3 heldout key list + definition  -> heldout/   (buildable now from redteam.txt.gz)
- secondary set (233 non-train redteam events, entity_leaky)  -> needs auth join (complete when auth.txt.gz ready)
- primary gold set (synthgen malicious + later-window benign)  -> benign needs auth t>=1078024

Records follow the triton_lanl_auth_features_v1 renderer contract: each carries `features` (the 4 baseline features),
`label`, gold fields, and an event_key under the lanl-cyber1-v1 scheme.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .lanl import iter_rows, raw_line_hash, redteam_match_key
from .lanl_features import FeatureBaseline, auth_available_through
from .util import sha256_file, sha256_text, write_json

HELDOUT_CUT_T = 1_078_024
HELDOUT_SOURCE_HOST = "C22409"
REDTEAM_LABEL = {"verdict": "malicious", "severity": "high", "confidence": 0.7, "techniques": ["T1078", "T1021"]}


# ---------------- v3 heldout definition + key list (no auth needed) ----------------


def build_v3_heldout(
    redteam_path: str | Path,
    train_redteam_keys: set[str],
    out_dir: str | Path,
    cut_t: int = HELDOUT_CUT_T,
    held_host: str = HELDOUT_SOURCE_HOST,
    triton_dir: str | Path | None = None,
) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = list(iter_rows(redteam_path, "redteam"))
    pre = [r for r in rows if r.time < cut_t]
    pre_users = {r.fields["user"] for r in pre}
    pre_dsts = {r.fields["dst_computer"] for r in pre}

    post = [r for r in rows if r.time >= cut_t]
    host_all = [r for r in rows if r.fields["src_computer"] == held_host]
    selected = {r.key: r for r in post}
    for r in host_all:  # held-out source host entirely, including its pre-cut events
        selected[r.key] = r
    keys = sorted(selected)
    (out / "v3_test_redteam_keys.txt").write_text("".join(k + "\n" for k in keys), encoding="utf-8")

    def subset(pred):
        return sorted(r.key for r in post if pred(r))

    subsets = {
        "unseen_user": subset(lambda r: r.fields["user"] not in pre_users),
        "unseen_user_and_dst": subset(lambda r: r.fields["user"] not in pre_users and r.fields["dst_computer"] not in pre_dsts),
        "unseen_source_host": sorted(r.key for r in host_all),
    }
    defn = {
        "name": "lanl_v3_heldout",
        "dataset": "lanl-cyber1",
        "key_scheme": "lanl-cyber1-v1",
        "entity_leaky": False,
        "real_lanl_positives": True,
        "description": "Real LANL red-team positives held out of v3 training: all auth at t>=cut, plus the fully "
        "held-out source host. Second headline once v3 is trained.",
        "time_cut_t": cut_t,
        "held_out_source_host": held_host,
        "redteam_sha256": sha256_file(redteam_path),
        "counts": {
            "post_cut": len(post),
            "held_host_total": len(host_all),
            "held_host_pre_cut": sum(1 for r in host_all if r.time < cut_t),
            "total_keys": len(keys),
        },
        "subset_counts": {k: len(v) for k, v in subsets.items()},
        "subsets": subsets,
        "keys_file": "v3_test_redteam_keys.txt",
        "keys_sha256": sha256_text("".join(k + "\n" for k in keys)),
        "benign_source": (
            f"MUST come from t>={cut_t} (benign features use a trailing window); built when auth.txt.gz reaches that t"
        ),
        "train_overlap_vs_v2_keys": sorted(set(keys) & set(train_redteam_keys)),
        "train_overlap_note": "overlap is against the v2 516-key superset; v3 holds out host C22409 entirely and all "
        "t>=cut, so these resolve once v3 is trained. Lock requires Tech Lead's v3 train/val keys.",
        "status": "keys_ready; auth joins + benign pending auth.txt.gz; val boundaries pending from Tech Lead",
    }
    if triton_dir is not None:
        from .v2_overlap import check_benign_overlap, key_file_hashes

        defn["v2_key_file_hashes"] = key_file_hashes(triton_dir)
        # the heldout positives are red-team keys: assert none landed in a v2 BENIGN key file (they must not)
        defn["v2_benign_overlap"] = check_benign_overlap(
            {"v3_heldout_positives": set(keys)}, triton_dir, also_check=("v2_benign_train", "v2_benign_val", "v2_benign_test")
        )
    write_json(out / "v3_heldout_definition.json", defn)
    return defn


# ---------------- join redteam keys to their auth lines (needs auth) ----------------


def join_redteam_auth(
    auth_path: str | Path, redteam_path: str | Path, want_keys: set[str], baseline: FeatureBaseline
) -> dict[str, Any]:
    """Find the auth lines for the wanted redteam events and render feature records. Needs auth.txt.gz complete enough
    to cover the latest wanted event time. Returns {ready, records, missing}."""
    rt = {}
    for r in iter_rows(redteam_path, "redteam"):
        if r.key in want_keys:
            rt[redteam_match_key(r.fields["time"], r.fields["user"], r.fields["src_computer"], r.fields["dst_computer"])] = r.key
    max_t = max((k[0] for k in rt), default=0)
    probe = auth_available_through(auth_path, baseline.baseline_lines)
    if probe["last_t"] < max_t:  # auth still downloading and hasn't reached the latest needed event
        return {
            "ready": False,
            "reason": f"auth reaches t={probe['last_t']}, need t>={max_t}",
            "records": [],
            "n_wanted": len(want_keys),
            "auth_last_t": probe["last_t"],
        }
    records: list[dict[str, Any]] = []
    found: set[str] = set()
    for row in iter_rows(auth_path, "auth"):
        f = row.fields
        if f.get("auth_orientation") != "LogOn":
            pass
        k = (f["time"], f["src_user"], f["src_computer"], f["dst_computer"])
        key = rt.get(k)
        if key and key not in found:
            found.add(key)
            feats = baseline.feats(f["src_user"], f["src_computer"], f["dst_computer"])
            records.append(
                {
                    "event_key": key,
                    "raw_line": row.raw,
                    "raw_line_sha256": raw_line_hash("auth", row.raw),
                    "time": f["time"],
                    "label": REDTEAM_LABEL["verdict"],
                    "severity": REDTEAM_LABEL["severity"],
                    "confidence": REDTEAM_LABEL["confidence"],
                    "gold_techniques": list(REDTEAM_LABEL["techniques"]),
                    "features": feats,
                    "synthetic": False,
                }
            )
        if len(found) == len(rt):
            break
    return {
        "ready": True,
        "records": sorted(records, key=lambda r: (r["time"], r["event_key"])),
        "missing": sorted(set(rt.values()) - found),
        "n_wanted": len(want_keys),
    }


# ---------------- primary benign from the later window (needs auth t>=cut) ----------------


def build_primary_benign(
    auth_path: str | Path,
    baseline: FeatureBaseline,
    n_benign: int,
    seed: int,
    cut_t: int = HELDOUT_CUT_T,
    exclude_entities: set[str] | None = None,
    train_tuples: set[tuple] | None = None,
) -> dict[str, Any]:
    """Seeded benign sample from auth t>=cut: logon_type=Network, Success, src!=dst, non-machine user, mirroring
    prep_new.build_lanl's benign filter. Prefers hosts/users not in the train tuples. Needs auth decompressed to >=cut."""
    from .util import unit_hash

    exclude_entities = exclude_entities or set()
    train_tuples = train_tuples or set()
    probe = auth_available_through(auth_path, baseline.baseline_lines)
    if probe["last_t"] < cut_t:
        return {
            "ready": False,
            "reason": f"auth reaches t={probe['last_t']}, need t>={cut_t}",
            "records": [],
            "auth_last_t": probe["last_t"],
        }
    pool: list = []
    for row in iter_rows(auth_path, "auth", t_start=cut_t):
        f = row.fields
        su, sc, dc = f["src_user"], f["src_computer"], f["dst_computer"]
        if f["logon_type"] != "Network" or f["outcome"] != "Success" or sc == dc:
            continue
        if su.startswith("C") and "$" in su:
            continue
        if su in exclude_entities or sc in exclude_entities:
            continue
        novelty = 0 if (su, sc, dc) in train_tuples else 1
        pool.append((unit_hash("gold-benign", seed, row.key), -novelty, row.key, row.raw, f["time"], su, sc, dc))
    pool.sort()
    records = []
    for _, _, key, raw, t, su, sc, dc in pool[:n_benign]:
        records.append(
            {
                "event_key": key,
                "raw_line": raw,
                "raw_line_sha256": raw_line_hash("auth", raw),
                "time": t,
                "label": "benign",
                "severity": "low",
                "confidence": 0.65,
                "gold_techniques": [],
                "features": baseline.feats(su, sc, dc),
                "synthetic": False,
            }
        )
    return {
        "ready": True,
        "records": sorted(records, key=lambda r: (r["time"], r["event_key"])),
        "n_available": len(pool),
        "n_kept": len(records),
    }
