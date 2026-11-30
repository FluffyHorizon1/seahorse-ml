"""Check that no eval benign key (primary gold, v3 heldout, secondary join) collides with any v2 training key,
and record the v2 key-file SHA-256s in the eval manifest. Leaves a hook for v3 key lists when they land.

v2 files (under `$TRITON_WORK`, passed in as `triton_dir`): a2-v2-benign-keys-{train,val,test}.txt,
a2-v2-train-all-keys.txt, plus the redteam key lists. v3 files arrive in `$TRITON_WORK/v3-keys/` and are
checked when present.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .util import sha256_file

V2_KEY_FILES = {
    "v2_benign_train": "a2-v2-benign-keys-train.txt",
    "v2_benign_val": "a2-v2-benign-keys-val.txt",
    "v2_benign_test": "a2-v2-benign-keys-test.txt",
    "v2_train_all": "a2-v2-train-all-keys.txt",
    "v2_redteam_train": "a2-train-redteam-keys.txt",
    "v2_redteam_all": "a2-redteam-all-keys.txt",
}


def _load(path: Path) -> set[str]:
    return {ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()}


def key_file_hashes(triton_dir: str | Path) -> dict[str, dict[str, Any]]:
    d = Path(triton_dir)
    out: dict[str, dict[str, Any]] = {}
    for name, fn in V2_KEY_FILES.items():
        p = d / fn
        out[name] = (
            {"file": fn, "present": True, "sha256": sha256_file(p), "n_keys": sum(1 for _ in _load(p))}
            if p.exists()
            else {"file": fn, "present": False, "sha256": None, "n_keys": None}
        )
    return out


def _discover_v3(triton_dir: Path) -> dict[str, Path]:
    v3 = triton_dir / "v3-keys"
    return {p.stem: p for p in sorted(v3.glob("*.txt"))} if v3.is_dir() else {}


def check_benign_overlap(
    eval_keys_by_set: dict[str, set[str]],
    triton_dir: str | Path,
    also_check: tuple[str, ...] = ("v2_benign_train", "v2_benign_val", "v2_benign_test", "v2_train_all"),
) -> dict[str, Any]:
    """eval_keys_by_set: {set_name: {event_key,...}}. Fails if any key appears in a v2 training key file (or v3)."""
    d = Path(triton_dir)
    loaded = {name: _load(d / fn) for name, fn in V2_KEY_FILES.items() if (d / fn).exists()}
    v3_files = _discover_v3(d)
    v3_loaded = {f"v3:{k}": _load(p) for k, p in v3_files.items()}
    errors: list[str] = []
    overlaps: dict[str, Any] = {}
    for sname, keys in eval_keys_by_set.items():
        hits: dict[str, int] = {}
        for ref in also_check:
            if ref in loaded:
                n = len(keys & loaded[ref])
                if n:
                    hits[ref] = n
                    errors.append(f"{sname}: {n} key(s) also in {ref}")
        for ref, ks in v3_loaded.items():
            n = len(keys & ks)
            if n:
                hits[ref] = n
                errors.append(f"{sname}: {n} key(s) also in {ref}")
        overlaps[sname] = hits
    return {
        "ok": not errors,
        "errors": errors,
        "overlaps": overlaps,
        "checked_against": sorted([r for r in also_check if r in loaded] + list(v3_loaded)),
        "v2_checkpoint": None,
        "v2_note": "v2 run was stopped; no checkpoint. v3 key lists checked when present.",
        "v3_keys_present": bool(v3_loaded),
        "v3_key_files": sorted(v3_files),
        "key_file_hashes": key_file_hashes(d),
    }
