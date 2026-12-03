"""Repo hygiene gate: fail if datasets, model weights, checkpoints or any file over ~10MB is tracked by git.

Usage: python scripts/check_repo_hygiene.py [--base <git ref>]   (default: every tracked file)
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import PurePosixPath

MAX_BYTES = 10 * 1024 * 1024
WEIGHT_EXT = {".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".gguf", ".onnx", ".h5", ".pkl", ".joblib", ".npy", ".npz"}
DATA_EXT = {
    ".jsonl",
    ".parquet",
    ".arrow",
    ".feather",
    ".csv",
    ".tsv",
    ".gz",
    ".bz2",
    ".xz",
    ".zst",
    ".zip",
    ".7z",
    ".tar",
    ".pcap",
}
DATA_DIRS = {"data", "datasets", "prepared", "runs", "checkpoints", "outputs", "wandb", "base"}
# eval/frozen/ is the versioned public held-out set (still size-capped, registered DO_NOT_TRAIN).
ALLOWED_PREFIXES = ("tests/fixtures/", "examples/", "src/triton_triage/data/", "eval/frozen/")
ALLOWED_DATA_MAX = 256 * 1024  # small fixtures/examples only
# eval/heldout may track only the ignore file, the README, and the key-list pin.
HELDOUT_PREFIX = "eval/heldout/"
HELDOUT_ALLOWED = {".gitignore", "README", "README.md", "pin", "pin.json"}


def tracked(base: str | None) -> list[str]:
    if base:
        cmd = ["git", "diff", "-z", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"]
    else:
        cmd = ["git", "ls-files", "-z"]
    # NUL-delimited: git quotes/escapes unusual filenames (tabs, newlines, non-ASCII) in line output, which would hide them
    out = subprocess.run(cmd, check=True, capture_output=True).stdout.decode("utf-8", "surrogateescape")
    return [p for p in out.split("\0") if p]


def blob_size(path: str) -> int:
    out = subprocess.run(["git", "cat-file", "-s", f"HEAD:{path}"], capture_output=True, text=True)
    return int(out.stdout.strip()) if out.returncode == 0 else 0


def problems(paths: list[str], size_of=blob_size) -> list[str]:
    bad = []
    for p in paths:
        pp = PurePosixPath(p)
        size = size_of(p)
        exts = {s.lower() for s in pp.suffixes}
        if size > MAX_BYTES:
            bad.append(f"{p}: {size / 1e6:.1f} MB is over the 10 MB limit")
        if exts & WEIGHT_EXT:
            bad.append(f"{p}: model weights / serialized arrays must not be committed")
        elif exts & DATA_EXT and not (p.startswith(ALLOWED_PREFIXES) and size <= ALLOWED_DATA_MAX):
            bad.append(f"{p}: data files must not be committed (small fixtures only under tests/fixtures/ or examples/)")
        if any(part.lower() in DATA_DIRS for part in pp.parts[:-1]) and not p.startswith(ALLOWED_PREFIXES):
            bad.append(f"{p}: lives under a dataset/checkpoint directory")
        if p.startswith(HELDOUT_PREFIX):
            rel = p[len(HELDOUT_PREFIX) :]
            if "/" in rel or rel not in HELDOUT_ALLOWED:
                bad.append(f"{p}: held-out directory may only track .gitignore, README, and the pin")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", help="only check files added/changed since this ref")
    a = ap.parse_args()
    bad = problems(tracked(a.base))
    for b in bad:
        print(f"HYGIENE FAIL: {b}")
    print(f"hygiene: {len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
