"""Repo hygiene gate: fail if datasets, model weights, checkpoints, any file over ~10MB,
or a held-out-key-shaped hex list is tracked by git.

Usage: python scripts/check_repo_hygiene.py [--base <git ref>]   (default: every tracked file)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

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
# A line that is only 64-hex tokens is the shape of a held-out key list.
# Git SHAs are 40 hex and do not match. Lockfile names are not exempt.
# This one file is a registered public body-hash list. It is allowed only while
# its bytes still match that digest; any edit is rejected. Not a directory blanket.
BARE_HEX_FILE_DIGESTS = {
    "eval/frozen/public-v1/body_sha256.txt": "d11e960d668a01f50fc0e342d9f84a95b4217312830952941eccddd95d37f0cc",
}
PIN_PATH = Path(__file__).resolve().parents[1] / "eval" / "heldout" / "pin.json"
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_SPLIT = re.compile(r"[\s,]+")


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


def blob_bytes(path: str) -> bytes | None:
    out = subprocess.run(["git", "cat-file", "-p", f"HEAD:{path}"], capture_output=True)
    return out.stdout if out.returncode == 0 else None


def _bare_hex_tokens(line: str) -> list[str] | None:
    """Tokens when the line is nothing but 64-hex values. None if any other text is present."""
    if not line.strip():
        return None
    tokens: list[str] = []
    for part in _SPLIT.split(line.strip()):
        core = part.strip("\"'`[]{}()")
        if not core:
            continue
        if _HEX64.fullmatch(core):
            tokens.append(core.lower())
        else:
            return None
    return tokens or None


def bare_hex_problems(files: dict[str, bytes]) -> list[str]:
    """Reject a lone 64-hex line and any run of them, outside the digest-pinned hash lists."""
    bad = []
    for path, data in files.items():
        if path in BARE_HEX_FILE_DIGESTS and hashlib.sha256(data).hexdigest() == BARE_HEX_FILE_DIGESTS[path]:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        runs: list[tuple[int, int]] = []
        start = None
        count = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if _bare_hex_tokens(line):
                if start is None:
                    start = lineno
                    count = 1
                else:
                    count += 1
            elif start is not None:
                runs.append((start, count))
                start = None
                count = 0
        if start is not None:
            runs.append((start, count))
        if not runs:
            continue
        n_lines = sum(n for _, n in runs)
        longest = max(n for _, n in runs)
        where = ", ".join(f"line {s}" if n == 1 else f"lines {s}-{s + n - 1}" for s, n in runs[:5])
        bad.append(
            f"{path}: {n_lines} bare 64-hex line(s) (longest run {longest}; {where}). "
            "Key-list shaped content must not be committed"
        )
    return bad


def key_list_sha256(tokens: list[str]) -> str:
    """Same digest as triton_eval.v3f.key_list_sha256: lowercase, unique, sorted, trailing newline."""
    norm = sorted({tok.strip().lower() for tok in tokens if tok.strip()})
    payload = ("\n".join(norm) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_pin_keys_sha256() -> str | None:
    """Whole-list hash from pin.json. The pin has no per-key hashes, so subset checks are not possible."""
    if not PIN_PATH.is_file():
        return None
    try:
        data = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    digest = data.get("keys_sha256") if isinstance(data, dict) else None
    if isinstance(digest, str) and len(digest.strip()) == 64:
        return digest.strip().lower()
    return None


def pinned_list_problems(files: dict[str, bytes], pin_keys_sha256: str | None) -> list[str]:
    """Fail when a file's 64-hex tokens normalise to the pinned key list, in any surrounding text."""
    if not pin_keys_sha256:
        return []
    expected = pin_keys_sha256.strip().lower()
    bad = []
    for path, data in files.items():
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        tokens = _HEX64.findall(text)
        if not tokens:
            continue
        if key_list_sha256(tokens) == expected:
            bad.append(f"{path}: normalised key-pattern tokens match the pinned key-list sha256")
    return bad


def problems(paths: list[str], size_of=blob_size, read_bytes=blob_bytes, pin_keys_sha256: str | None = None) -> list[str]:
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
    texts: dict[str, bytes] = {}
    for p in paths:
        data = read_bytes(p)
        if data:
            texts[p] = data
    bad.extend(bare_hex_problems(texts))
    pin = load_pin_keys_sha256() if pin_keys_sha256 is None else pin_keys_sha256
    bad.extend(pinned_list_problems(texts, pin))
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
