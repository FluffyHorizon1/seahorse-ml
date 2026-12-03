"""Repo hygiene gate: fail if datasets, model weights, checkpoints, any file over ~10MB,
or a held-out-key-shaped hex list is tracked by git.

Usage: python scripts/check_repo_hygiene.py [--base <git ref>]   (default: every tracked file)
"""

from __future__ import annotations

import argparse
import base64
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
# 40-hex git SHAs do not match. Lockfile names are not exempt.
# Allowed 64-hex tokens are exact (path, value) pairs of public hashes already in the tree.
# The allowlist document itself is not scanned: it is the list, not a second copy of a key list.
PIN_PATH = Path(__file__).resolve().parents[1] / "eval" / "heldout" / "pin.json"
ALLOWLIST_PATH = Path(__file__).resolve().parent / "hex_token_allowlist.json"
ALLOWLIST_REL = "scripts/hex_token_allowlist.json"
# Known non-text paths. Empty until a tracked image or other binary is added.
BINARY_ALLOW: frozenset[str] = frozenset()
_HEX_TOKEN = re.compile(r"(?<![0-9A-Fa-f])(?:0[xX])?([0-9A-Fa-f]{64})(?![0-9A-Fa-f])")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]+")
_B64_32 = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{43})(?![A-Za-z0-9+/=])")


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


class Undecodable(ValueError):
    pass


def decode_tracked(data: bytes) -> str:
    """UTF-8 with optional BOM, or UTF-16 when a BOM is present. Anything else is an error."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise Undecodable(str(exc)) from None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise Undecodable(str(exc)) from None


def hex_tokens(text: str) -> set[str]:
    """64-hex tokens anywhere, including a 0x prefix and a pair split only by whitespace."""
    found = {m.group(1).lower() for m in _HEX_TOKEN.finditer(text)}
    runs = list(_HEX_RUN.finditer(text))
    for i in range(len(runs) - 1):
        left, right = runs[i], runs[i + 1]
        a, b = left.group(), right.group()
        if len(a) >= 64 or len(b) >= 64 or len(a) + len(b) != 64:
            continue
        gap = text[left.end() : right.start()]
        if gap and not gap.strip():
            found.add((a + b).lower())
    return found


def b64_32_count(text: str) -> int:
    """Base64 strings that decode to 32 bytes (44 chars with padding, or 43 without)."""
    n = 0
    for match in _B64_32.finditer(text):
        tok = match.group(1)
        padded = tok if tok.endswith("=") else tok + "="
        try:
            raw = base64.b64decode(padded, validate=True)
        except (ValueError, base64.binascii.Error):
            continue
        if len(raw) == 32:
            n += 1
    return n


def load_hex_allow() -> set[tuple[str, str]]:
    data = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    allow: set[tuple[str, str]] = set()
    for path, vals in data.items():
        for val in vals:
            allow.add((path, str(val).lower()))
    return allow


def content_problems(
    files: dict[str, bytes],
    hex_allow: set[tuple[str, str]] | None = None,
    binary_allow: frozenset[str] | None = None,
) -> list[str]:
    """Reject 64-hex and base64-32 tokens, and fail closed on undecodable bytes."""
    if hex_allow is None:
        hex_allow = load_hex_allow()
    if binary_allow is None:
        binary_allow = BINARY_ALLOW
    bad = []
    for path, data in files.items():
        if path == ALLOWLIST_REL:
            continue
        try:
            text = decode_tracked(data)
        except Undecodable:
            if path not in binary_allow:
                bad.append(f"{path}: undecodable; not valid UTF-8 or UTF-16 text")
            continue
        disallowed = [tok for tok in hex_tokens(text) if (path, tok) not in hex_allow]
        if disallowed:
            bad.append(f"{path}: {len(disallowed)} non-allowlisted 64-hex token(s)")
        n_b64 = b64_32_count(text)
        if n_b64:
            bad.append(f"{path}: {n_b64} non-allowlisted base64 32-byte token(s)")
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
        tokens = hex_tokens(text)
        if not tokens:
            continue
        if key_list_sha256(list(tokens)) == expected:
            bad.append(f"{path}: normalised key-pattern tokens match the pinned key-list sha256")
    return bad


def problems(
    paths: list[str],
    size_of=blob_size,
    read_bytes=blob_bytes,
    pin_keys_sha256: str | None = None,
    hex_allow: set[tuple[str, str]] | None = None,
    binary_allow: frozenset[str] | None = None,
) -> list[str]:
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
    bad.extend(content_problems(texts, hex_allow, binary_allow))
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
