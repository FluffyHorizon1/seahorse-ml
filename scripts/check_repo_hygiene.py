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
# The allowlist is the same shape and is scanned: a value is accepted only when that path is tracked
# and the value is one of that file's own tokens.
PIN_PATH = Path(__file__).resolve().parents[1] / "eval" / "heldout" / "pin.json"
ALLOWLIST_PATH = Path(__file__).resolve().parent / "hex_token_allowlist.json"
ALLOWLIST_REL = "scripts/hex_token_allowlist.json"
# Known non-text paths. Empty until a tracked image or other binary is added.
BINARY_ALLOW: frozenset[str] = frozenset()
_HEX_TOKEN = re.compile(r"(?<![0-9A-Fa-f])(?:0[xX])?([0-9A-Fa-f]{64})(?![0-9A-Fa-f])")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]+")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
# Standard alphabet, and urlsafe (`-` `_`) as its own pattern. A urlsafe token must use both
# letter cases: a 43-character snake_case name also decodes to 32 bytes, and it is not an encoding.
_B64_STD = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{43})(?![A-Za-z0-9+/=])")
_B64_URL = re.compile(r"(?<![A-Za-z0-9_\-])([A-Za-z0-9_\-]{43}=|[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-=])")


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
    """UTF-8 with optional BOM, or UTF-16/UTF-32 when a BOM is present. A NUL byte is an error."""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            text = data.decode("utf-32")
        except UnicodeDecodeError as exc:
            raise Undecodable(str(exc)) from None
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise Undecodable(str(exc)) from None
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise Undecodable(str(exc)) from None
    if "\x00" in text:
        raise Undecodable("nul")
    return text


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


def _is_b64_32(token: str, *, urlsafe: bool) -> bool:
    if urlsafe and not (any(ch.isupper() for ch in token) and any(ch.islower() for ch in token)):
        return False
    std = token.replace("-", "+").replace("_", "/")
    padded = std if std.endswith("=") else std + "="
    try:
        raw = base64.b64decode(padded, validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    return len(raw) == 32


def b64_32_count(text: str) -> int:
    """Standard or urlsafe base64 that decodes to 32 bytes (padded or unpadded)."""
    n = sum(1 for match in _B64_STD.finditer(text) if _is_b64_32(match.group(1), urlsafe=False))
    for match in _B64_URL.finditer(text):
        token = match.group(1)
        if "-" not in token and "_" not in token:
            continue
        if _is_b64_32(token, urlsafe=True):
            n += 1
    return n


def load_hex_allow() -> set[tuple[str, str]]:
    data = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    allow: set[tuple[str, str]] = set()
    if not isinstance(data, dict):
        return allow
    for path, vals in data.items():
        if not isinstance(path, str) or not isinstance(vals, list):
            continue
        for val in vals:
            if isinstance(val, str) and _HEX64.fullmatch(val):
                allow.add((path, val.lower()))
    return allow


def allowlist_problems(
    document: bytes,
    tracked_paths: set[str],
    read_bytes,
) -> tuple[set[tuple[str, str]], list[str]]:
    """Require {path: [64-hex, ...]}. Each path is a tracked file and each value is a token in it."""
    extra = 0
    missing = 0
    unmatched = 0
    pairs: set[tuple[str, str]] = set()
    try:
        data = json.loads(document.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        data = None
        extra = 1
    if not isinstance(data, dict):
        data = {}
        extra = max(extra, 1)
    for key, vals in data.items():
        if not isinstance(key, str) or not isinstance(vals, list) or not vals:
            extra += 1
            continue
        if any(not isinstance(item, str) or _HEX64.fullmatch(item) is None for item in vals):
            extra += 1
            continue
        rel = key.replace("\\", "/").strip()
        wildcard = any(ch in rel for ch in "*?[]")
        if (
            rel != key
            or rel == ALLOWLIST_REL
            or rel.startswith("/")
            or ".." in PurePosixPath(rel).parts
            or wildcard
            or rel not in tracked_paths
        ):
            missing += 1
            continue
        raw = read_bytes(rel)
        if raw is None:
            missing += 1
            continue
        try:
            present = hex_tokens(decode_tracked(raw))
        except Undecodable:
            unmatched += len(vals)
            continue
        for item in vals:
            if item.lower() not in present:
                unmatched += 1
            else:
                pairs.add((rel, item.lower()))
    bad: list[str] = []
    if extra:
        bad.append(f"{ALLOWLIST_REL}: {extra} extra allowlist field(s)")
    if missing:
        bad.append(f"{ALLOWLIST_REL}: {missing} allowlist path(s) not tracked")
    if unmatched:
        bad.append(f"{ALLOWLIST_REL}: {unmatched} unmatched allowlist entry(s)")
    return pairs, bad


def content_problems(
    files: dict[str, bytes],
    hex_allow: set[tuple[str, str]] | None = None,
    binary_allow: frozenset[str] | None = None,
    allowlist_values: set[str] | None = None,
) -> list[str]:
    """Reject 64-hex and base64-32 tokens, and fail closed on undecodable or NUL bytes."""
    if hex_allow is None:
        hex_allow = load_hex_allow()
    if binary_allow is None:
        binary_allow = BINARY_ALLOW
    bad = []
    for path, data in files.items():
        try:
            text = decode_tracked(data)
        except Undecodable as exc:
            if path not in binary_allow:
                if exc.args == ("nul",):
                    bad.append(f"{path}: contains a NUL byte")
                else:
                    bad.append(f"{path}: undecodable; not valid UTF-8 or UTF-16 text")
            continue
        if path == ALLOWLIST_REL and allowlist_values is not None:
            disallowed = [tok for tok in hex_tokens(text) if tok not in allowlist_values]
        else:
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
            text = decode_tracked(data)
        except Undecodable:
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
    allow_values = None
    if ALLOWLIST_REL in texts:
        pairs, allow_bad = allowlist_problems(texts[ALLOWLIST_REL], set(paths), read_bytes)
        bad.extend(allow_bad)
        allow_values = {val for _path, val in pairs}
        if hex_allow is None:
            hex_allow = pairs
    bad.extend(content_problems(texts, hex_allow, binary_allow, allow_values))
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
