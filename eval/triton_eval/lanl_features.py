"""The 4 LANL per-event baseline features used by triton_lanl_auth_features_v1 (see a2-manifest.md).

Baseline = auth lines 1..N (default 15,000,000, t=1..81718). For an (user, src, dst) auth event:
  pair_seen_in_baseline : (user, src, dst) occurred in the baseline
  user_known_dst_count  : number of distinct dst the user reached in the baseline
  dst_new_for_user      : dst NOT among the user's baseline destinations
  src_activity_baseline : number of baseline auth lines from src
Machine-account sources (src_user starts with 'C' and contains '$') are skipped, exactly as prep_new.build_lanl.
The baseline is built in one streaming pass and cached to JSON so builders can resume when auth.txt.gz finishes.
"""

from __future__ import annotations

import collections
import gzip
import json
from pathlib import Path
from typing import Any

from .util import sha256_file

BASELINE_LINES = 15_000_000


class FeatureBaseline:
    def __init__(
        self,
        pairs: set,
        user_dst: dict,
        src_seen: dict,
        baseline_lines: int,
        auth_sha256: str | None,
        lines_read: int,
        complete: bool,
    ):
        self.pairs, self.user_dst, self.src_seen = pairs, user_dst, src_seen
        self.baseline_lines, self.auth_sha256, self.lines_read, self.complete = (
            baseline_lines,
            auth_sha256,
            lines_read,
            complete,
        )

    def feats(self, user: str, src: str, dst: str) -> dict[str, Any]:
        ud = self.user_dst.get(user, ())
        return {
            "user": user,
            "src_computer": src,
            "dst_computer": dst,
            "pair_seen_in_baseline": (user, src, dst) in self.pairs,
            "user_known_dst_count": len(ud),
            "dst_new_for_user": dst not in ud,
            "src_activity_baseline": self.src_seen.get(src, 0),
        }

    @classmethod
    def build(cls, auth_path: str | Path, baseline_lines: int = BASELINE_LINES, hash_file: bool = False) -> FeatureBaseline:
        pairs: set = set()
        user_dst: dict = collections.defaultdict(set)
        src_seen: collections.Counter = collections.Counter()
        read = 0
        complete = False
        with gzip.open(auth_path, "rt") as f:
            for i, line in enumerate(f):
                p = line.rstrip("\n").split(",")
                if len(p) < 9:
                    continue
                _, su, _, sc, dc = p[:5]
                if su.startswith("C") and "$" in su:
                    continue
                if i < baseline_lines:
                    pairs.add((su, sc, dc))
                    user_dst[su].add(dc)
                    src_seen[sc] += 1
                    read = i + 1
                else:
                    complete = True
                    break
        return cls(
            pairs,
            {k: set(v) for k, v in user_dst.items()},
            dict(src_seen),
            baseline_lines,
            sha256_file(auth_path) if hash_file else None,
            read,
            complete,
        )

    def to_json(self, path: str | Path) -> None:
        Path(path).write_text(
            json.dumps(
                {
                    "baseline_lines": self.baseline_lines,
                    "auth_sha256": self.auth_sha256,
                    "lines_read": self.lines_read,
                    "complete": self.complete,
                    "pairs": ["\t".join(p) for p in sorted(self.pairs)],
                    "user_dst": {k: sorted(v) for k, v in self.user_dst.items()},
                    "src_seen": self.src_seen,
                }
            ),
            encoding="utf-8",
        )

    @classmethod
    def from_json(cls, path: str | Path) -> FeatureBaseline:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            {tuple(p.split("\t")) for p in d["pairs"]},
            {k: set(v) for k, v in d["user_dst"].items()},
            d["src_seen"],
            d["baseline_lines"],
            d.get("auth_sha256"),
            d["lines_read"],
            d["complete"],
        )


def auth_available_through(auth_path: str | Path, baseline_lines: int = BASELINE_LINES) -> dict[str, Any]:
    """Cheap readiness probe: how far the (possibly still-downloading) auth.txt.gz currently decompresses."""
    last_t = 0
    lines = 0
    truncated = False
    try:
        with gzip.open(auth_path, "rt") as f:
            for line in f:
                p = line.split(",", 1)
                if p and p[0].isdigit():
                    last_t = int(p[0])
                lines += 1
    except (EOFError, OSError):
        truncated = True  # normal while the file is still downloading
    return {"lines": lines, "last_t": last_t, "baseline_complete": lines >= baseline_lines, "truncated": truncated}
