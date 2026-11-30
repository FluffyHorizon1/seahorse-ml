"""Readers for the LANL 'Comprehensive, Multi-Source Cyber-Security Events' data set (cyber1).

Schemas follow https://csr.lanl.gov/data/cyber1/ exactly. Files are time-sorted, comma-delimited, '?' = missing,
time is seconds from epoch 1. Plain .txt and .txt.gz are both accepted; reads are streaming so the 7.2 GB
auth.txt.gz never has to fit in memory.
"""

from __future__ import annotations

import gzip
import io
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .util import sha256_text

DATASET_ID = "lanl-cyber1"
KEY_SCHEME = "lanl-cyber1-v1"  # sha256("lanl-cyber1|<source>|<raw line>|<occurrence>")

SCHEMAS: dict[str, list[str]] = {
    "auth": [
        "time",
        "src_user",
        "dst_user",
        "src_computer",
        "dst_computer",
        "auth_type",
        "logon_type",
        "auth_orientation",
        "outcome",
    ],
    "proc": ["time", "user", "computer", "process", "action"],
    "flows": [
        "time",
        "duration",
        "src_computer",
        "src_port",
        "dst_computer",
        "dst_port",
        "protocol",
        "packet_count",
        "byte_count",
    ],
    "dns": ["time", "src_computer", "resolved_computer"],
    "redteam": ["time", "user", "src_computer", "dst_computer"],
}
SOURCES = tuple(SCHEMAS)

LICENCE = {
    "name": "CC0-style public-domain dedication",
    "text": (
        "To the extent possible under law, Los Alamos National Laboratory has waived all copyright and related or "
        "neighboring rights to Comprehensive, Multi-Source Cyber-Security Events. This work is published from: United States."
    ),
    "release": "LA-UR-15-23810; LANL HSRRB approval LANL 14-07 X",
    "url": "https://csr.lanl.gov/data/cyber1/",
    "citation": "A. D. Kent, 'Comprehensive, Multi-Source Cybersecurity Events', LANL, 2015, doi:10.17021/1179829",
    "access": "download page asks for an email address and intended use before serving files (no account/payment)",
}


def find_source(data_dir: str | Path, source: str) -> Path | None:
    d = Path(data_dir)
    for name in (f"{source}.txt.gz", f"{source}.txt"):
        if (d / name).exists():
            return d / name
    return None


def _open(path: Path) -> io.TextIOBase:
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", newline="")
    return open(path, encoding="utf-8", newline="")


def event_key(source: str, raw: str, occurrence: int) -> str:
    """Stable per-event key. `occurrence` disambiguates byte-identical lines (LANL auth has many)."""
    return sha256_text(f"{DATASET_ID}|{source}|{raw}|{occurrence}")


def raw_line_hash(source: str, raw: str) -> str:
    """Occurrence-free hash; coarser than event_key, used for conservative overlap checks."""
    return sha256_text(f"{DATASET_ID}|{source}|{raw}")


@dataclass
class Row:
    source: str
    lineno: int
    raw: str
    occurrence: int
    fields: dict[str, str | int]

    @property
    def time(self) -> int:
        return int(self.fields["time"])

    @property
    def key(self) -> str:
        return event_key(self.source, self.raw, self.occurrence)


@dataclass
class ReadStats:
    rows: int = 0
    malformed: int = 0
    malformed_examples: list[int] = field(default_factory=list)


def parse_line(source: str, raw: str) -> dict[str, str | int] | None:
    cols = SCHEMAS[source]
    parts = raw.split(",")
    if len(parts) != len(cols):
        return None
    try:
        t = int(parts[0])
    except ValueError:
        return None
    out: dict[str, str | int] = dict(zip(cols, parts, strict=False))
    out["time"] = t
    return out


def iter_rows(
    path: str | Path,
    source: str,
    t_start: int | None = None,
    t_end: int | None = None,
    stats: ReadStats | None = None,
    assume_sorted: bool = True,
) -> Iterator[Row]:
    """Yield rows with t_start <= time <= t_end. Stops early once past t_end when the file is time-sorted."""
    if source not in SCHEMAS:
        raise ValueError(f"unknown LANL source {source!r}")
    stats = stats if stats is not None else ReadStats()
    cur_t: int | None = None
    seen: dict[str, int] = {}
    with _open(Path(path)) as f:
        for lineno, line in enumerate(f, 1):
            raw = line.rstrip("\r\n")
            if not raw:
                continue
            rec = parse_line(source, raw)
            if rec is None:
                stats.malformed += 1
                if len(stats.malformed_examples) < 5:
                    stats.malformed_examples.append(lineno)
                continue
            t = int(rec["time"])
            if t != cur_t:  # duplicates always share a timestamp, so the counter can reset per second
                cur_t, seen = t, {}
            occ = seen.get(raw, 0)
            seen[raw] = occ + 1
            if t_start is not None and t < t_start:
                continue
            if t_end is not None and t > t_end:
                if assume_sorted:
                    break
                continue
            stats.rows += 1
            yield Row(source, lineno, raw, occ, rec)


def redteam_match_key(time: int, user: str, src: str, dst: str) -> tuple[int, str, str, str]:
    return (int(time), user, src, dst)


def auth_redteam_key(fields: dict) -> tuple[int, str, str, str]:
    """redteam.txt rows are auth events: (time, src_user, src_computer, dst_computer)."""
    return redteam_match_key(fields["time"], fields["src_user"], fields["src_computer"], fields["dst_computer"])
