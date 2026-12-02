"""ATT&CK lookup, retrieval and validation for model-emitted technique IDs.

Data comes from the official MITRE ATT&CK STIX 2.1 bundle (enterprise-attack.json), kept locally.
Optionally, Sigma rule titles/descriptions (tagged with attack.tXXXX) are folded into each technique's
search document to improve retrieval for detection-style alert text.

No third-party dependencies (PyYAML only needed for build_sigma_titles()).
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
TOKEN_RE = re.compile(r"[a-z0-9]+")
STOP = set(
    """a an and are as at be by for from has have in into is it its of on or that the this to was were will with
using use used via can may which their they adversaries adversary attacker attackers such other also these those not""".split()
)


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOP and len(t) > 1]


@dataclass
class Technique:
    id: str
    name: str
    tactics: list[str]
    description: str
    deprecated: bool = False
    revoked: bool = False
    revoked_by: str | None = None  # ATT&CK ID of the replacement, if revoked
    sigma_titles: list[str] = field(default_factory=list)

    @property
    def parent(self) -> str:
        return self.id.split(".")[0]


@dataclass
class Validation:
    input: str
    status: str  # valid | replaced | deprecated | unknown | malformed
    id: str | None  # the ID to keep (None if dropped)
    name: str | None = None
    note: str = ""


class AttackIndex:
    def __init__(self, techniques: dict[str, Technique], version: str = ""):
        self.t = techniques
        self.version = version
        self._bm25: _BM25 | None = None

    # ---------- loading ----------
    @classmethod
    def from_stix(cls, path: str | Path) -> AttackIndex:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        objs = data["objects"]
        version = next((o.get("x_mitre_version", "") for o in objs if o.get("type") == "x-mitre-collection"), "")
        by_stix: dict[str, str] = {}
        techs: dict[str, Technique] = {}
        for o in objs:
            if o.get("type") != "attack-pattern":
                continue
            ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if not ext or not ext.get("external_id", "").startswith("T"):
                continue
            tid = ext["external_id"].upper()
            by_stix[o["id"]] = tid
            techs[tid] = Technique(
                id=tid,
                name=o.get("name", ""),
                tactics=[p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
                description=(o.get("description") or "")[:1200],
                deprecated=bool(o.get("x_mitre_deprecated")),
                revoked=bool(o.get("revoked")),
            )
        for o in objs:  # revoked-by relationships
            if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
                src, dst = by_stix.get(o.get("source_ref")), by_stix.get(o.get("target_ref"))
                if src and dst and src in techs:
                    techs[src].revoked_by = dst
        return cls(techs, version)

    def to_json(self, path: str | Path) -> None:
        out = {"version": self.version, "techniques": {k: vars(v) for k, v in self.t.items()}}
        Path(path).write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def from_mapping(cls, data: dict) -> AttackIndex:
        return cls({k: Technique(**v) for k, v in data["techniques"].items()}, data.get("version", ""))

    @classmethod
    def from_json(cls, path: str | Path) -> AttackIndex:
        return cls.from_mapping(json.loads(Path(path).read_text(encoding="utf-8")))

    def add_sigma_titles(self, mapping: dict[str, list[str]]) -> None:
        for tid, titles in mapping.items():
            if tid in self.t:
                self.t[tid].sigma_titles = sorted(set(titles))[:40]
        self._bm25 = None

    # ---------- validation ----------
    def validate_one(self, raw: str) -> Validation:
        m = TID_RE.search(raw or "")
        if not m:
            return Validation(raw, "malformed", None, note="not an ATT&CK technique ID")
        tid = m.group(0).upper()
        t = self.t.get(tid)
        if t is None:
            parent = self.t.get(tid.split(".")[0])
            if "." in tid and parent and not parent.revoked and not parent.deprecated:
                return Validation(raw, "replaced", parent.id, parent.name, note=f"unknown sub-technique {tid}; kept parent")
            return Validation(raw, "unknown", None, note=f"{tid} does not exist in ATT&CK {self.version}")
        if t.revoked:
            if t.revoked_by and t.revoked_by in self.t:
                n = self.t[t.revoked_by]
                return Validation(raw, "replaced", n.id, n.name, note=f"{tid} revoked, replaced by {n.id}")
            return Validation(raw, "unknown", None, note=f"{tid} revoked with no replacement")
        if t.deprecated:
            return Validation(raw, "deprecated", None, t.name, note=f"{tid} is deprecated")
        return Validation(raw, "valid", tid, t.name)

    def validate(self, ids: Iterable[str], max_items: int = 5) -> tuple[list[str], list[Validation]]:
        kept: list[str] = []
        report: list[Validation] = []
        for raw in ids:
            v = self.validate_one(str(raw))
            report.append(v)
            if v.id and v.id not in kept:
                kept.append(v.id)
        return kept[:max_items], report

    # ---------- retrieval ----------
    def _doc(self, t: Technique) -> str:
        return " ".join([t.id, t.name, t.name, t.name, " ".join(t.tactics), t.description, " ".join(t.sigma_titles)])

    def search(self, query: str, k: int = 8) -> list[tuple[Technique, float]]:
        live = [t for t in self.t.values() if not (t.revoked or t.deprecated)]
        if self._bm25 is None:
            self._bm25 = _BM25([tokenize(self._doc(t)) for t in live], live)
        return self._bm25.top(tokenize(query), k)

    def candidates_block(self, query: str, k: int = 8) -> str:
        lines = [f"- {t.id} {t.name} [{', '.join(t.tactics)}]" for t, _ in self.search(query, k)]
        return "\n".join(lines)


class _BM25:
    def __init__(self, docs: list[list[str]], items: list, k1: float = 1.4, b: float = 0.75):
        self.items, self.k1, self.b = items, k1, b
        self.tf = [Counter(d) for d in docs]
        self.len = [len(d) for d in docs]
        self.avg = sum(self.len) / max(1, len(self.len))
        df: Counter = Counter()
        for d in docs:
            df.update(set(d))
        n = len(docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}

    def top(self, q: list[str], k: int):
        scores = []
        for i, tf in enumerate(self.tf):
            s = 0.0
            for w in q:
                f = tf.get(w)
                if f:
                    s += self.idf[w] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * self.len[i] / self.avg))
            if s > 0:
                scores.append((s, i))
        scores.sort(reverse=True)
        return [(self.items[i], round(s, 3)) for s, i in scores[:k]]


def load_bundled_index() -> AttackIndex | None:
    """Load the optional packaged ATT&CK index, or None when it cannot be used.

    The file is ``data/attack_index.json`` inside the installed package (the compact
    index from ``build-index``). This repository does not ship ATT&CK content. A missing
    or unreadable file returns None so triage can fail closed instead of skipping
    technique checks. An index passed by the caller takes priority over this file.
    """
    try:
        raw = resources.files("triton_triage").joinpath("data/attack_index.json").read_text("utf-8")
    except (FileNotFoundError, OSError):
        return None
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        return AttackIndex.from_mapping(data)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return None


def build_sigma_titles(rules_dir: str | Path) -> dict[str, list[str]]:
    """Map technique ID -> Sigma rule titles, from rules tagged attack.tXXXX(.XXX)."""
    import yaml  # optional dependency

    out: dict[str, list[str]] = defaultdict(list)
    for p in Path(rules_dir).rglob("*.yml"):
        try:
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if not isinstance(doc, dict):
                    continue
                title = str(doc.get("title", "")).strip()
                for tag in doc.get("tags", []) or []:
                    tag = str(tag).lower()
                    if tag.startswith("attack.t"):
                        tid = tag.split(".", 1)[1].upper()
                        if TID_RE.fullmatch(tid):
                            out[tid].append(title)
                            if "." in tid:
                                out[tid.split(".")[0]].append(title)
        except Exception:
            continue
    return dict(out)
