"""MITRE ATT&CK Enterprise catalog: fetch, hash, extract technique IDs, score predicted IDs.

Mirrors seahorse-ml's triton_triage.attack.AttackIndex.from_stix parsing (same external_id / revoked /
x_mitre_deprecated / revoked-by handling) but keeps raw statuses so revoked and deprecated are reported apart.
ATT&CK data (c) The MITRE Corporation, ATT&CK Terms of Use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import sha256_file, write_json

INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
# Tag URL, not the moving master file. fetch_catalog still requires the pinned checksum.
TAGGED_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v{v}/enterprise-attack/enterprise-attack-{v}.json"
STRICT_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
LOOSE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?(?!\.?\d)", re.IGNORECASE)  # "T1059.1" is malformed, not T1059


@dataclass
class AttackCatalog:
    version: str
    modified: str
    sha256: str
    source: str
    techniques: dict[str, dict[str, Any]] = field(default_factory=dict)  # id -> {name, status, revoked_by, sub}

    @property
    def active(self) -> set[str]:
        return {k for k, v in self.techniques.items() if v["status"] == "active"}

    def counts(self) -> dict[str, int]:
        c = Counter(v["status"] for v in self.techniques.values())
        c["subtechniques_active"] = sum(1 for v in self.techniques.values() if v["sub"] and v["status"] == "active")
        c["total"] = len(self.techniques)
        return dict(sorted(c.items()))

    def to_json(self, path: str | Path) -> None:
        write_json(
            path,
            {
                "version": self.version,
                "modified": self.modified,
                "sha256": self.sha256,
                "source": self.source,
                "counts": self.counts(),
                "techniques": self.techniques,
            },
        )

    @classmethod
    def from_json(cls, path: str | Path) -> AttackCatalog:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(d["version"], d.get("modified", ""), d["sha256"], d.get("source", ""), d["techniques"])

    @classmethod
    def from_stix(cls, path: str | Path, source: str = "") -> AttackCatalog:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        objs = data["objects"]
        coll = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
        by_stix: dict[str, str] = {}
        techs: dict[str, dict[str, Any]] = {}
        for o in objs:
            if o.get("type") != "attack-pattern":
                continue
            ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if not ext or not str(ext.get("external_id", "")).startswith("T"):
                continue
            tid = ext["external_id"].upper()
            by_stix[o["id"]] = tid
            status = "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "active"
            techs[tid] = {
                "name": o.get("name", ""),
                "status": status,
                "revoked_by": None,
                "sub": bool(o.get("x_mitre_is_subtechnique")) or "." in tid,
            }
        for o in objs:
            if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
                s, d = by_stix.get(o.get("source_ref")), by_stix.get(o.get("target_ref"))
                if s and d and s in techs:
                    techs[s]["revoked_by"] = d
        return cls(
            str(coll.get("x_mitre_version", "")),
            str(coll.get("modified", "")),
            sha256_file(path),
            source or str(path),
            dict(sorted(techs.items())),
        )


def from_any(path: str | Path) -> AttackCatalog:
    """Load a catalog JSON (`status` per technique) or an attack_index (`revoked` / `deprecated` flags)."""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    techs = data.get("techniques") or {}
    if not isinstance(techs, dict) or not techs:
        raise ValueError(f"{path.name}: no techniques")
    sample = next(iter(techs.values()))
    if isinstance(sample, dict) and "status" in sample and "revoked" not in sample:
        return AttackCatalog.from_json(path)
    out: dict[str, dict[str, Any]] = {}
    for tid, technique in techs.items():
        if not isinstance(technique, dict):
            continue
        if technique.get("revoked"):
            status = "revoked"
        elif technique.get("deprecated"):
            status = "deprecated"
        else:
            status = "active"
        out[str(tid).upper()] = {
            "name": technique.get("name") or "",
            "status": status,
            "revoked_by": technique.get("revoked_by"),
            "sub": bool(technique.get("sub") or "." in str(tid)),
        }
    return AttackCatalog(
        str(data.get("version") or ""),
        str(data.get("modified") or ""),
        sha256_file(path),
        path.name,
        dict(sorted(out.items())),
    )


def latest_enterprise_version(index_url: str = INDEX_URL) -> str:
    """Look up the newest version name. Used only when choosing a new pin, not as the eval default."""
    with urllib.request.urlopen(index_url, timeout=60) as r:
        idx = json.load(r)
    coll = next(c for c in idx["collections"] if "enterprise" in c["name"].lower())
    return coll["versions"][0]["version"]


def attack_pin_module():
    """Import ``triton_triage.attack_pin``, falling back to this checkout if the package is not installed.

    seahorse-ml is optional for the eval package. The fallback has to run before any bare import of
    ``triton_triage``, or ``fetch-attack`` fails on a machine that only installed triton-eval.
    """
    try:
        from triton_triage import attack_pin as mod
    except ImportError:
        import sys

        src = str(Path(__file__).resolve().parents[2] / "src")
        if src not in sys.path:
            sys.path.insert(0, src)
        from triton_triage import attack_pin as mod

    return mod


def load_attack_pin() -> dict:
    """The same pin ``scripts/fetch_attack.py`` verifies. Raises if the package data is missing."""
    return attack_pin_module().load_pin()


def fetch_target(version: str | None = None, sha256: str | None = None, url: str | None = None) -> dict[str, str]:
    """Resolve the bundle to download. The default is the pinned release, checksum included.

    Any other version or URL requires an explicit sha256. This function does not touch the network.
    """
    pin = load_attack_pin()
    if version in (None, pin["version"]) and url in (None, pin["url"]):
        return {"version": pin["version"], "url": pin["url"], "sha256": (sha256 or pin["sha256"]).lower()}
    if not sha256:
        raise ValueError(
            f"a sha256 is required when fetching an ATT&CK bundle other than the pinned release {pin['version']} ({pin['url']})"
        )
    version = version or ""
    resolved = url or (TAGGED_URL.format(v=version) if version else "")
    if not resolved:
        raise ValueError("pass a version or a url")
    return {"version": version, "url": resolved, "sha256": sha256.lower()}


def fetch_catalog(
    out_dir: str | Path, version: str | None = None, sha256: str | None = None, url: str | None = None
) -> AttackCatalog:
    """Download the pinned Enterprise bundle (checksum verified), then write attack_catalog.json beside it."""
    target = fetch_target(version, sha256, url)
    verify_file = attack_pin_module().verify_file
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stix = out / f"enterprise-attack-{target['version'] or 'custom'}.json"
    if not stix.exists():
        try:
            urllib.request.urlretrieve(target["url"], stix)
        except Exception:
            stix.unlink(missing_ok=True)
            raise
    try:
        verify_file(stix, target["sha256"])
    except ValueError:
        stix.unlink(missing_ok=True)
        raise
    cat = AttackCatalog.from_stix(stix, source=target["url"])
    cat.to_json(out / "attack_catalog.json")
    return cat


# ---------------- scoring predicted IDs ----------------


def normalise(raw: Any) -> tuple[str | None, str]:
    """-> (ID or None, issue). issue: '' (already canonical) | 'normalised' | 'malformed'."""
    if not isinstance(raw, str):
        return None, "malformed"
    if STRICT_RE.fullmatch(raw):
        return raw, ""
    m = LOOSE_RE.search(raw.strip())
    if m:
        return m.group(0).upper(), "normalised"
    return None, "malformed"


def validity_report(pred_lists: list[list[Any]], catalog: AttackCatalog, examples: int = 10) -> dict[str, Any]:
    c: Counter = Counter()
    bad: Counter = Counter()
    for ids in pred_lists:
        for raw in ids or []:
            c["total"] += 1
            tid, issue = normalise(raw)
            if issue == "malformed":
                c["malformed"] += 1
                bad[str(raw)[:60]] += 1
                continue
            if issue == "normalised":
                c["needed_normalisation"] += 1
            info = catalog.techniques.get(tid)
            status = info["status"] if info else "unknown"
            c[status] += 1
            if status == "active" and not issue:
                c["strict_valid"] += 1
            if status != "active":
                bad[tid] += 1
    n = c["total"]

    def share(k: str) -> float | None:
        return round(c[k] / n, 6) if n else None

    return {
        "attack_version": catalog.version,
        "attack_sha256": catalog.sha256,
        "n_predicted_ids": n,
        "n_alerts_with_ids": sum(1 for x in pred_lists if x),
        "counts": {
            k: c[k] for k in ("strict_valid", "active", "needed_normalisation", "malformed", "revoked", "deprecated", "unknown")
        },
        "valid_share": share("active"),  # exists & active in the current Enterprise list (after normalisation)
        "strict_valid_share": share("strict_valid"),  # canonical format as emitted AND active
        "format_failure_share": share("malformed"),
        "needed_normalisation_share": share("needed_normalisation"),
        "revoked_share": share("revoked"),
        "deprecated_share": share("deprecated"),
        "unknown_share": share("unknown"),
        "top_invalid": [[k, v] for k, v in sorted(bad.items(), key=lambda x: (-x[1], x[0]))[:examples]],
    }


def _ids(raw_list: list[Any] | None, parent: bool) -> set[str]:
    out = set()
    for raw in raw_list or []:
        tid, _ = normalise(raw)
        if tid:
            out.add(tid.split(".")[0] if parent else tid)
    return out


def set_match_report(
    pred_lists: list[list[Any]], gold_lists: list[list[str] | None], include_empty_gold: bool = False
) -> dict[str, Any]:
    """Exact-set match, mean Jaccard and micro set P/R/F1, at technique-ID and parent-technique level.

    Only rows with gold labels count (gold None = no label; gold [] counts only if include_empty_gold).
    """
    out: dict[str, Any] = {}
    for level, parent in (("exact_id", False), ("parent", True)):
        n = em = tp = fp = fn = 0
        jac = 0.0
        for p_raw, g_raw in zip(pred_lists, gold_lists, strict=False):
            if g_raw is None or (not g_raw and not include_empty_gold):
                continue
            p, g = _ids(p_raw, parent), _ids(g_raw, parent)
            n += 1
            em += int(p == g)
            u = p | g
            jac += (len(p & g) / len(u)) if u else 1.0
            tp += len(p & g)
            fp += len(p - g)
            fn += len(g - p)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        out[level] = {
            "n_labelled": n,
            "exact_match_rate": round(em / n, 6) if n else None,
            "mean_jaccard": round(jac / n, 6) if n else None,
            "micro_precision": round(prec, 6),
            "micro_recall": round(rec, 6),
            "micro_f1": round(2 * prec * rec / (prec + rec), 6) if prec + rec else 0.0,
        }
    return out
