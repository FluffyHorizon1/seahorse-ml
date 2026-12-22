"""Licence-clean knowledge pack for Triton Chat.

The committed pack is first-party product text. ATT&CK cards are built from an
index the caller already loaded. Sigma titles are read from a local checkout.
Nothing here calls a model or writes to a SIEM. Chat stays advisory.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .attack import AttackIndex

_BANNED = ("HPUB-V1-", "BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "AKIA")


class KnowledgePackError(ValueError):
    """The pack is missing, altered, or not safe to load."""


@dataclass(frozen=True)
class Document:
    path: str
    licence: str
    kind: str
    sha256: str
    text: str


@dataclass(frozen=True)
class KnowledgePack:
    advisory: bool
    documents: tuple[Document, ...]


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _safe_path(root: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel or rel.startswith(("/", "\\")):
        raise KnowledgePackError("document path escapes the pack")
    parts = Path(rel).parts
    if ".." in parts or any(part.startswith("/") for part in parts):
        raise KnowledgePackError("document path escapes the pack")
    path = (root / rel).resolve()
    if path != root and root not in path.parents:
        raise KnowledgePackError("document path escapes the pack")
    return path


def load_pack(root: str | Path) -> KnowledgePack:
    """Load ``manifest.json`` and the documents it names. Checksums must match."""
    base = Path(root).resolve()
    manifest_path = base / "manifest.json"
    if not manifest_path.is_file():
        raise KnowledgePackError("manifest.json is missing")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("advisory") is not True:
        raise KnowledgePackError("the pack must stay advisory")
    items = manifest.get("documents")
    if not isinstance(items, list) or not items:
        raise KnowledgePackError("the pack has no documents")
    documents: list[Document] = []
    for item in items:
        if not isinstance(item, dict):
            raise KnowledgePackError("a document entry is not an object")
        path = _safe_path(base, item.get("path", ""))
        if not path.is_file():
            raise KnowledgePackError("a document file is missing")
        raw = path.read_bytes()
        digest = _digest(raw)
        if digest != item.get("sha256"):
            raise KnowledgePackError("a document checksum does not match")
        text = raw.decode("utf-8")
        for banned in _BANNED:
            if banned in text:
                raise KnowledgePackError("a document contains material the pack must not hold")
        licence = item.get("licence")
        kind = item.get("kind")
        if not isinstance(licence, str) or not licence or not isinstance(kind, str) or not kind:
            raise KnowledgePackError("a document is missing a licence or a kind")
        documents.append(Document(item["path"], licence, kind, digest, text))
    return KnowledgePack(True, tuple(documents))


def technique_cards(index: AttackIndex) -> list[dict[str, Any]]:
    """ID, name and tactics from a local index. Descriptions are not copied."""
    cards = []
    for tech in index.t.values():
        if tech.revoked or tech.deprecated:
            continue
        cards.append({"id": tech.id, "name": tech.name, "tactics": list(tech.tactics)})
    cards.sort(key=lambda card: card["id"])
    return cards


def sigma_titles(rules_dir: str | Path) -> dict[str, Any]:
    """Titles from a local Sigma checkout. A rule without an author and the DRL notice is skipped.

    The returned records do not include the detection body.
    """
    kept: list[dict[str, str]] = []
    skipped = 0
    root = Path(rules_dir)
    for path in sorted(root.rglob("*.yml")):
        try:
            loaded = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError, yaml.YAMLError):
            skipped += 1
            continue
        for doc in loaded:
            if not isinstance(doc, dict):
                skipped += 1
                continue
            title = str(doc.get("title") or "").strip()
            author = str(doc.get("author") or "").strip()
            notice = f"{doc.get('license') or ''} {doc.get('description') or ''}"
            if not title or not author or "Detection Rule License" not in notice:
                skipped += 1
                continue
            kept.append({"title": title, "author": author, "license": "DRL-1.1", "file": path.name})
    kept.sort(key=lambda row: (row["file"], row["title"]))
    return {"records": kept, "skipped": skipped}
