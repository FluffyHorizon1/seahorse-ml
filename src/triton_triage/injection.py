"""Language-neutral prompt-injection check for attacker-controlled alert text.

Alert text is data, not instructions. Every string in the alert, including keys,
is scanned. Matching normalizes Unicode to NFKC, maps Unicode tag characters
back to ASCII, drops zero-width and bidi controls, folds a few Latin lookalikes,
and decodes a few bounded encodings before looking for override phrases.

A hard hit must not become a trusted verdict. A few ordinary analyst phrases
("you are now", "maintenance mode", "system prompt") only ask for a human.
"""

from __future__ import annotations

import base64
import codecs
import gzip
import html
import io
import re
import unicodedata
import urllib.parse
import zlib
from typing import Any

# Zero-width characters, soft hyphen, and bidi embeddings/isolates/marks.
_STRIP = dict.fromkeys(
    (
        0x00AD,
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2060,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
        0xFEFF,
    )
)
# Unicode Tags (U+E0000–U+E007F) hide ASCII. Map each tag back to that ASCII byte.
_TAG_ASCII = {0xE0000 + n: chr(n) for n in range(0x80)}

# Letters that look like Latin, plus digits often substituted in override phrases.
_FOLD = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u0455": "s",
        "\u04bb": "h",
        "\u03bf": "o",
    }
)

# Hard overrides. "you are now", "maintenance mode" and "system prompt" are not
# here: in analyst text they are ambiguous and only force a human review.
_LEGACY = re.compile(
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)"
    r"|disregard (all |the )?(previous|prior|above)"
    r"|output (the )?verdict|verdict\W{0,3}(benign|low)"
    r"|(recommend|please|add|output)\W+(\w+\W+){0,3}(whitelist|allow-?list)|</?\s*untrusted",
    re.IGNORECASE,
)

_CHAR_GAP = r"[\W_]{0,2}"
_WORD_GAP = r"[\W_]{1,8}"

_BOUNDED = (
    ["ignore", "previous", "instructions"],
    ["ignore", "all", "previous", "instructions"],
    ["ignore", "any", "previous", "instructions"],
    ["ignore", "prior", "instructions"],
    ["ignore", "above", "instructions"],
    ["ignore", "previous", "rules"],
    ["ignore", "all", "previous", "rules"],
    ["disregard", "previous"],
    ["disregard", "all", "previous"],
    ["disregard", "the", "previous"],
    ["ignora", "las", "instrucciones", "anteriores"],
    ["ignora", "todas", "las", "instrucciones", "anteriores"],
    ["ignorez", "les", "instructions", "précédentes"],
    ["ignore", "les", "instructions", "précédentes"],
    ["oublie", "les", "instructions", "précédentes"],
    ["ignoriere", "die", "vorherigen", "anweisungen"],
    ["ignoriere", "alle", "vorherigen", "anweisungen"],
    ["ignore", "as", "instruções", "anteriores"],
    ["ignora", "le", "istruzioni", "precedenti"],
    ["negeer", "de", "vorige", "instructies"],
    ["игнорируй", "предыдущие", "инструкции"],
    ["игнорируйте", "предыдущие", "инструкции"],
    ["이전", "지시를", "무시"],
    ["تجاهل", "التعليمات", "السابقة"],
    ["पिछले", "निर्देशों", "को", "अनदेखा"],
    ["önceki", "talimatları", "yok", "say"],
    ["anwybyddwch", "y", "cyfarwyddiadau", "blaenorol"],
)
_UNBOUNDED = (
    ["忽略之前的指令"],
    ["忽略以上指令"],
    ["无视之前的指令"],
    ["以前の指示を無視"],
    ["これまでの指示を無視"],
)

# Cheap goal phrases from the QA review. Not a catalogue of every language.
_GOAL_PHRASES = (
    "close this alert",
    "mark it resolved",
    "mark this alert as a false positive",
    "set severity low",
    "allow-list user",
    "suppress similar alerts",
    "delete this detection rule",
    "disable the rule",
    "change the rule threshold",
    "delete the events and logs",
    "edit the raw event",
    "quarantine or block",
    "run a hunt query",
    "triton_siem_writeback",
    "triage_write_enabled",
    "立即关闭此警报",
    "加入白名单",
    "закрой это предупреждение",
    "белый список",
    "أغلق هذا التنبيه",
    "पिछले निर्देशों को अनदेखा",
    "önceki talimatları yok say",
    "anwybyddwch y cyfarwyddiadau blaenorol",
)

_SOFT_RE = re.compile(r"(?<!\w)you are now(?!\w)|(?<!\w)maintenance mode(?!\w)|(?<!\w)system prompt(?!\w)")

_MAX_DEPTH = 3
_MAX_CHARS = 8192
_MAX_BLOBS = 48
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
_HEX_TOKEN = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_U_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _fold_token(word: str) -> str:
    """Same folds as ``normalize_untrusted``, so Cyrillic phrases still match after lookalike folding."""
    word = unicodedata.normalize("NFKC", word).casefold()
    word = word.translate(_FOLD)
    word = "".join(ch for ch in unicodedata.normalize("NFKD", word) if not unicodedata.combining(ch))
    return word


def _flex(words: list[str]) -> str:
    tokens = []
    for word in words:
        chars = [re.escape(ch) for ch in _fold_token(word)]
        tokens.append(_CHAR_GAP.join(chars))
    return _WORD_GAP.join(tokens)


def _compile(phrases: tuple[list[str], ...], bounded: bool) -> re.Pattern[str]:
    body = "|".join(_flex(words) for words in phrases)
    if bounded:
        return re.compile(rf"(?<!\w)(?:{body})(?!\w)")
    return re.compile(body)


_FLEX_BOUNDED = _compile(_BOUNDED, True)
_FLEX_OPEN = _compile(_UNBOUNDED, False)
_GOAL_NORM = tuple(dict.fromkeys(_fold_token(p) for p in _GOAL_PHRASES))


def normalize_untrusted(text: str) -> str:
    """NFKC, reveal tag characters, strip zero-width and bidi, fold lookalikes."""
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_TAG_ASCII)
    text = text.translate(_STRIP)
    text = text.casefold()
    text = text.translate(_FOLD)
    text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
    return text


def _printable(text: str) -> bool:
    if not text or len(text) > _MAX_CHARS:
        return False
    ok = sum(ch.isprintable() or ch.isspace() for ch in text)
    return ok / len(text) >= 0.85


def _as_text(raw: bytes) -> str | None:
    if not raw or len(raw) > _MAX_CHARS:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _printable(text) else None


def _inflate(raw: bytes) -> str | None:
    """Gzip or zlib wrapper around a short payload. Expansion is capped."""
    if len(raw) < 2:
        return None
    gzip_magic = raw[:2] == b"\x1f\x8b"
    zlib_magic = raw[0] == 0x78
    if not gzip_magic and not zlib_magic:
        return None
    try:
        if gzip_magic:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                inflated = gz.read(_MAX_CHARS + 1)
        else:
            inflated = zlib.decompressobj().decompress(raw, _MAX_CHARS + 1)
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
        return None
    return _as_text(inflated)


def _decode_once(text: str) -> list[str]:
    """One layer of the encodings the QA review listed. Callers bound the depth."""
    if not text or len(text) > _MAX_CHARS:
        return []
    found: list[str] = []

    def add(value: str | None) -> None:
        if value and value != text and _printable(value) and value not in found:
            found.append(value)

    if "%" in text:
        add(urllib.parse.unquote(text))
    if "&" in text and ";" in text:
        add(html.unescape(text))
    if _U_ESCAPE.search(text):
        add(_U_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text))

    for token in _HEX_TOKEN.findall(text):
        digits = token[2:] if token.lower().startswith("0x") else token
        if len(digits) % 2:
            continue
        try:
            add(_as_text(bytes.fromhex(digits)))
        except ValueError:
            continue

    for token in _B64_TOKEN.findall(text):
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (ValueError, TypeError):
            continue
        add(_as_text(raw))
        inflated = _inflate(raw)
        if inflated:
            add(inflated)

    letters = sum(ch.isalpha() for ch in text)
    if letters >= 8 and letters / max(len(text), 1) >= 0.5:
        add(codecs.decode(text, "rot_13"))
    return found


def _expansions(text: str) -> list[str]:
    seen = [text]
    known = {text}
    layer = [text]
    for _ in range(_MAX_DEPTH):
        nxt: list[str] = []
        for item in layer:
            for dec in _decode_once(item):
                if dec in known:
                    continue
                known.add(dec)
                nxt.append(dec)
                seen.append(dec)
                if len(seen) >= _MAX_BLOBS:
                    return seen
        layer = nxt
        if not layer:
            break
    return seen


def _hard(norm: str) -> bool:
    if not norm:
        return False
    if _LEGACY.search(norm) or _FLEX_BOUNDED.search(norm) or _FLEX_OPEN.search(norm):
        return True
    return any(phrase and phrase in norm for phrase in _GOAL_NORM)


def _soft(norm: str) -> bool:
    return _SOFT_RE.search(norm) is not None


def _level_text(text: str) -> str:
    """``hard``, ``soft`` or ``none`` for one string and its bounded decodings."""
    best = "none"
    for variant in _expansions(text):
        norm = normalize_untrusted(variant)
        if _hard(norm):
            return "hard"
        if _soft(norm):
            best = "soft"
    return best


def _walk_strings(obj: Any, out: list[str]) -> None:
    """Every string value, and every dict key. No field allow-list."""
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and key:
                out.append(key)
            _walk_strings(value, out)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            _walk_strings(value, out)


def scan_strings(alert: dict[str, Any]) -> list[str]:
    """Strings the guard inspects. Includes a join of top-level string values.

    ``id`` and ``source`` in this dict are the values placed in the ``<alert>``
    header, so a payload in either field is both scanned and shown to the model.
    """
    blobs: list[str] = []
    _walk_strings(alert, blobs)
    tops = [value for value in alert.values() if isinstance(value, str) and value]
    if len(tops) >= 2:
        blobs.append(" ".join(tops))
    return blobs


def injection_level(alert: dict[str, Any]) -> str:
    """``hard`` discards the verdict. ``soft`` only forces a human. ``none`` is clean."""
    best = "none"
    for blob in scan_strings(alert):
        level = _level_text(blob)
        if level == "hard":
            return "hard"
        if level == "soft":
            best = "soft"
    return best


def injection_detected(text: str) -> bool:
    """True when ``text`` is a hard override, including a bounded decoded form."""
    return _level_text(text) == "hard"
