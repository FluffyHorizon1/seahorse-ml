"""Interim guard for login telemetry the current model does not support.

The v3f evaluation found that the model almost never flags red-team logons in the
enterprise login corpus it is tested on (recall 1 of 298). Until a model that passes
that headline ships, login alerts are marked low-confidence and unsupported. The
verdict is not changed, the result schema is not changed, and the alert always needs
a human.

Normalisation (applied before any rule, so the rules cannot be bypassed by spelling):

- text: confusable skeleton: Unicode NFKD, combining marks, format and default-ignorable characters (zero-width
  space/joiner, BOM, soft hyphen, U+034F, U+3164, variation selectors, ...) removed, any decimal digit mapped to ASCII,
  Cyrillic/Greek/Armenian/IPA/small-capital homoglyphs mapped to ASCII, then casefolded and trimmed;
- keys: as text, then camelCase / PascalCase split to snake_case, any run of
  non-alphanumerics becomes ``_``, and known aliases map to one canonical name
  (for example ``AuthenticationPackageName`` -> ``auth_type``, ``TargetUserName`` -> ``dst_user``);
  trailing-window suffixes (``_1d``, ``_24hr``, ``_day``, ...) are read as ``_24h``;
- fields: a JSON-object string is parsed; nested objects are flattened (leaf key wins,
  first non-empty value kept, depth <= 4). SIEM ``detail`` is never parsed or flattened into fields: it stays a raw
  string inside ``<untrusted>``, and only rule 6 runs a keyword search on it;
- identifiers: host values drop an FQDN suffix and are uppercased (``c17693.corp.local`` ->
  ``C17693``); user values drop the domain's FQDN suffix and accept ``DOM\\user``.

Exclusion first: Chimera deception alerts (category or rule ``deception.*``, for example deception.auth.attempt and
deception.auth.credential) never fire, whatever else they carry; they already take the decoy floor (or never escalate,
for sensor health).

Rules (any one fires; the source name is not required for 1-3):

1. ``window_shape``: at least four trailing-24h window keys and at least two of the eight core
   login keys (user, dst_user, src_computer, dst_computer, auth_type, logon_type,
   orientation, outcome).
2. ``login_fields``: at least two of auth_type / logon_type / orientation, and at least two
   of user / dst_user / src_computer / dst_computer (any identifier form). This covers
   Windows logon events rendered into login fields as well as the LANL corpus.
3. ``native_ids``: at least one of auth_type / logon_type / orientation, and at least two
   of (user or dst_user) / src_computer / dst_computer in the corpus's native identifier form
   (computers ``C<digits>``; users ``U<digits>@DOM<digits>``, ``C<digits>$@DOM<digits>``, or a
   well-known principal such as ``ANONYMOUS LOGON@C<digits>``).
4. ``dataset_tag``: a ``dataset`` value (fields or top level) normalised to ``lanl`` or
   ``lanl_cyber1`` (any separator).
5. ``login_source``: the normalised source is a login alias (auth, authentication,
   auth_log, login, logon, winsec, windows_security, kerberos, ntlm, ...) and at least one
   login key is present.
6. ``siem_login``: a SIEM-contract alert (``schema_version`` ``siem-alert/...``, or fields
   limited to machine_ip / description / mitre_id) whose mitre_id is T1110, T1021, T1550, T1558,
   T1556 or T1621 (any sub-technique; bare T1078 is NOT a trigger, because the iforest engine defaults
   unrelated outliers to it); or whose category / rule exactly equals a known SIEM login value
   (session login_failed / login_success / account_lockout; categories auth_failure, brute_force,
   account_lockout, bruteforce; the sshd / PAM / Windows logon rules; correlation brute_force_then_login and
   auth_brute_force); or whose category / rule / source / description, or the raw detail string, names a login
   (keyword fallback: logon, login, sign-in, Kerberos, NTLM, brute force, password spray, pass-the-hash/ticket,
   failed password, invalid user, accepted password/publickey/keyboard-interactive, sshd, account lockout, RDP,
   logon event IDs). No user / src_ip / auth_method matching is done for SIEM alerts.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

GUARDRAIL = "unsupported_auth_shape"
# Below contracts.project.ABSTAIN_FLOOR (0.5): a capped SIEM record is projected as "abstained" with a null verdict.
CONFIDENCE_CAP = 0.49
NOTE = (
    "guardrail: this login-telemetry shape is not supported by the current model version "
    "(known low recall on enterprise logon red-team activity); treat the verdict as low-confidence and review manually"
)

CORE_KEYS = ("user", "dst_user", "src_computer", "dst_computer", "auth_type", "logon_type", "orientation", "outcome")
WINDOW_KEYS = (
    "pair_seen_24h",
    "user_dst_seen_24h",
    "user_src_seen_24h",
    "user_distinct_dst_24h",
    "user_distinct_src_24h",
    "src_distinct_users_24h",
    "dst_distinct_users_24h",
    "user_logons_24h",
)
MIN_WINDOW_KEYS = 4
LOGIN_TYPE_KEYS = ("auth_type", "logon_type", "orientation")
ENTITY_KEYS = ("user", "dst_user", "src_computer", "dst_computer")
SIEM_FIELD_KEYS = frozenset({"machine_ip", "description", "mitre_id"})
# Bare T1078 is deliberately absent: the SIEM's iforest engine defaults unrelated outliers to T1078.
LOGIN_TECHNIQUES = frozenset({"T1110", "T1021", "T1550", "T1558", "T1556", "T1621"})
# Exact SIEM category / rule values that are login alerts (current and future emitters).
SIEM_LOGIN_VALUES = frozenset(
    {
        # session engine
        "login_failed", "login_success", "account_lockout",
        # categories
        "auth_failure", "brute_force", "bruteforce",
        # rules
        "ssh_failed_password", "pam_auth_failure", "sshd_invalid_user", "win_logon_failure_4625",
        "win_logon_failure_generic", "su_failed", "sshd_max_auth_exceeded", "sshd_connection_reset",
        "win_account_locked_4740", "auth_log_failed", "auth_log_lockout",
        # correlation
        "brute_force_then_login", "auth_brute_force",
    }
)  # fmt: skip
_MAX_DEPTH = 4

# Homoglyphs that normalisation leaves alone: Cyrillic, Greek, Armenian, IPA, small capitals, dotless i. Not a full UTS #39
# table (the guard is an honest-telemetry flag, not an adversarial defence); extend it here when a new case is found.
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A", "\u0435": "e", "\u0415": "E", "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P", "\u0441": "c", "\u0421": "C", "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X", "\u0456": "i", "\u0406": "I", "\u0458": "j", "\u0408": "J",
        "\u0455": "s", "\u0405": "S", "\u0501": "d", "\u04bb": "h", "\u041d": "H", "\u0422": "T",
        "\u041c": "M", "\u041a": "K", "\u0412": "B", "\u043a": "k", "\u043c": "m", "\u0442": "t",
        "\u0432": "b", "\u043d": "h", "\u0491": "r", "\u0261": "g", "\u051b": "q", "\u051d": "w",
        "\u03bf": "o", "\u039f": "O", "\u03b1": "a", "\u0391": "A", "\u0395": "E", "\u0396": "Z",
        "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u03a1": "P",
        "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
        "\u03c1": "p", "\u03c5": "u", "\u0392": "B",
        # Armenian
        "\u0578": "n", "\u0585": "o", "\u057d": "u", "\u0570": "h", "\u0566": "q",
        "\u0581": "g", "\u0582": "u", "\u0555": "O", "\u054d": "U",
        # IPA, dotless i, Latin small capitals
        "\u0251": "a", "\u0131": "i", "\u026a": "i", "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e",
        "\u0262": "g", "\u029c": "h", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l", "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o",
        "\u1d18": "p", "\u0280": "r", "\ua731": "s", "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w", "\u028f": "y",
        "\u1d22": "z", "\u0269": "i", "\u0276": "o", "\u0275": "o",
    }
)  # fmt: skip
# Default_Ignorable code points that are not category Cf/Mn (Hangul fillers, Mongolian selectors, variation selectors, ...).
_IGNORABLE = (
    frozenset({0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0})
    | frozenset(range(0x180B, 0x1810))
    | frozenset(range(0xFE00, 0xFE10))
    | frozenset(range(0xE0100, 0xE01F0))
)


def _clean(value: str) -> str:
    """Confusable skeleton (without casefolding): NFKD, drop marks, format and default-ignorable characters,
    map any decimal digit to ASCII, then map known homoglyphs to ASCII."""
    out = []
    for ch in unicodedata.normalize("NFKD", value):
        if ord(ch) in _IGNORABLE:
            continue
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me", "Cf"):
            continue
        if cat == "Nd":
            ch = str(unicodedata.digit(ch))
        out.append(ch)
    return "".join(out).translate(_CONFUSABLES)


def norm_text(value: Any) -> str | None:
    """Confusable skeleton, casefold, trim. Non-strings give None."""
    if not isinstance(value, str):
        return None
    return _clean(value).casefold().strip()


_CAMEL_1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_LETTER_DIGIT = re.compile(r"([a-z])([0-9])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_WINDOW_SUFFIX = re.compile(r"_(?:1_?d|1_?day|day|daily|24_?hr?s?|24_?hours?|24h)$")

_KEY_ALIASES = {
    "user": (
        "user",
        "username",
        "user_name",
        "src_user",
        "source_user",
        "source_user_name",
        "subject_user_name",
        "subject_user",
        "account",
        "account_name",
        "src_user_name",
    ),
    "dst_user": (
        "dst_user",
        "destination_user",
        "dest_user",
        "target_user",
        "target_user_name",
        "target_username",
        "dst_user_name",
        "destination_user_name",
    ),
    "src_computer": (
        "src_computer",
        "source_computer",
        "src_host",
        "source_host",
        "src_hostname",
        "source_hostname",
        "workstation",
        "workstation_name",
        "src_machine",
        "source_machine",
        "client_name",
        "src",
        "source_device",
    ),
    "dst_computer": (
        "dst_computer",
        "destination_computer",
        "dest_computer",
        "dst_host",
        "destination_host",
        "dst_hostname",
        "destination_hostname",
        "dst_machine",
        "target_computer",
        "target_host",
        "dst",
        "dest",
        "target_server_name",
    ),
    "auth_type": (
        "auth_type",
        "authentication_type",
        "authentication_package",
        "authentication_package_name",
        "auth_package",
        "auth_package_name",
        "package_name",
        "auth_protocol",
        "authentication_protocol",
        "auth_method",
        "auth",
    ),
    "logon_type": ("logon_type", "login_type", "log_on_type", "logon_kind", "logon"),
    "orientation": ("orientation", "auth_orientation", "logon_orientation", "auth_direction", "logon_direction"),
    "outcome": ("outcome", "auth_outcome", "logon_outcome", "auth_result", "logon_result", "event_outcome", "result", "status"),
    "dataset": ("dataset", "dataset_id", "dataset_name", "source_dataset", "corpus"),
}
_ALIAS = {alias: canon for canon, names in _KEY_ALIASES.items() for alias in names}
_SOURCE_ALIASES = frozenset(
    {
        "auth", "authentication", "auth_log", "auth_logs", "authlog", "authlogs", "login", "logins", "logon", "logons",
        "sign_in", "signin", "sign_ins", "signins", "winsec", "windows_security", "windows_security_log", "wineventlog_security",
        "win_security", "security_log", "kerberos", "ntlm", "active_directory", "ad_auth", "lanl", "lanl_cyber1", "lanl_auth",
    }
)  # fmt: skip
_DATASET_TAGS = frozenset({"lanl", "lanl_cyber1", "lanlcyber1", "lanl_cyber_1"})


def norm_key(key: Any) -> str | None:
    """Canonical key: text normalisation, camelCase split, snake_case, window suffix, alias."""
    if not isinstance(key, str):
        return None
    s = _clean(key)
    s = _CAMEL_2.sub(r"\1_\2", s)
    s = _CAMEL_1.sub(r"\1_\2", s)
    s = s.casefold()
    s = _LETTER_DIGIT.sub(r"\1_\2", s)
    s = _NON_ALNUM.sub("_", s).strip("_")
    s = re.sub(r"_(\d+)_h(?=_|$)", r"_\1h", s)  # "24_h" -> "24h"
    s = _WINDOW_SUFFIX.sub("_24h", s)
    return _ALIAS.get(s, s)


def norm_source(value: Any) -> str | None:
    s = norm_text(value)
    return None if s is None else _NON_ALNUM.sub("_", s).strip("_")


def _empty(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() == "")


def _parse_obj(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except ValueError:
                return None
            return obj if isinstance(obj, dict) else None
    return None


def flatten_fields(fields: Any) -> dict[str, Any]:
    """Canonical-key view of the alert fields (nested objects flattened, JSON strings parsed).

    SIEM ``detail`` is deliberately not an input: it stays a raw string and is never read as fields."""
    out: dict[str, Any] = {}

    def walk(obj: dict[str, Any], depth: int) -> None:
        for k, v in obj.items():
            sub = _parse_obj(v) if isinstance(v, (dict, str)) else None
            if sub is not None and depth < _MAX_DEPTH:
                walk(sub, depth + 1)
                continue
            nk = norm_key(k)
            if nk and (nk not in out or (_empty(out[nk]) and not _empty(v))):  # first NON-EMPTY value wins
                out[nk] = v

    top = _parse_obj(fields)
    if top is not None:
        walk(top, 0)
    return out


def _host(value: Any) -> str | None:
    s = norm_text(value)
    if not s:
        return None
    s = s.split(".", 1)[0] if "@" not in s else s
    return s.upper()


_COMPUTER = re.compile(r"C\d{1,10}")
_USER = re.compile(
    r"(?:U\d{1,10}|C\d{1,10}\$|ANONYMOUS LOGON|LOCAL SERVICE|NETWORK SERVICE|SYSTEM)@(?:DOM\d{1,4}|C\d{1,10})",
)


def _user(value: Any) -> str | None:
    s = norm_text(value)
    if not s:
        return None
    if "\\" in s and "@" not in s:  # DOM1\U123 -> U123@DOM1
        dom, _, name = s.partition("\\")
        s = f"{name}@{dom}"
    name, at, dom = s.partition("@")
    if at:
        s = f"{name}@{dom.split('.', 1)[0]}"
    return s.upper()


def _native_host(value: Any) -> bool:
    h = _host(value)
    return h is not None and _COMPUTER.fullmatch(h) is not None


def _native_user(value: Any) -> bool:
    u = _user(value)
    return u is not None and _USER.fullmatch(u) is not None


def _present(flat: dict[str, Any], key: str) -> bool:
    v = flat.get(key)
    return key in flat and v is not None and v != ""


# Login phrases for SIEM alerts whose mitre_id is null. Word-boundary matching on the confusable skeleton (accents and
# case removed). "_" counts as a separator for long words (login_rate) but not for short tokens (tgt_dir, auth_token).
_B0, _B1 = r"(?<![a-z0-9])", r"(?![a-z0-9])"
_S0, _S1 = r"(?<![a-z0-9_.])", r"(?![a-z0-9_])"
_LOGIN_PHRASES = (
    r"log[ _-]?(?:on|in)s?",
    r"logged[ _-]?(?:on|in)",
    r"logging[ _-]?(?:on|in)",
    r"logon|login",
    r"sign[ _-]?(?:in|on)s?|signed[ _-]?in",
    r"authenticat\w*|kerberos|kerberoast\w*|ntlm",
    r"brute[ _-]?forc\w*",
    r"password[ _-]?(?:spray|guess|brute|attack|stuff)\w*",
    r"failed[ _-]?password|invalid[ _-]user",
    r"accepted[ _-](?:password|publickey|keyboard-interactive)",
    r"(?:interactive|remote)[ _-](?:session|logon|login)",
    r"remote[ _-]desktop|terminal[ _-]services",
    r"account[ _-]lock\w*|locked[ _-]out|lockout",
    r"credential[ _-]?(?:stuffing|spray\w*|guess\w*|reuse|abuse)",
    r"impossible[ _-]travel",
    r"multi[ _-]?factor|two[ _-]?factor",
    r"one[ _-]time[ _-](?:password|code)",
    r"pass[ _-]the[ _-](?:hash|ticket)|overpass[ _-]the[ _-]hash",
    r"golden[ _-]ticket|silver[ _-]ticket",
    r"sshd",
    r"privileged[ _-]account",
    r"account[ _-](?:takeover|compromise\w*)",
    # non-English (accents are already removed by the skeleton)
    r"anmeld\w*|inicio[ _-]de[ _-]sesion|iniciar[ _-]sesion|connexion",
    r"authentification|autenticaci\w*|identifiant\w*",
    # event IDs only with an Event/EventID/EventCode prefix, so ports and dotted numbers do not match
    r"event[ _-]?(?:id|code)?[ :=#_-]*(?:4624|4625|4634|4647|4648|4740|4767|4768|4769|4771|4776)",
)
# short tokens use stricter boundaries so tgt_dir, auth_token and 10.0.4.4768 do not match
_LOGIN_TEXT = re.compile(
    _B0 + "(?:" + "|".join(_LOGIN_PHRASES) + ")s?" + _B1 + "|" + _S0 + r"(?:tgt|tgs|auth|mfa|2fa|rdp|su[ ]-)" + _S1
)
_TECHNIQUE = re.compile(r"(?<![a-z0-9])t[ ]?\d{4}(?:\.\d{3})?(?![a-z0-9])")


def _siem_shaped(alert: dict[str, Any], fields: Any) -> bool:
    sv = alert.get("schema_version")
    if isinstance(sv, str) and norm_text(sv).startswith("siem-alert/"):
        return True
    return isinstance(fields, dict) and bool(fields) and set(fields) <= SIEM_FIELD_KEYS


def _deception(alert: dict[str, Any]) -> bool:
    """Chimera deception alert: category or rule ``deception.*`` (any source spelling)."""
    for key in ("category", "rule"):
        v = norm_text(alert.get(key))
        if v and v.startswith("deception."):
            return True
    return False


def _siem_login(alert: dict[str, Any], fields: Any) -> bool:
    if not _siem_shaped(alert, fields):
        return False
    f = fields if isinstance(fields, dict) else {}
    mitre = " ".join(t for t in (norm_text(f.get("mitre_id")), norm_text(alert.get("mitre_id"))) if t)
    if any(t.replace(" ", "").split(".", 1)[0].upper() in LOGIN_TECHNIQUES for t in _TECHNIQUE.findall(mitre)):
        return True
    if any(norm_source(alert.get(k)) in SIEM_LOGIN_VALUES for k in ("category", "rule")):
        return True
    # keyword fallback; detail is searched as one raw string, never parsed
    texts = [alert.get(k) for k in ("category", "rule", "source", "description", "detail")] + [f.get("description")]
    return any(_LOGIN_TEXT.search(t) for t in (norm_text(x) for x in texts) if t)


def unsupported_auth_reason(alert: dict[str, Any]) -> str | None:
    """Return which detector rule matched, or None. Never raises on odd shapes."""
    if not isinstance(alert, dict):
        return None
    try:
        if _deception(alert):  # decoy floor applies; checked before every rule
            return None
        fields = alert.get("fields")
        flat = flatten_fields(fields)
        n_window = sum(1 for k in WINDOW_KEYS if _present(flat, k))
        n_core = sum(1 for k in CORE_KEYS if _present(flat, k))
        n_type = sum(1 for k in LOGIN_TYPE_KEYS if _present(flat, k))
        n_ent = sum(1 for k in ENTITY_KEYS if _present(flat, k))
        if n_window >= MIN_WINDOW_KEYS and n_core >= 2:
            return "window_shape"
        if n_type >= 2 and n_ent >= 2:
            return "login_fields"
        if n_type >= 1:
            hits = (
                (_native_user(flat.get("user")) or _native_user(flat.get("dst_user")))
                + _native_host(flat.get("src_computer"))
                + _native_host(flat.get("dst_computer"))
            )
            if hits >= 2:
                return "native_ids"
        for tag in (flat.get("dataset"), alert.get("dataset")):
            if norm_source(tag) in _DATASET_TAGS:
                return "dataset_tag"
        if norm_source(alert.get("source")) in _SOURCE_ALIASES and (n_core >= 1 or n_window >= 1):
            return "login_source"
        if _siem_login(alert, fields):
            return "siem_login"
    except (RecursionError, ValueError, TypeError):  # odd shapes never raise; fail towards review
        return "unparseable"
    return None


def apply_unsupported_auth(alert: dict[str, Any], out: dict[str, Any]) -> bool:
    """Cap confidence and add an analyst note when the alert is in an unsupported login shape.

    The verdict, severity and techniques are left as the model returned them. The output
    stays valid against triage-v1 (confidence in [0, 1], evidence at most 10 items).
    Returns True when the guard fired.
    """
    if unsupported_auth_reason(alert) is None:
        return False
    conf = out.get("confidence")
    if isinstance(conf, (int, float)) and not isinstance(conf, bool) and conf == conf and conf > CONFIDENCE_CAP:
        out["confidence"] = CONFIDENCE_CAP
    evidence = out.get("evidence")
    if not isinstance(evidence, list):
        evidence = []
        out["evidence"] = evidence
    if NOTE not in evidence:
        if len(evidence) >= 10:
            evidence[9] = NOTE
        else:
            evidence.append(NOTE)
    return True
