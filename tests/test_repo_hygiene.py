import base64
import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("hyg", Path(__file__).resolve().parents[1] / "scripts" / "check_repo_hygiene.py")
hyg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hyg)


def test_flags_weights_data_and_big_files():
    sizes = {"a.py": 10, "big.txt": 11 * 1024 * 1024, "m.safetensors": 5, "d/x.jsonl": 5, "datasets/notes.md": 5}
    bad = hyg.problems(list(sizes), size_of=sizes.get)
    assert not any(b.startswith("a.py") for b in bad)
    for p in ("big.txt", "m.safetensors", "d/x.jsonl", "datasets/notes.md"):
        assert any(b.startswith(p) for b in bad), p


def test_small_fixtures_allowed():
    sizes = {
        "tests/fixtures/mini.jsonl": 2000,
        "tests/fixtures/mini-attack.json": 5000,
        "eval/frozen/public-v1/alerts.jsonl": 2000,
    }
    assert hyg.problems(list(sizes), size_of=sizes.get) == []
    blocked = {"eval/other/alerts.jsonl": 2000}
    assert any(b.startswith("eval/other/alerts.jsonl") for b in hyg.problems(list(blocked), size_of=blocked.get))


def test_heldout_tracks_only_ignore_readme_and_pin():
    sizes = {
        "eval/heldout/.gitignore": 40,
        "eval/heldout/README.md": 200,
        "eval/heldout/pin.json": 180,
        "eval/heldout/local/keys.txt": 80,
        "eval/heldout/v3f_test_redteam_keys_post_cut.txt": 80,
    }
    bad = hyg.problems(list(sizes), size_of=sizes.get)
    for allowed in ("eval/heldout/.gitignore", "eval/heldout/README.md", "eval/heldout/pin.json"):
        assert not any(b.startswith(allowed) for b in bad), allowed
    assert any(b.startswith("eval/heldout/local/keys.txt") for b in bad)
    assert any("may only track" in b for b in bad if b.startswith("eval/heldout/v3f_test_redteam_keys_post_cut.txt"))


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _problems_for(files: dict[str, bytes], **kw) -> list[str]:
    kw.setdefault("hex_allow", set())
    return hyg.problems(list(files), size_of=lambda p: len(files[p]), read_bytes=files.get, **kw)


def _rejects(name: str, body: bytes) -> list[str]:
    bad = _problems_for({name: body})
    assert any("non-allowlisted 64-hex" in b and name in b for b in bad)
    return bad


def test_lone_bare_hex_line_is_rejected():
    token = _hex("fake-heldout-line")
    bad = _rejects("notes/list.txt", (token + "\n").encode())
    assert all(token not in b for b in bad)


def test_run_of_bare_hex_lines_is_rejected():
    lines = [_hex(f"fake-heldout-{i}") for i in range(4)]
    bad = _rejects("anywhere/keys.md", ("\n".join(lines) + "\n").encode())
    assert any("4 non-allowlisted" in b for b in bad)


def test_json_hex_list_is_rejected():
    lines = [f'"{_hex(f"fake-json-{i}")}",' for i in range(3)]
    _rejects("k.json", ("[\n" + "\n".join(lines) + "\n]\n").encode())


_FORMATS = {
    "prose": "the value {t} is not a pin",
    "json": '{{"key": "{t}"}}',
    "yaml": "key: {t}",
    "table": "| cell | {t} |",
    "python": 'k = "{t}"',
    "prefix": "0x{t}",
    "comment": "{t}  # note",
}


def test_synthetic_token_is_rejected_in_each_format():
    token = _hex("fake-heldout-formats")
    samples = {name: body.format(t=token) + "\n" for name, body in _FORMATS.items()}
    samples["split"] = token[:32] + "\n" + token[32:] + "\n"
    for name, body in samples.items():
        bad = _rejects(f"samples/{name}.txt", body.encode())
        assert all(token not in b for b in bad)


def _urlsafe_raw() -> bytes:
    for i in range(256):
        raw = hashlib.sha256(f"fake-urlsafe-{i}".encode()).digest()
        encoded = base64.urlsafe_b64encode(raw).decode()
        if ("-" in encoded or "_" in encoded) and any(ch.isupper() for ch in encoded) and any(ch.islower() for ch in encoded):
            return raw
    raise AssertionError("no urlsafe sample")


def test_base64_32_byte_token_is_rejected():
    raw = hashlib.sha256(b"fake-b64-key").digest()
    samples = {
        "std-pad": base64.b64encode(raw).decode(),
        "std-nopad": base64.b64encode(raw).decode().rstrip("="),
    }
    url = base64.urlsafe_b64encode(_urlsafe_raw()).decode()
    samples["url-pad"] = url
    samples["url-nopad"] = url.rstrip("=")
    assert any(ch in url for ch in "-_")
    snake = "def " + ("a_" + "b" * 41) + "():\n"
    assert hyg.b64_32_count(snake) == 0
    for name, token in samples.items():
        body = f"blob {token}\n".encode()
        bad = _problems_for({f"{name}.txt": body})
        assert any("base64 32-byte" in b and name in b for b in bad)
        assert all(token not in b for b in bad)


def test_git_sha_is_not_a_64_hex_token():
    text = f"commit {'ab' * 20} landed\n"
    bad = _problems_for({"README.md": text.encode()})
    assert not any("64-hex" in b or "base64" in b or "undecodable" in b for b in bad)


def test_lock_named_bare_hex_file_is_rejected():
    token = _hex("fake-heldout-lock")
    bad = _rejects("keys.lock", (token + "\n").encode())
    assert all(token not in b for b in bad)


def test_sha256_equals_prefix_still_contains_a_token():
    token = _hex("fake-schema")
    bad = _rejects("contracts/schemas/finding.lock", f"sha256={token}\n".encode())
    assert all(token not in b for b in bad)


def test_finding_lock_passes_the_guard():
    path = "contracts/schemas/finding.lock"
    data = (Path(__file__).resolve().parents[1] / path).read_bytes()
    assert b"sha256=" in data
    assert hyg.content_problems({path: data}) == []
    assert hyg.pinned_list_problems({path: data}, hyg.load_pin_keys_sha256()) == []


def test_table_and_labelled_forms_match_a_pinned_fake_list():
    tokens = [_hex(f"fake-heldout-{i}") for i in range(4)]
    pinned = hyg.key_list_sha256(tokens)
    table = "\n".join(f"| row | {tok.upper()} |" for tok in reversed(tokens)) + "\n"
    labelled = "\n".join(f"key: {tok}" for tok in tokens) + "\n"
    other = "\n".join(f"key: {_hex(f'other-{i}')}" for i in range(4)) + "\n"

    def _flagged(name: str, body: str) -> list[str]:
        encoded = body.encode()
        return hyg.problems([name], size_of=lambda _p: len(encoded), read_bytes={name: encoded}.get, pin_keys_sha256=pinned)

    for name, body in (("notes/table.md", table), ("notes/labelled.txt", labelled)):
        bad = _flagged(name, body)
        assert any("pinned key-list" in b and name in b for b in bad), name
        assert all(tok not in b for b in bad for tok in tokens)
    untouched = hyg.problems(
        ["notes/other.txt"],
        size_of=lambda p: len(other),
        read_bytes={"notes/other.txt": other.encode()}.get,
        pin_keys_sha256=pinned,
    )
    assert not any("pinned key-list" in b for b in untouched)


def test_known_hash_file_is_not_a_blanket_allowance():
    token = _hex("not-the-registered-body-file")
    path = "eval/frozen/public-v1/body_sha256.txt"
    bad = _rejects(path, (token + "\n").encode())
    assert all(token not in b for b in bad)


def test_utf8_bom_and_utf16_are_scanned():
    token = _hex("fake-bom")
    bom = b"\xef\xbb\xbf" + f"value {token}\n".encode()
    utf16 = f"value {token}\n".encode("utf-16")
    for name, data in (("bom.txt", bom), ("wide.txt", utf16)):
        bad = hyg.content_problems({name: data}, hex_allow=set())
        assert any("non-allowlisted 64-hex" in b and name in b for b in bad)
        assert all(token not in b for b in bad)


def test_undecodable_fails_unless_the_path_is_allowlisted():
    blob = b"\xff\x00\x80\xff"
    bad = hyg.content_problems({"x.bin": blob}, hex_allow=set(), binary_allow=frozenset())
    assert any("undecodable" in b and "x.bin" in b for b in bad)
    assert hyg.content_problems({"x.bin": blob}, hex_allow=set(), binary_allow=frozenset({"x.bin"})) == []


def test_each_hex_allowlist_entry_is_needed():
    allow = hyg.load_hex_allow()
    assert allow
    root = Path(__file__).resolve().parents[1]
    by_path: dict[str, bytes] = {}
    for path, _digest in allow:
        by_path.setdefault(path, (root / path).read_bytes())
    for path, digest in allow:
        text = hyg.decode_tracked(by_path[path])
        assert digest in hyg.hex_tokens(text)
        reduced = allow - {(path, digest)}
        bad = hyg.content_problems({path: by_path[path]}, hex_allow=reduced)
        assert any(b.startswith(path + ":") and "non-allowlisted 64-hex" in b for b in bad)


def _allowlist_bad(doc: dict, files: dict[str, bytes]) -> list[str]:
    raw = json.dumps(doc).encode()
    paths = set(files) | {hyg.ALLOWLIST_REL}
    pairs, bad = hyg.allowlist_problems(raw, paths, files.get)
    values = {val for _path, val in pairs}
    bad.extend(hyg.content_problems({hyg.ALLOWLIST_REL: raw}, hex_allow=pairs, allowlist_values=values))
    return bad


def test_allowlist_rejects_a_stray_field():
    token = _hex("allow-stray-field")
    doc = {"README.md": [token], "_note": "not a list"}
    bad = _allowlist_bad(doc, {"README.md": f"pin {token}\n".encode()})
    assert any("extra allowlist field" in b for b in bad)
    assert all(token not in b for b in bad)


def test_allowlist_rejects_a_made_up_path():
    token = _hex("allow-missing-path")
    bad = _allowlist_bad({"no/such/keys.txt": [token]}, {})
    assert any("not tracked" in b for b in bad)
    assert any("non-allowlisted 64-hex" in b and hyg.ALLOWLIST_REL in b for b in bad)
    assert all(token not in b for b in bad)


def test_allowlist_rejects_a_value_missing_from_the_file():
    token = _hex("allow-not-in-file")
    present = _hex("allow-present")
    doc = {"README.md": [present, token]}
    bad = _allowlist_bad(doc, {"README.md": f"pin {present}\n".encode()})
    assert any("unmatched allowlist entry" in b for b in bad)
    assert any("1 non-allowlisted 64-hex" in b for b in bad)
    assert all(token not in b and present not in b for b in bad)


def test_allowlist_file_rejects_a_real_shaped_key():
    token = _hex("allow-file-itself")
    bad = _allowlist_bad({"_note": token}, {})
    assert any("extra allowlist field" in b for b in bad)
    assert any("1 non-allowlisted 64-hex" in b and hyg.ALLOWLIST_REL in b for b in bad)
    assert all(token not in b for b in bad)


def test_nul_bytes_fail_loudly():
    token = _hex("fake-nul")
    text = f"value {token}\n"
    samples = {
        "utf16-le.txt": text.encode("utf-16-le"),
        "utf16-be.txt": text.encode("utf-16-be"),
        "utf32-le.txt": text.encode("utf-32-le"),
        "utf32-be.txt": text.encode("utf-32-be"),
        "interleaved.txt": "".join(ch + "\x00" for ch in text).encode("ascii"),
    }
    for name, data in samples.items():
        assert b"\x00" in data
        bad = hyg.content_problems({name: data}, hex_allow=set())
        assert any("NUL byte" in b and b.startswith(name + ":") for b in bad), name
        assert all(token not in b for b in bad)
    bom = text.encode("utf-32")
    scanned = hyg.content_problems({"utf32-bom.txt": bom}, hex_allow=set())
    assert any("non-allowlisted 64-hex" in b and "utf32-bom.txt" in b for b in scanned)
    assert all(token not in b for b in scanned)
    assert hyg.content_problems({"x.bin": b"a\x00b"}, hex_allow=set(), binary_allow=frozenset({"x.bin"})) == []


def test_current_tree_passes_the_content_guard():
    marks = ("64-hex", "pinned key-list", "base64", "undecodable", "NUL", "allowlist")
    bad = [b for b in hyg.problems(hyg.tracked(None)) if any(mark in b for mark in marks)]
    assert bad == []


def test_tracked_handles_unusual_filenames(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    name = "we\tird.safetensors"
    (tmp_path / name).write_bytes(b"x")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    monkeypatch.chdir(tmp_path)
    paths = hyg.tracked(None)
    assert name in paths
    assert any("weights" in b for b in hyg.problems(paths, size_of=lambda p: 1))
