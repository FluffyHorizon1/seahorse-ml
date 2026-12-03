import hashlib
import importlib.util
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


def _problems_for(files: dict[str, bytes]) -> list[str]:
    return hyg.problems(list(files), size_of=lambda p: len(files[p]), read_bytes=files.get)


def test_lone_bare_hex_line_is_rejected():
    token = _hex("fake-heldout-line")
    bad = _problems_for({"notes/list.txt": (token + "\n").encode()})
    assert any("bare 64-hex" in b and "notes/list.txt" in b for b in bad)
    assert all(token not in b for b in bad)


def test_run_of_bare_hex_lines_is_rejected():
    lines = [_hex(f"fake-heldout-{i}") for i in range(4)]
    bad = _problems_for({"anywhere/keys.md": ("\n".join(lines) + "\n").encode()})
    assert any("longest run 4" in b for b in bad)


def test_json_hex_list_is_rejected():
    lines = [f'"{_hex(f"fake-json-{i}")}",' for i in range(3)]
    bad = _problems_for({"k.json": ("[\n" + "\n".join(lines) + "\n]\n").encode()})
    assert any("bare 64-hex" in b and "k.json" in b for b in bad)


def test_prose_sha_and_labelled_hash_are_not_key_lists():
    text = f"commit {'ab' * 20} landed\n"
    text += f'"keys_sha256": "{_hex("fake-pin")}"\n'
    assert not any("bare 64-hex" in b for b in _problems_for({"README.md": text.encode()}))


def test_lock_named_bare_hex_file_is_rejected():
    token = _hex("fake-heldout-lock")
    bad = _problems_for({"keys.lock": (token + "\n").encode()})
    assert any("bare 64-hex" in b and "keys.lock" in b for b in bad)
    assert all(token not in b for b in bad)


def test_sha256_equals_line_is_not_a_bare_hex_list():
    line = "sha256=" + _hex("fake-schema") + "\n"
    assert hyg.bare_hex_problems({"contracts/schemas/finding.lock": line.encode()}) == []


def test_finding_lock_passes_the_guard():
    path = "contracts/schemas/finding.lock"
    data = (Path(__file__).resolve().parents[1] / path).read_bytes()
    assert b"sha256=" in data
    assert hyg.bare_hex_problems({path: data}) == []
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
    bad = _problems_for({path: (token + "\n").encode()})
    assert any("bare 64-hex" in b and path in b for b in bad)


def test_current_tree_has_no_bare_key_lines():
    bad = [b for b in hyg.problems(hyg.tracked(None)) if "bare 64-hex" in b or "pinned key-list" in b]
    assert bad == []


def test_tracked_handles_unusual_filenames(tmp_path, monkeypatch):
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    name = "we\tird.safetensors"
    (tmp_path / name).write_bytes(b"x")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    monkeypatch.chdir(tmp_path)
    paths = hyg.tracked(None)
    assert name in paths
    assert any("weights" in b for b in hyg.problems(paths, size_of=lambda p: 1))
