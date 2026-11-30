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
    sizes = {"tests/fixtures/mini.jsonl": 2000, "tests/fixtures/mini-attack.json": 5000}
    assert hyg.problems(list(sizes), size_of=sizes.get) == []
