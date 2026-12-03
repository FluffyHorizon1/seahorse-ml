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
