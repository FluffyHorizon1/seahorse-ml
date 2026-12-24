"""CPU-only tests for scripts/npu_env_check.py. No network, no GPU/NPU, no optional runtimes."""

from __future__ import annotations

import getpass
import importlib.util
import json
import platform
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "npu_env_check.py"

spec = importlib.util.spec_from_file_location("npu_env_check", SCRIPT)
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)


class _FakeCore:
    def __init__(self, devices):
        self.available_devices = devices


def _no_runtimes(_name):
    return None


def _all_runtimes(_name):
    return object()


def test_import_uses_stdlib_only_and_no_optional_runtime():
    before = set(sys.modules)
    fresh = importlib.util.spec_from_file_location("npu_env_check_fresh", SCRIPT)
    module = importlib.util.module_from_spec(fresh)
    fresh.loader.exec_module(module)
    loaded = set(sys.modules) - before
    assert "openvino" not in loaded
    assert "onnxruntime" not in loaded


@pytest.mark.parametrize(
    ("system", "expected"),
    [("Linux", "linux"), ("Windows", "windows"), ("Darwin", "darwin"), ("FreeBSD", "other"), ("", "unknown")],
)
def test_os_family_is_coarse(system, expected):
    assert chk.os_family(system) == expected


def test_proc_meminfo_parsing(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:        8000000 kB\nMemFree:  100 kB\nMemAvailable:    2000000 kB\n", encoding="ascii")
    values = chk._read_proc_meminfo(str(meminfo))
    assert values["MemTotal"] == 8000000 * 1024
    assert values["MemAvailable"] == 2000000 * 1024


def test_proc_meminfo_missing_file_is_empty(tmp_path):
    assert chk._read_proc_meminfo(str(tmp_path / "absent")) == {}


def test_memory_linux_uses_meminfo(monkeypatch):
    monkeypatch.setattr(chk, "_read_proc_meminfo", lambda: {"MemTotal": 4096 * chk._MIB, "MemAvailable": 1024 * chk._MIB})
    assert chk.memory_info("linux") == {"total_mib": 4096, "available_mib": 1024}


def test_memory_windows_uses_probe(monkeypatch):
    monkeypatch.setattr(chk, "_windows_memory", lambda: (8192 * chk._MIB, 2048 * chk._MIB))
    assert chk.memory_info("windows") == {"total_mib": 8192, "available_mib": 2048}


def test_memory_unavailable_reports_none(monkeypatch):
    monkeypatch.setattr(chk, "_read_proc_meminfo", dict)
    monkeypatch.setattr(chk, "_windows_memory", lambda: (None, None))
    monkeypatch.setattr(chk, "_sysconf_total", lambda: None)
    assert chk.memory_info("other") == {"total_mib": None, "available_mib": None}


def test_memory_falls_back_to_sysconf_for_total(monkeypatch):
    monkeypatch.setattr(chk, "_sysconf_total", lambda: 2048 * chk._MIB)
    assert chk.memory_info("darwin") == {"total_mib": 2048, "available_mib": None}


def test_runtime_present_uses_find_spec_and_swallows_errors():
    assert chk.runtime_present("openvino", _all_runtimes) is True
    assert chk.runtime_present("openvino", _no_runtimes) is False

    def broken(_name):
        raise ImportError("boom")

    assert chk.runtime_present("openvino", broken) is False


def test_default_report_does_not_probe_or_import(monkeypatch):
    def fail(*_a, **_k):
        raise AssertionError("device probe must not run without --probe-devices")

    monkeypatch.setattr(chk, "probe_openvino_devices", fail)
    report = chk.collect(find_spec=_all_runtimes)
    assert report["openvino_devices"] == {"probed": False}
    assert report["runtimes_importable"] == {"openvino": True, "onnxruntime": True}


def test_probe_skipped_when_runtime_missing(monkeypatch):
    monkeypatch.setattr(chk, "probe_openvino_devices", lambda *a, **k: pytest.fail("must not probe"))
    report = chk.collect(probe_devices=True, find_spec=_no_runtimes)
    assert report["openvino_devices"] == {"probed": False, "reason": "openvino_not_importable"}


def test_probe_counts_devices_by_class_only():
    core = _FakeCore(["CPU", "GPU.0", "GPU.1", "NPU", "GNA", "secret-device-name"])
    report = chk.collect(probe_devices=True, find_spec=_all_runtimes, importer=lambda: core)
    devices = report["openvino_devices"]
    assert devices["ok"] is True
    assert devices["device_counts"] == {"cpu": 1, "gpu": 2, "npu": 1, "other": 2, "total": 6}
    assert devices["gpu_visible"] is True and devices["npu_visible"] is True
    text = json.dumps(report)
    assert "secret-device-name" not in text and "GNA" not in text and "GPU.0" not in text


def test_probe_failure_is_a_flag_without_error_text():
    def broken():
        raise RuntimeError("/home/someone/private/path failed")

    report = chk.collect(probe_devices=True, find_spec=_all_runtimes, importer=broken)
    assert report["openvino_devices"] == {"probed": True, "ok": False}
    assert "private" not in json.dumps(report)


def test_classify_empty():
    assert chk.classify_devices([]) == {"cpu": 0, "gpu": 0, "npu": 0, "other": 0, "total": 0}


def _walk(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item)
    else:
        yield node


def test_cli_output_has_only_counts_and_flags(capsys, monkeypatch):
    monkeypatch.setattr(chk.importlib.util, "find_spec", _no_runtimes)
    assert chk.main([]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    expected = {"schema_version", "os_family", "python", "cpu_count", "memory", "runtimes_importable", "openvino_devices"}
    assert set(report) == expected
    for leaf in _walk(report):
        assert leaf is None or isinstance(leaf, (bool, int, str))
        if isinstance(leaf, str):
            assert "/" not in leaf and "\\" not in leaf
    for sensitive in (socket.gethostname(), platform.node(), str(ROOT), str(Path.home())):
        if sensitive:
            assert sensitive not in out
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name available in this environment
        user = ""
    if user:
        assert user not in out


def test_cli_makes_no_network_calls(monkeypatch, capsys):
    def no_network(*_a, **_k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    assert chk.main(["--probe-devices"]) == 0
    json.loads(capsys.readouterr().out)
