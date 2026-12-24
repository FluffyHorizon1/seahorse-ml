"""Read-only environment check for the NPU / integrated-GPU inference track.

Prints one JSON object with counts and flags only: OS family, Python version, CPU count,
total and available RAM (MiB) where the standard library can read them, and whether
optional accelerator runtimes are installed. Optional runtimes are detected with
`importlib.util.find_spec` and are not imported, unless `--probe-devices` is passed.
With that flag the OpenVINO runtime is imported and asked for its device list; only
counts per device class (CPU, GPU, NPU, other) are reported, never device names.

The check makes no network calls, writes no files, and never reports host names, user
names, absolute paths, environment variables or secrets.

Usage:
    python scripts/npu_env_check.py [--probe-devices]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import sys
from collections.abc import Callable, Iterable
from typing import Any

SCHEMA_VERSION = 1
# Optional accelerator runtimes, keyed by import name. Presence only; nothing is imported by default.
OPTIONAL_RUNTIMES = ("openvino", "onnxruntime")
DEVICE_CLASSES = ("CPU", "GPU", "NPU")
_MIB = 1024 * 1024


def os_family(system: str | None = None) -> str:
    """Coarse OS family. Never the host name, kernel build string or distribution name."""
    name = (platform.system() if system is None else system).strip().lower()
    if name in {"linux", "windows", "darwin"}:
        return name
    return "other" if name else "unknown"


def python_info() -> dict[str, Any]:
    major, minor, micro = sys.version_info[:3]
    return {"major": major, "minor": minor, "micro": micro, "at_least_3_10": (major, minor) >= (3, 10)}


def _read_proc_meminfo(path: str = "/proc/meminfo") -> dict[str, int]:
    values: dict[str, int] = {}
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            for line in fh:
                key, _, rest = line.partition(":")
                parts = rest.split()
                if parts and parts[0].isdigit():
                    values[key.strip()] = int(parts[0]) * 1024  # meminfo reports KiB
    except OSError:
        return {}
    return values


def _windows_memory() -> tuple[int | None, int | None]:
    try:
        import ctypes

        class _Status(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = _Status()
        status.dwLength = ctypes.sizeof(_Status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
            return None, None
        return int(status.ullTotalPhys), int(status.ullAvailPhys)
    except Exception:  # noqa: BLE001 - any failure just means "not obtainable"
        return None, None


def _sysconf_total() -> int | None:
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
    except (AttributeError, OSError, ValueError):
        return None
    if pages > 0 and size > 0:
        return pages * size
    return None


def memory_info(family: str | None = None) -> dict[str, int | None]:
    """Total and available physical RAM in MiB, or None where not obtainable portably."""
    family = os_family() if family is None else family
    total: int | None = None
    avail: int | None = None
    if family == "linux":
        info = _read_proc_meminfo()
        total = info.get("MemTotal")
        avail = info.get("MemAvailable")
    elif family == "windows":
        total, avail = _windows_memory()
    if total is None:
        total = _sysconf_total()
    return {
        "total_mib": None if total is None else total // _MIB,
        "available_mib": None if avail is None else avail // _MIB,
    }


def runtime_present(name: str, find_spec: Callable[[str], Any] | None = None) -> bool:
    """True when an optional runtime can be found, without importing it."""
    finder = importlib.util.find_spec if find_spec is None else find_spec
    try:
        return finder(name) is not None
    except Exception:  # noqa: BLE001 - a broken install counts as not present
        return False


def classify_devices(devices: Iterable[Any]) -> dict[str, int]:
    """Count devices per class. Device names such as `GPU.0` are reduced to their class."""
    counts = {key.lower(): 0 for key in DEVICE_CLASSES}
    counts["other"] = 0
    for device in devices:
        head = str(device).split(".", 1)[0].strip().upper()
        counts[head.lower() if head in DEVICE_CLASSES else "other"] += 1
    counts["total"] = sum(counts.values())
    return counts


def probe_openvino_devices(importer: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Import OpenVINO and count visible devices. Any failure is reported as a flag only."""
    try:
        if importer is None:
            import openvino  # noqa: PLC0415 - opt-in import, kept out of module import time

            core = openvino.Core()
        else:
            core = importer()
        devices = list(core.available_devices)
    except Exception:  # noqa: BLE001 - never echo error text, which may contain paths
        return {"probed": True, "ok": False}
    counts = classify_devices(devices)
    return {
        "probed": True,
        "ok": True,
        "device_counts": counts,
        "gpu_visible": counts["gpu"] > 0,
        "npu_visible": counts["npu"] > 0,
    }


def collect(
    *,
    probe_devices: bool = False,
    find_spec: Callable[[str], Any] | None = None,
    importer: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    family = os_family()
    runtimes = {name: runtime_present(name, find_spec) for name in OPTIONAL_RUNTIMES}
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "os_family": family,
        "python": python_info(),
        "cpu_count": os.cpu_count(),
        "memory": memory_info(family),
        "runtimes_importable": runtimes,
    }
    if not probe_devices:
        report["openvino_devices"] = {"probed": False}
    elif not runtimes["openvino"]:
        report["openvino_devices"] = {"probed": False, "reason": "openvino_not_importable"}
    else:
        report["openvino_devices"] = probe_openvino_devices(importer)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only NPU / integrated-GPU environment check (JSON output).")
    parser.add_argument(
        "--probe-devices",
        action="store_true",
        help="import the OpenVINO runtime (if installed) and count visible devices by class",
    )
    args = parser.parse_args(argv)
    print(json.dumps(collect(probe_devices=args.probe_devices), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
