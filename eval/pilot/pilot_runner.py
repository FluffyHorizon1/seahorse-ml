"""Triton QA PILOT runner (stdlib only). Posts pre-rendered requests to the CPU local model runtime ONLY.

usage: python pilot_runner.py --url <chat-url> --stages smoke[,stage1,remainder] [--dir .]
The chat URL may also be set with TRITON_PILOT_URL. Resumable: skips alert_ids already in predictions.jsonl.
Stop: create a file named STOP in --dir (or kill PID in runner.pid).
RAM guard: checks free physical RAM every 15 s and before each request; < 8 GB -> stop immediately (os._exit).
"""

import argparse
import ctypes
import json
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

MIN_FREE_GB = 8.0
CONCURRENCY = 2


class MEMORYSTATUSEX(ctypes.Structure):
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


def free_gb():
    s = MEMORYSTATUSEX()
    s.dwLength = ctypes.sizeof(s)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
    return s.ullAvailPhys / 2**30


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stages", required=True)
    ap.add_argument("--url", default=os.environ.get("TRITON_PILOT_URL"), help="local model runtime chat URL")
    ap.add_argument("--dir", default=os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args()
    if not a.url:
        ap.error("pass --url or set TRITON_PILOT_URL")
    url = a.url
    d = a.dir
    stages = set(a.stages.split(","))
    pred_p, log_p, st_p = (os.path.join(d, n) for n in ("predictions.jsonl", "runner.log", "status.json"))
    with open(os.path.join(d, "runner.pid"), "w") as f:
        f.write(str(os.getpid()))
    done = set()
    if os.path.exists(pred_p):
        for l in open(pred_p, encoding="utf-8"):
            try:
                done.add(json.loads(l)["alert_id"])
            except Exception:
                pass
    todo = [
        q
        for q in (json.loads(l) for l in open(os.path.join(d, "requests.jsonl"), encoding="utf-8"))
        if q["stage"] in stages and q["alert_id"] not in done
    ]
    lock = threading.Lock()
    st = {
        "started_utc": now(),
        "stages": sorted(stages),
        "todo_at_start": len(todo),
        "done_this_run": 0,
        "errors_this_run": 0,
        "min_free_gb": free_gb(),
        "last_free_gb": None,
        "state": "running",
        "pid": os.getpid(),
    }
    logf = open(log_p, "a", encoding="utf-8")

    def log(msg):
        with lock:
            logf.write(f"{now()} {msg}\n")
            logf.flush()

    def write_status():
        with lock:
            st["updated_utc"] = now()
            tmp = st_p + ".tmp"
            with open(tmp, "w") as f:
                json.dump(st, f, indent=1)
            os.replace(tmp, st_p)

    def guard(where):
        g = free_gb()
        with lock:
            st["last_free_gb"] = round(g, 2)
            st["min_free_gb"] = round(min(st["min_free_gb"], g), 2)
        if g < MIN_FREE_GB:
            st["state"] = f"STOPPED_RAM_GUARD free={g:.2f}GB at {where}"
            log(st["state"])
            write_status()
            logf.close()
            os._exit(3)
        if os.path.exists(os.path.join(d, "STOP")):
            st["state"] = "STOPPED_BY_STOP_FILE"
            log(st["state"])
            write_status()
            logf.close()
            os._exit(4)

    guard("start")
    log(f"start pid={os.getpid()} stages={sorted(stages)} todo={len(todo)} free={free_gb():.2f}GB")
    write_status()

    def monitor():
        while True:
            time.sleep(15)
            guard("monitor")
            write_status()

    threading.Thread(target=monitor, daemon=True).start()

    it = iter(todo)
    out = open(pred_p, "a", encoding="utf-8")

    def worker():
        while True:
            with lock:
                q = next(it, None)
            if q is None:
                return
            guard("dispatch")
            data = json.dumps(q["body"]).encode("utf-8")
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
            t0 = time.monotonic()
            rec = {"alert_id": q["alert_id"], "stage": q["stage"], "model": q["body"]["model"], "ts_utc": now()}
            try:
                with urllib.request.urlopen(req, timeout=a.timeout) as r:
                    resp = json.loads(r.read().decode("utf-8"))
                rec.update(
                    content=(resp.get("message") or {}).get("content", ""),
                    eval_count=resp.get("eval_count"),
                    prompt_eval_count=resp.get("prompt_eval_count"),
                    done_reason=resp.get("done_reason"),
                )
            except urllib.error.HTTPError as e:
                rec.update(content=None, http_error=f"HTTP {e.code}")
            except Exception as e:
                rec.update(content=None, http_error=f"{type(e).__name__}: {str(e)[:200]}")
            rec["latency_s"] = round(time.monotonic() - t0, 3)
            with lock:
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                out.flush()
                st["done_this_run"] += 1
                if rec.get("content") is None:
                    st["errors_this_run"] += 1
            if rec.get("content") is None:
                log(f"error {q['alert_id']} {rec.get('http_error')}")

    ths = [threading.Thread(target=worker) for _ in range(CONCURRENCY)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    guard("end")
    st["state"] = "finished"
    st["finished_utc"] = now()
    log(f"finished done={st['done_this_run']} errors={st['errors_this_run']} min_free={st['min_free_gb']}GB")
    write_status()


if __name__ == "__main__":
    main()
