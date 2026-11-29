"""Tiny synthetic data set in LANL cyber1's exact schema, for tests and dry runs. Contains NO real LANL data."""

from __future__ import annotations

import gzip
import random
from pathlib import Path


def make_fixture(out_dir: str | Path, seed: int = 7, n_seconds: int = 20_000, gz: bool = True) -> Path:
    rng = random.Random(seed)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    comps = [f"C{i}" for i in range(1, 61)]
    users = [f"U{i}" for i in range(1, 41)]
    procs = [f"P{i}" for i in range(1, 31)]
    auth_types = ["Negotiate", "Kerberos", "NTLM", "?"]
    logon_types = ["Network", "Service", "Batch", "Interactive", "?"]
    orient = ["LogOn", "LogOff", "TGS", "TGT", "AuthMap"]

    auth, redteam, proc, flows, dns = [], [], [], [], []
    attacker = "C17693"
    for t in range(1, n_seconds + 1, 7):
        for _ in range(rng.randint(0, 2)):
            sc, dc = rng.choice(comps), rng.choice(comps)
            u = rng.choice(users)
            line = (
                f"{t},{u}@DOM1,{u}@DOM1,{sc},{dc},{rng.choice(auth_types)},{rng.choice(logon_types)},"
                f"{rng.choice(orient)},{'Success' if rng.random() < 0.95 else 'Fail'}"
            )
            auth.append(line)
            if rng.random() < 0.05:  # byte-identical duplicate, as in the real data
                auth.append(line)
        if rng.random() < 0.4:
            c = rng.choice(comps)
            auth.append(f"{t},{c}$@DOM1,SYSTEM@{c},{c},{c},Negotiate,Service,LogOn,Success")
        if rng.random() < 0.02:  # red-team lateral movement, mirrored into auth like LANL
            u, dc = rng.choice(users), rng.choice(comps)
            auth.append(f"{t},{u}@DOM1,{u}@DOM1,{attacker},{dc},NTLM,Network,LogOn,Success")
            redteam.append(f"{t},{u}@DOM1,{attacker},{dc}")
        if rng.random() < 0.5:
            c = rng.choice(comps + [attacker])
            proc.append(f"{t},{c}$@DOM1,{c},{rng.choice(procs)},{rng.choice(['Start', 'End'])}")
        if rng.random() < 0.5:
            s, d = rng.choice(comps + [attacker]), rng.choice(comps)
            flows.append(
                f"{t},{rng.randint(0, 30)},{s},N{rng.randint(1, 9999)},{d},{rng.choice(['443', '80', 'N46'])},6,"
                f"{rng.randint(1, 50)},{rng.randint(40, 9000)}"
            )
        if rng.random() < 0.3:
            dns.append(f"{t},{rng.choice(comps + [attacker])},{rng.choice(comps)}")
    auth.append("not,a,valid,line")  # one malformed line to exercise the reader's accounting
    for name, rows in (("auth", auth), ("redteam", redteam), ("proc", proc), ("flows", flows), ("dns", dns)):
        data = ("\n".join(rows) + "\n").encode("utf-8")
        if gz:
            # mtime=0 so the .gz bytes (and therefore source hashes) are reproducible
            with open(out / f"{name}.txt.gz", "wb") as fh, gzip.GzipFile(fileobj=fh, mode="wb", mtime=0) as g:
                g.write(data)
        else:
            (out / f"{name}.txt").write_bytes(data)
    return out
