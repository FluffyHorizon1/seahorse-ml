"""Deterministic synthetic attack generator for the primary gold eval set.

Entity namespace is DISJOINT from LANL and from training: users SYN-U<d>@SYNDOM, computers SYN-C<d>. These never
match LANL's U\\d+/C\\d+ or any train tuple, so Tech Lead's v3+ prep can hard-fail on the 'SYN-' prefix and on the
published key list. Each generated auth line uses the LANL auth schema; event keys use the lanl-cyber1-v1 scheme.

Baseline features are assigned to BREAK the training shortcuts, not to copy them: synthetic source hosts are modelled
as established hosts with a realistic (usually non-zero) src_activity_baseline and a mix of seen/new pairs, so
'src_activity_baseline == 0' and 'new pair' do not trivially mark an attack (they did on LANL red-team rows).
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from triton_eval.lanl import event_key, raw_line_hash

GENERATOR_VERSION = "1.0.0"  # semver; bump on any change to scenarios, entities or line layout
ENTITY_NAMESPACE = {
    "user_prefix": "SYN-U",
    "user_domain": "SYNDOM",
    "computer_prefix": "SYN-C",
    "reserved_regex": r"^SYN-(U|C)\d+",
}
AUTH_COLS = 9


def generator_code_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


# Each scenario: label ground truth + how many auth events + a builder of (per-event) auth tuples.
# verdict/severity/confidence/techniques/rationale are the gold label for every event the scenario emits.
@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    verdict: str
    severity: str
    confidence: float
    techniques: tuple[str, ...]
    n_events: int
    rationale: str
    tactic: str


SCENARIOS: list[Scenario] = [
    Scenario(
        "lateral_movement_valid_accounts",
        "Lateral movement with valid domain accounts",
        "malicious",
        "high",
        0.8,
        ("T1078.002", "T1021"),
        6,
        "One compromised domain account authenticates from a single source to many new destinations in minutes.",
        "lateral",
    ),
    Scenario(
        "pass_the_hash_ntlm",
        "Pass-the-hash / NTLM lateral movement",
        "malicious",
        "high",
        0.8,
        ("T1550.002", "T1021.002"),
        5,
        "NTLM network logons from a host that normally uses Kerberos, to admin shares on new hosts.",
        "lateral",
    ),
    Scenario(
        "credential_misuse_admin",
        "Stolen admin credential reused across servers",
        "malicious",
        "high",
        0.8,
        ("T1078.002", "T1021.006"),
        5,
        "A privileged account is used from an unusual source to reach servers it never reached in baseline.",
        "credential",
    ),
    Scenario(
        "brute_force_guessing",
        "Password guessing against one account",
        "malicious",
        "medium",
        0.75,
        ("T1110.001",),
        8,
        "Many failed logons for a single account from one source, then a success.",
        "bruteforce",
    ),
    Scenario(
        "password_spray",
        "Password spray across many accounts",
        "malicious",
        "medium",
        0.75,
        ("T1110.003",),
        10,
        "One source attempts a few logons each against many distinct accounts.",
        "bruteforce",
    ),
    Scenario(
        "off_hours_admin",
        "Off-hours administrator logon burst",
        "malicious",
        "medium",
        0.7,
        ("T1078.002",),
        4,
        "An admin account logs on to domain controllers at an unusual hour in a tight burst.",
        "credential",
    ),
    Scenario(
        "new_source_fanout",
        "New source host fanning out to many destinations",
        "malicious",
        "high",
        0.8,
        ("T1021", "T1078"),
        7,
        "A source host not seen before authenticates to a large number of destinations in a short window.",
        "lateral",
    ),
]
SCENARIO_BY_KEY = {s.key: s for s in SCENARIOS}


@dataclass
class SynthConfig:
    seed: int = 20261129
    n_malicious: int = 150
    base_time: int = 1_100_000  # all events sit after the t>=1078024 held-out cut
    scenario_weights: dict[str, int] | None = None
    namespace_offset: int = 0  # shift entity ids to carve non-overlapping batches across versions
    feature_profile: str = "realistic"  # 'realistic' breaks shortcuts; 'leaky' reproduces them (for the ablation only)


def _entity_pools(rng: random.Random, offset: int) -> dict[str, list[str]]:
    u = [f"{ENTITY_NAMESPACE['user_prefix']}{offset + i:05d}@{ENTITY_NAMESPACE['user_domain']}" for i in range(1, 400)]
    c = [f"{ENTITY_NAMESPACE['computer_prefix']}{offset + i:05d}" for i in range(1, 400)]
    rng.shuffle(u)
    rng.shuffle(c)
    return {"users": u, "computers": c}


def _features(rng: random.Random, profile: str, src: str, user: str, dst: str, src_state: dict) -> dict[str, Any]:
    """Assign the 4 baseline features. 'realistic' makes attacks look like established hosts (no all-zero tell)."""
    if profile == "leaky":  # only for demonstrating the shortcut: reproduce the red-team signature
        return {
            "user": user,
            "src_computer": src,
            "dst_computer": dst,
            "pair_seen_in_baseline": False,
            "user_known_dst_count": 0,
            "dst_new_for_user": True,
            "src_activity_baseline": 0,
        }
    st = src_state.setdefault(src, {"act": rng.randint(50, 4000), "known": set()})
    known_dst = st["known"]
    pair_seen = rng.random() < 0.35 and dst in known_dst
    if rng.random() < 0.5:
        known_dst.add(dst)
    return {
        "user": user,
        "src_computer": src,
        "dst_computer": dst,
        "pair_seen_in_baseline": pair_seen,
        "user_known_dst_count": rng.randint(1, 600),
        "dst_new_for_user": dst not in known_dst,
        "src_activity_baseline": st["act"],
    }


def lanl_line(t: int, user: str, src: str, dst: str, auth_type: str, outcome: str) -> str:
    """A LANL auth.txt line: time,src_user@dom,dst_user@dom,src,dst,auth_type,logon_type,orientation,outcome."""
    return f"{t},{user},{user},{src},{dst},{auth_type},Network,LogOn,{outcome}"


def _emit(scn: Scenario, rng: random.Random, pools, t0: int, src_state: dict, profile: str) -> list[dict[str, Any]]:
    users, comps = pools["users"], pools["computers"]
    out: list[dict[str, Any]] = []
    src = comps[rng.randrange(len(comps))]
    user = users[rng.randrange(len(users))]
    for i in range(scn.n_events):
        t = t0 + i * rng.randint(1, 40)
        if scn.key == "password_spray":
            user = users[rng.randrange(len(users))]
            dst = comps[rng.randrange(len(comps))]
            at, ok = "NTLM", "Fail" if i < scn.n_events - 1 else "Success"
        elif scn.key == "brute_force_guessing":
            dst = comps[rng.randrange(len(comps))]
            at, ok = "Kerberos", ("Fail" if i < scn.n_events - 1 else "Success")
        elif scn.key == "pass_the_hash_ntlm":
            dst = comps[rng.randrange(len(comps))]
            at, ok = "NTLM", "Success"
        else:
            dst = comps[rng.randrange(len(comps))]
            at, ok = rng.choice(["Kerberos", "Negotiate"]), "Success"
        feats = _features(rng, profile, src, user, dst, src_state)
        out.append({"t": t, "user": user, "src": src, "dst": dst, "auth_type": at, "outcome": ok, "features": feats})
    return out


def generate(cfg: SynthConfig | None = None) -> dict[str, Any]:
    cfg = cfg or SynthConfig()
    rng = random.Random(f"synthgen|{GENERATOR_VERSION}|{cfg.seed}")
    pools = _entity_pools(rng, cfg.namespace_offset)
    weights = cfg.scenario_weights or {s.key: 1 for s in SCENARIOS}
    order = [s for s in SCENARIOS for _ in range(weights.get(s.key, 0))]
    src_state: dict = {}
    records: list[dict[str, Any]] = []
    t = cfg.base_time
    si = 0
    while len(records) < cfg.n_malicious:
        scn = order[si % len(order)]
        si += 1
        for ev in _emit(scn, rng, pools, t, src_state, cfg.feature_profile):
            raw = lanl_line(ev["t"], ev["user"], ev["src"], ev["dst"], ev["auth_type"], ev["outcome"])
            occ = sum(1 for r in records if r["raw_line"] == raw)
            records.append(
                {
                    "event_key": event_key("auth", raw, occ),
                    "raw_line": raw,
                    "raw_line_sha256": raw_line_hash("auth", raw),
                    "time": ev["t"],
                    "label": scn.verdict,
                    "severity": scn.severity,
                    "confidence": scn.confidence,
                    "gold_techniques": list(scn.techniques),
                    "features": ev["features"],
                    "scenario": scn.key,
                    "scenario_title": scn.title,
                    "rationale": scn.rationale,
                    "tactic": scn.tactic,
                    "synthetic": True,
                    "entity_namespace": ENTITY_NAMESPACE["reserved_regex"],
                }
            )
            if len(records) >= cfg.n_malicious:
                break
        t += 2000 + rng.randint(0, 5000)
    records = records[: cfg.n_malicious]
    return {
        "generator": "triton-synthgen",
        "version": GENERATOR_VERSION,
        "code_sha256": generator_code_sha256(),
        "config": asdict(cfg),
        "seed": cfg.seed,
        "entity_namespace": ENTITY_NAMESPACE,
        "scenarios": {
            s.key: {
                "title": s.title,
                "verdict": s.verdict,
                "severity": s.severity,
                "techniques": list(s.techniques),
                "tactic": s.tactic,
            }
            for s in SCENARIOS
        },
        "n": len(records),
        "records": records,
    }
