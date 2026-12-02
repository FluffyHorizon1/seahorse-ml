# Gold labelling guide: LANL cyber1 held-out subset (ATT&CK + class)

Purpose: a small (~100 events), trustworthy, hand-labelled subset for the ATT&CK exact-match metric, reported
**separately** from the weak per-class labels. Labelling waits for the real held-out slice; nothing here uses
real data yet.

## 1. Producing the sheet
- `python -m triton_eval run ...` writes `results/<run>/gold/labelling_sheet.{jsonl,csv}`; or
  `python -m triton_eval gold-sample --eval-dir results/<run>/dataset --out gold_v1.csv --n 100 --seed <seed>`.
- Sampling is seeded and stratified by automatic label (`malicious` = redteam match, `benign` = rest) with a floor of
  `min_per_class` (default 30) so the rare red-team class is not swamped; the rest is proportional. Record the seed.
- Do not reorder or drop rows. If an event cannot be judged, label it anyway with rationale `insufficient evidence`.

## 2. Columns
| column | filled by | rule |
|---|---|---|
| event_key | sampler | SHA-256 event key (`lanl-cyber1-v1`); do not edit |
| alert_id | sampler | first 16 hex of event_key |
| time | sampler | LANL seconds since epoch 1 |
| raw_line | sampler | exact auth.txt line: `time,src_user@domain,dst_user@domain,src_computer,dst_computer,auth_type,logon_type,auth_orientation,success/failure` |
| eval_label | sampler | automatic label, for reference only |
| label_class | labeller | `malicious`, `suspicious` or `benign` (seahorse-ml triage-v1 verdicts) |
| technique_ids | labeller | 0-5 canonical IDs (`T1078`, `T1021.002`); `;`-separated in CSV, list in JSONL; active in ATT&CK 20.1 |
| rationale | labeller | 1-3 sentences: which fields/evidence support the class and each ID |
| labeller | labeller | name or agent id |
| date | labeller | `YYYY-MM-DD` |

Validate before use: `python -m triton_eval gold-validate --sheet gold_v1.csv --eval-dir <dataset> --catalog data/attack/attack_catalog.json`.
The run hashes the sheet (SHA-256) into `dataset/manifest.json -> attack_labels.gold_subset`; any edit changes the hash.

## 3. What you may look at
- The event's own fields, plus other LANL events around it (same users/computers +-1 h in auth/proc/flows/dns)
  when available. Record anything used beyond the row in the rationale ("C17693 made 40 NTLM network logons to
  distinct hosts in 10 min").
- **Not** the model predictions (avoid anchoring). `eval_label` is visible, but judge independently; disagreeing is
  allowed and expected occasionally (the harness reports disagreements as warnings).

## 4. Class rules
- `malicious`: event is in redteam.txt, OR independent evidence of compromise (same campaign pattern from a host that
  appears in redteam.txt within the window). Name the evidence.
- `suspicious`: anomalous but not attributable (e.g. a burst of failed logons, rare NTLM network logon to a server
  from a workstation, first-seen admin-to-host pair) with no red-team link.
- `benign`: routine activity: machine accounts (`C123$`), `SYSTEM`/`LOCAL SERVICE`/`ANONYMOUS LOGON` service logons,
  LogOff, TGS/TGT for normal user-host pairs.
- LANL red-team labels are known to be incomplete; never upgrade to `malicious` purely on "looks unusual".

## 5. ATT&CK mapping rules (LANL auth / redteam)
LANL auth gives *who authenticated where and how*, not what ran. Map only what the auth event itself evidences;
prefer the parent technique when the sub-technique is not evidenced. Max 5 IDs. Benign rows: no IDs.

| Evidence in the event | ID(s) | Notes |
|---|---|---|
| Red-team logon using a real user credential (any redteam row) | **T1078** Valid Accounts | Default for every red-team auth event. Use **T1078.002** Domain Accounts when the account is `U*@DOM1` (domain), **T1078.003** Local Accounts when the domain equals the computer name. |
| Logon to a *different* host (`src_computer != dst_computer`), logon_type `Network` | **T1021** Remote Services | Lateral movement. Do not pick a sub-technique unless the protocol is evidenced. |
| ... and auth_type `NTLM` with Network logon to a server/admin share pattern (proc shows `PSEXESVC`-like service start, or flows to 445) | **T1021.002** SMB/Windows Admin Shares | Needs proc/flows evidence; else stay at T1021. |
| logon_type `RemoteInteractive` | **T1021.001** Remote Desktop Protocol | |
| NTLM network logon by an account that normally uses Kerberos, from the red-team source host, with no preceding interactive logon on src | **T1550.002** Pass the Hash | Only with that pattern documented in the rationale; otherwise T1078 + T1021. |
| Kerberos TGS bursts for many services from one account | **T1558.003** Kerberoasting | Rare in LANL; needs the burst in the rationale. |
| Many failures for one account (or one source over many accounts) in a short window | **T1110** Brute Force (**T1110.001** guessing, **T1110.003** spraying) | Requires the failure pattern, not a single Fail. |
| Logons to many distinct hosts from one source in a short window, without other evidence | **T1021** (+ T1078) | Do not add discovery techniques (T1018/T1046) from auth alone. |
| Service/Batch logon on the destination right after a red-team network logon (proc shows new service/task) | **T1569.002** Service Execution / **T1053.005** Scheduled Task | Only with proc evidence. |

Never use revoked/deprecated IDs, tactics (TA*), groups (G*) or software (S*). Check IDs against a catalog built
from the pinned Enterprise STIX (ATT&CK 20.1, `src/triton_triage/data/attack_pin.json`). The bundle sha256 is
`539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`. The derived catalog file has its own hash.

## 6. Quality
- Second labeller re-labels a seeded 20% overlap; report Cohen's kappa for `label_class` and Jaccard for IDs in the
  run notes. Resolve disagreements by discussion; record the final call and both labellers.
- Gold labels are versioned (`gold_v1.csv`, `gold_v2.csv`); never edit a file that has been used in a reported run.
