# Architecture

```
 SecureSeaHorse SIEM                     Triton (triton-triage)                     Local model server
 ───────────────────                     ──────────────────────                     ──────────────────
 Sigma rules + classical ML  ──alert──▶  1. build prompt (untrusted fields fenced)
                                         2. retrieve ATT&CK candidates (local index)
                                         3. call local model  ───────────────────▶  /api/chat or
                                            (JSON-schema constrained output)  ◀───  /v1/chat/completions
                                         4. validate schema; invalid output returns no verdict
                                         5. validate ATT&CK IDs (revoked → replacement,
                                            unknown/deprecated → dropped; no index → fail closed)
 analyst queue  ◀──triage result──────── 6. needs_human unless confidently benign
```

- **Detection** stays in the SIEM (rules and classical anomaly models). Triton adds a verdict, severity, ATT&CK mapping,
  a short summary, evidence and suggested next steps.
- **Model choice is configuration.** Any local model served over either API can be used. A small model on a GPU suits
  fast first-pass triage. A larger model can give second opinions on high-severity alerts.
- **Two-tier inference (opt-in library).** `two_tier_triage` can run a first-pass client on every eligible alert and
  an escalation client when documented criteria match. It is not wired into the CLI, shadow reader, or SIEM loop.
  See [`docs/two-tier-inference.md`](two-tier-inference.md).
- **Deception sensors.** Alerts from decoys are treated as high-confidence malicious, since nothing legitimate should
  touch a decoy.
- **ATT&CK data** comes from the official MITRE STIX bundle. `scripts/fetch_attack.py` downloads the release pinned
  in `src/triton_triage/data/attack_pin.json` (currently Enterprise 20.1) and checks its sha256. The bundle is not
  committed. Retrieval is lexical BM25 over technique names and descriptions (and, optionally, Sigma rule titles),
  with no external services. Triage output names the index version. With no caller index and no packaged
  `data/attack_index.json`, technique checks fail closed instead of being skipped.
- **Alert mapping.** `to_triage_alert` (`src/triton_triage/siem_map.py`) projects a SecureSeaHorse `/api/alerts` row onto `id`, `source`, `rule`, `category`, `fields` and optional `detail`. `category` is kept so the deception floor and the sensor-health exemption still apply. Attacker-controlled columns and unknown keys sit in `fields`. Header strings are length-capped and type-checked. The mapper does not write to the SIEM. See `docs/siem-alert-mapping.md`.
- **Shadow mode.** `triton-triage shadow` reads a local export or HTTP GETs the configured SIEM URL, runs triage, and appends results to a local JSONL file. The SIEM URL and token come from the environment and are not logged. Shadow mode itself stays GET-only. The GET refuses HTTP redirects and ignores environment proxy variables.
- **SIEM loop.** `triton-triage loop` reads alerts through the same mapper, batches them on a bounded queue, retries transient SIEM reads, drops duplicate alert ids, and writes `triton-verdict/1.0.0` documents. Low-confidence and failed verdicts go to `review.jsonl`. `triton-triage analyst` serves that queue read-only on localhost with a bearer token. Write-back POSTs the advisory verdict to `/api/triton/verdicts` only when `--write-back` or `TRITON_SIEM_WRITEBACK` is set. Triton never changes a disposition. SIEM and model HTTP calls refuse redirects and ignore environment proxy variables. See `docs/siem-loop.md`.
- **Triton Chat pack.** `chatkb/` is first-party product text. `load_pack` checks its checksums. Technique cards and Sigma titles are built from local files and are not bundled. Chat stays advisory. See `chatkb/README.md`.
- **Triton Chat tools.** `triage_alert`, `validate_attack_ids` and `lookup_techniques` call this library and stay advisory. Arguments are untrusted. Each call is an audit line with the tool name, time and outcome, not the alert body. See `docs/triton-chat-tools.md`.
- **Fail closed.** Schema failures, non-finite or out-of-range confidence, over-long evidence or next steps, a
  missing ATT&CK index, and a hard prompt-injection hit return `ok: false`, `needs_human: true` and
  `result: null`. Over-long text is rejected, not truncated. The injection check walks every alert string, decodes
  a few bounded encodings, and folds Unicode tag characters. Its total work per alert is capped. An alert over the
  cap fails closed with reason `injection_work_cap`, which is not a prompt-injection hit. Ambiguous analyst phrases
  only set `needs_human`. A second-person role or mode reassignment is a hard hit, so a benign verdict cannot ship.

## Roadmap

See [`ROADMAP.md`](../ROADMAP.md). The loop write-back is advisory storage of a verdict. It is not a deploy, and it does not close or otherwise act on an alert. Live use against a deployed SIEM still needs the owner to agree the endpoint and credentials.
