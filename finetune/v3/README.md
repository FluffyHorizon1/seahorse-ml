# finetune/v3

`v3_guard.py` holds the Triton v3 leakage rules that a future `prep_v3.py` and `audit_leakage.py` both import, so CI can test them on CPU
with no data, network or GPU:

- the QA-agreed LANL cyber1 slice (test is t >= 1078024; host C22409 is fully held out; train t < 950400;
  val 1036800 <= t < 1070824; the gaps are buffers)
- the `lanl-cyber1-v1` key scheme
- `DO_NOT_TRAIN` exclusion lists, sha256-verified, from QA's registry (`DO_NOT_TRAIN_REGISTRY.md`).
  `exclusions.public.json` is loaded with `load_exclusions(path, root=<repo>)` when that file is in the tree.
  The LANL key file stays out of git; its expected sha256 and count are read from `eval/frozen/lanl-cyber1-v3.json`.
  `pentest-benchmark-v1` is also gitignored. The registry pins its sha256 and count. A missing file or a
  hash or count that does not match the registry fails prep and audit. `ids` and `files_sha256` stay
  provisional until ground-truth files exist, and `verified_by` is empty for QA. `LAB_BENCHMARK=1`
  logs are excluded when a path segment contains `lab_benchmark` or `lab-benchmark`. CIDR markers in
  the list match IP addresses; they are not a prefix substring.
- the synthgen entity regex (`^SYN-(U|C)\d+`, `@SYNDOM`)
- command-line normalisation and near-duplicate detection

Datasets, key lists and checkpoints are never committed (see `scripts/check_repo_hygiene.py`).

source-id: lanl-cyber1

`prep_v3.py` builds the rows. `audit_v3.py` calls `audit_leakage.audit` and then `v3_guard.load_exclusions(..., root=<repo>)` and `hard_fail_checks`. The LANL key-list hash and count are read from `eval/frozen/lanl-cyber1-v3.json` into gitignored `exclusions.lanl.local.json`.

```bash
python finetune/v3/prep_v3.py --auth "$TRITON_WORK/lanl/auth.txt.gz" --redteam "$TRITON_WORK/lanl/redteam.txt.gz" --work "$TRITON_WORK" --out "$TRITON_WORK/v3"
python finetune/v3/audit_v3.py --out "$TRITON_WORK/v3"
```

On Windows the same flags work with `%TRITON_WORK%\lanl\auth.txt.gz`. Outputs stay in the work directory. `train_manifest.json` has sha256s, counts, and time ranges. Event keys, raw-line hashes, body hashes, and row ids are sidecar files and are gitignored.

Assumptions the owner should check against the real LANL files:

- `auth` rows are 9 comma-separated fields: time, src_user, dst_user, src_computer, dst_computer, auth_type, logon_type, auth_orientation, outcome. Time is integer seconds. There is no header. `.txt` and `.txt.gz` are both read, and CR/LF is accepted.
- `redteam` rows are time, user, src_computer, dst_computer. A row is malicious when that tuple matches auth `(time, src_user, src_computer, dst_computer)`.
- Benign rows are non-machine (`src_user` does not both start with `C` and contain `$`), `logon_type` `Network`, `outcome` `Success`, and `src_computer != dst_computer`. Those comparisons are case-sensitive. Machine-account lines are skipped for labels and for baseline counts, and they still consume a baseline line index.
- Baseline features use the first 15,000,000 physical auth lines (`--baseline-lines` overrides). Prep fails if the file is shorter.
- Alert ids are `FT` plus 16 hex characters of the lanl-cyber1-v1 key. The renderer default of 5 hex characters collides at this size. Fields, source, and rule come from `triton_lanl_auth_features_v1`.
- Every row has `meta.source` `lanl-cyber1`, integer `meta.t`, and `licence` `CC0-1.0`.
- Train is `t < 950400` and val is `1036800 <= t < 1070824`. Rows with `t >= 1078024` are written to `heldout.jsonl` for the audit and are not a training split. Host `C22409` below that cut is omitted. Both train and val must be non-empty.
- The gitignored LANL key file named by the pin is required. Prep raises `exclusion` when it is missing and `exclusion-hash` when the sha256 or count does not match. The audit passes that list only through `load_exclusions` (`--exclusions`). It is never a hash-only held-out file. A hash-only held-out input is a hard failure. `do_not_train_checked: false` makes the audit fail.
- `--seed` samples train and val so the benign share is 30–70% and an injection slice is 2–15%. The audit prints those shares and fails outside the bounds. The injection slice is existing rows marked `meta.injection`, with their gold label unchanged.
- Held-out rows are passed into `audit_leakage.audit` as JSONL. `norm_cmd` strips digits, so distinct auth alerts near-duplicate as one template. That is not command-line leakage. The report counts template pairs as train–train and train–held-out. LANL coverage is the event key, the guard body hash, the time window, and the held-out host. A shared command line, an identical body, or a shared event key still fails.

`audit_leakage.py` is the leakage check both commands import. It does not prepare rows.

```bash
python finetune/v3/audit_leakage.py --train train.jsonl --heldout heldout.jsonl --out report.json
```

It fails on train/held-out duplication, command-line near-duplicates, LANL window mistakes, synthgen entities in train or val, broken labels, and secrets or clear identifiers. The report is counts, hashes, and pass/fail. See `docs/audits/data-quality.md`.
