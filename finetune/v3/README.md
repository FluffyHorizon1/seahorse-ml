# finetune/v3

`v3_guard.py` holds the Triton v3 leakage rules that `prep_v3.py` and `audit_leakage.py` both import, so CI can test them
with no data and no network:

- the D1' LANL cyber1 slice, as merged. Adoption as the gate is pending the owner's own written
  sign-off. Train is `[1, 424800)` and `[525600, 950400)`. Buffers are `[424800, 432000)` and
  `[518400, 525600)`. The gap `[950400, 1036800)` stays a gap. Validation is day 5, `[432000, 518400)`.
  The held-out block is `[1036800, 1078024)`, minus the previously exposed 300 and the dropped held-out
  host. `t >= 1078024` is burned. The v3f set is retired. It stays loaded as do-not-train and is not a
  scoring gate. The held-out host constant is `HOLD_HOST` in `v3_guard.py`. Recall on v3g partly
  measures memorisation of the shared source host and its users. One source host originates all
  held-out events; many held-out events share a user with train. The no-leakage claim covers keys,
  windows, the held host and near-duplicates, not entities.
- the `lanl-cyber1-v1` key scheme
- `DO_NOT_TRAIN` exclusion lists, sha256-verified, from QA's registry (`DO_NOT_TRAIN_REGISTRY.md`).
  `exclusions.public.json` is the committed list for the synthetic public-v1 held-out set. Load it with
  `load_exclusions(path, root=<repo>)`. The registry sha256 is the raw LF bytes of that file, the same
  digest and size the public-v1 manifest stores. Prep does not canonicalise the JSON. A CRLF copy fails
  with `exclusion-hash`. The LANL key file stays out of git; its expected sha256 and count
  are read from `eval/frozen/lanl-cyber1-v3.json`.
  The exposed v3f post-cut list is a separate exclusion. Its hash and count are
  `eval/heldout/pin.json` (`keys_sha256` and `n_keys`). The file stays out of git.
  Prep and the audit refuse a matching row in train, val, test, and held-out scoring.
  A missing file, or a hash or count that does not match, fails closed. The v3f
  definition is retired and is not deleted.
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
- Alert ids are `FTA` plus 15 hex characters of the lanl-cyber1-v1 key, so the id always contains a letter. The renderer default of 5 hex characters collides at this size. Fields, source, and rule come from `triton_lanl_auth_features_v1`.
- Every row has `meta.source` `lanl-cyber1`, integer `meta.t`, and `licence` `CC0-1.0`.
- Train is `[1, 424800)` and `[525600, 950400)`. Validation is day 5, `[432000, 518400)`. The held-out block is `[1036800, 1078024)` and is written to `heldout.jsonl` for the audit. `t >= 1078024` is burned and is not written there. The held-out host is omitted in every region. Benign features look forward 7200 seconds, so a benign row in the last 7200 seconds of the held-out block is burned while a malicious row at the same time stays in the block. Both train and val must be non-empty. Validation must keep at least 5 malicious rows after rendering and dedupe (about 21 are expected on day 5) and the 30–70% benign band. The validation row count is reported and has no floor.
- The gitignored LANL key file named by the pin is required. Prep raises `exclusion` when it is missing and `exclusion-hash` when the sha256 or count does not match. The audit passes that list only through `load_exclusions` (`--exclusions`). It is never a hash-only held-out file. A hash-only held-out input is a hard failure. `do_not_train_checked: false` makes the audit fail.
- The exposed v3f post-cut list is required as well. Its sorted-normalised hash and count come from `eval/heldout/pin.json`. A row whose key is in that list fails prep and the audit in every split, including held-out scoring. The v3f definition is retired. Old registry rows stay.
- `--sample-target` caps train and val per class. Without it, every non-benign row is kept and benign rows are sampled only to the 30–70% band. Held-out rows are never sampled. The manifest records seen, kept and dropped. The audit fails when held-out kept is not seen.
- A 2–15% slice is labelled suspicious, with the phrase in `alert.fields` and a next step that sends the alert to a human. The share is an exact match of those templates. They are not the public held-out injection phrases.
- Event identity is on `meta` only. A train row whose alert body matches a held-out alert, or whose fields differ by one field that is not the event time, fails leakage and the guard.
- Prep drops a train or val row whose alert body matches a held-out alert before it balances the benign share, and records `dropped_heldout_match`. The audit recomputes that match from the rows and fails if any remain. The same user, source and destination may occur again only when the alert body differs, and the audit reports how many such pairs it left in place. A copied alert and a one-field edit of a held-out alert still fail. The held-out host and a key-list hit still fail.
- Held-out rows stay unsampled. Distance at most 1 is a hash lookup (the full field hash, and one hash per field with that field removed). Near-duplicate text uses band buckets; a bucket larger than 256 items is walked by a fixed neighbour set, not by every pair.
- Run size is N = 2 x kept positives, as reported by the audit. `_compose` ties benign rows to the non-benign count (50:50), so the kept train size the audit reports is twice the kept positives. About 2 x 302 = 604 train rows, or 42 for 21 validation positives, is what that report would show for those kept counts, not a promise. The pilot is a pipeline and signal check, not a final model. A larger run needs more positive sources or a policy change (the 50:50 mix or the 30–70% band), which is the owner's decision. `cap` is an upper bound only. The audit hard-fails when the train row count exceeds it. That finding guards hand-edited or foreign train files and cannot fire on a `_compose` build. Real kept counts come from the off-git re-prep and are not in this repository.
- Injection templates are an exact match on `alert.fields`. They are not the public held-out phrases, and the audit fails if one of them appears in a path named by the DO_NOT_TRAIN registry.

## Re-prep

`prepare` fails closed unless both the 315-key list and the exposed 300-key list are supplied out of band. A missing list is reported by its registry row id. A sealed v3g list needs a registry needle row. The v3g pin hash and count arrive out of band. Until they replace the unsealed placeholder, the v3g loader stays fail-closed. The audit report is counts only: validation row count and positives, the compose cap labelled as an upper bound only, planned N = 2 x kept positives, and shared-entity counts (users, tuples, events). The pilot is a pipeline and signal check, not a final model.

`audit_leakage.py` is the leakage check both commands import. It does not prepare rows.

```bash
python finetune/v3/audit_leakage.py --train train.jsonl --heldout heldout.jsonl --out report.json
```

It fails on train/held-out duplication, command-line near-duplicates, LANL window mistakes, synthgen entities in train or val, broken labels, and secrets or clear identifiers. The report is counts, hashes, and pass/fail. See `docs/audits/data-quality.md`.
