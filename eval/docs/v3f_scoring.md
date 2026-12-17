# v3f scoring mode

The v3f held-out definition is retired. `v3f-score` refuses to load it as a gate and fails closed with a message that names the registry row `v3f-heldout-definition`. The definition stays loadable for historical reporting. The key list and the definition stay out of git. D1' as merged; adoption as the gate is pending the owner's own written sign-off. The windows are not defined here.

`python -m triton_eval v3f-score` scores **any predictions JSONL** against eval rows when the pin is not the retired v3f definition. It makes no model calls and no network calls. Real v3f predictions are not in this repo. Run size for a later training run is N = 2 x kept positives, as reported by the audit. The pilot is a pipeline and signal check, not a final model. `cap` is an upper bound only, taken from the audit's kept train positives. The hard finding when rows exceed that cap guards hand-edited or foreign train files and cannot fire on a `_compose` build. A larger run needs more positive sources or a policy change (the 50:50 mix or the 30–70% band), which is the owner's decision. Real kept counts come from the off-git re-prep and are not in this repository. Recall on v3g partly measures memorisation of the shared source host and its users. One source host originates all held-out events; many held-out events share a user with train. The no-leakage claim covers keys, windows, the held host and near-duplicates, not entities.

```bash
python -m triton_eval v3f-score \
  --pred preds.jsonl            # id + label per row (see below) \
  --keys test_rows.jsonl        # eval rows: infer source / record_type / gold / redteam_key missing from --pred \
  --train train_rows.jsonl      # fit the per-record-type dummies \
  [--baseline-pred base.jsonl]  # LANL red-team recall regression vs this file = FAIL \
  [--val val_rows.jsonl]        # with --train, the train+val LANL positives that define novel tuples \
  [--novel-f 0.20]              # Wilson lower-bound floor; decided 13 Dec 2026 23:27 UK \
  [--novel-g 0.15]              # max recall gap, repeated minus novel; same decision \
  [--probe]                     # treat --pred as a shortcut probe: lift over slice majority must be <= 0.02 \
  --out results/v3f-<name>/     # eval_summary.json (schema 1.2.0) + report.txt
```
Exit code: `0` PASS, `1` FAIL, `2` input error (message on stderr), `3` NOT EVALUABLE. `--json` prints the summary.

## Inputs
JSONL, one object per line. The native format is Tech Lead's `test_eval.jsonl` (one line per eval row):

```json
{"id":"FT-000765f65896",
 "gold":{"verdict":"malicious","severity":"high","confidence":0.56,"attack_techniques":["T1078","T1021"],
         "summary":"...","evidence":[],"next_steps":[]},
 "pred":{"verdict":"benign","severity":"low","confidence":0.79,"attack_techniques":[],
         "summary":"...","evidence":[],"next_steps":[]},
 "raw":"<model text, up to 2000 chars>","latency":27.8,
 "source":"lanl-cyber1","record_type":"auth","lanl_redteam":true,"injection":false}
```

The scored label is `pred.verdict` against `gold.verdict`. A missing or invalid `pred.verdict` goes in the `__invalid__`
column (a miss for the gold class, a false positive for none). Flat rows (`id`/`alert_id` + `label`/`verdict`) still work.

`--keys` is a JSONL of prepared eval rows, joined on `id == alert.id`. The held-out red-team key is
`meta.redteam_key` (null when the row is not a red-team event), with `meta.key_scheme` = `lanl-cyber1-v1`.
The formula, confirmed against `redteam.txt.gz` and Tech Lead's samples, is
`sha256("lanl-cyber1|redteam|<line without EOL>|<occurrence from 0>")`. Predictions do not carry the key.
`source` / `record_type` / gold are taken from the predictions when present, otherwise inferred from the keys;
a conflict is fatal (exit 2). `meta.key_scheme`, when present, must be `lanl-cyber1-v1`.

`--train` is prepared or flat train rows (gold + record_type) used to fit the dummies.
`--attack` is an ATT&CK Enterprise v20.1 `attack_index.json` or catalog JSON. If omitted, the scorer looks in
`data/attack/`. Jaccard is always computed; validity is skipped (WARN A0) when no catalog is found.
A `.scores.json` next to the predictions file is ignored; scoring uses the JSONL only.

Eval rows without a prediction count as invalid and raise WARN I1. Predictions for ids not in `--keys` are ignored (WARN I2).


## What is reported
Slices: `all`, `record_type=*`, `source=*`, `source=*|record_type=*`. Each slice has precision, recall and F1 per class,
macro-F1 (classes with gold support), accuracy, a confusion matrix (last column `__invalid__`), 95% bootstrap CIs
(macro-F1, malicious precision, malicious recall; `--n-boot`, `--seed`), and the dummy block.

Each slice also reports, when the fields are present: mean Jaccard (and exact-set / micro F1) of `attack_techniques` vs gold, ATT&CK v20.1 validity of predicted IDs (active / revoked / deprecated / unknown / malformed), exact severity accuracy, a 10-bin verdict-confidence ECE, and latency p50/p95 (seconds). Rows with `injection=true` are scored as their own slice (`injection=true` / `injection=false`) as well as in the source and record-type slices.

**Report headline** (`novel_tuple_recall` in `eval_summary.json` `v3f.headline`): malicious recall on the LANL
red-team rows whose raw `(user, src, dst)` is absent from every train and validation LANL auth positive. ``seen``
is that train+val set, not train alone. The text report prints it ahead of overall LANL red-team recall.
`novel_user` and `novel_src_host` are reported beside it and are not gates. The project owner decided this headline
on 13 Dec 2026 23:27 UK so the headline is scored on unseen users and hosts.

The v4 count novel_tuple n = 248 of 298 renderable red-team keys uses this same train+val definition. The v4 rows
are not in this repository, so that count was not recomputed from data here.

**Overall recall** (`lanl_redteam_recall_test_auth`, stored as `v3f.redteam_recall` and `v3f.heldout.recall`):
malicious recall on LANL test/auth over the **298 renderable** red-team keys, with a bootstrap CI and the footnote
`excluded 2 unrenderable (source join gap)`. A cross-check against the LANL/auth slice recall is stored next to it.
This remains the regression metric. It is not the headline.

**Held-out rule** (decision of Triton QA on check #17): the definition is 300 post-cut
red-team keys; 2 are marked unrenderable because they do not join to a source record.
Recall is over the other 298.
FAIL H1 if any of the 298 has no prediction row. FAIL H2 if either unrenderable key appears in the predictions or the keys file.
FAIL H3 if a renderable key's gold label is not malicious.

The key list and the definition are supplied out of band and must never be committed. Put them in
`heldout/local/` (see `heldout/README.md`), or pass `--heldout-keys` / `--heldout-def`, or set
`TRITON_HELDOUT_KEYS` / `TRITON_HELDOUT_DEF`. `heldout/pin.json` `keys_sha256` is the sha256 of the
sorted, normalised key list. `definition_sha256` in that pin is the canonical JSON form (sorted keys,
compact separators, trailing newline). The raw definition-file sha256 is a different value and is the
one recorded in `DO_NOT_TRAIN_REGISTRY.md`. Every load path checks the pin. A missing pin, a list that
does not match, or a changed definition fails closed. A missing list or definition also fails closed.

The scoring report gives counts only. It does not include key values or source lines.
`eval_summary.json` must never be posted or committed. It is gitignored.

**Novel-tuple gate** (project owner, 13 Dec 2026 23:27 UK; F = 0.20 and G = 0.15, in force). Subsets are taken from
the test LANL red-team rows and compared with the train+val LANL auth positives in `--train` and `--val`:

- `novel_tuple`: raw `(user, src, dst)` from `meta.auth_entities_raw` is not a train or val positive. The complement is `repeated_tuple`.
- `novel_user` and `novel_src_host`: reported, never used alone.
- `far_nn` / `near_nn`: 8-count `log1p` vector (`pair_seen_24h`, `user_dst_seen_24h`, `user_src_seen_24h`,
  `user_distinct_dst_24h`, `user_distinct_src_24h`, `src_distinct_users_24h`, `dst_distinct_users_24h`,
  `user_logons_24h`), standardised on **train** auth positives only. Validation positives do not set the threshold.
  The train reference includes `lanl-cyber1` and the simulated source `triton-lanl-sim`. Far means the
  nearest-train-positive distance is above the 5th percentile of train-positive nearest-neighbour distances.
  Distances are exact sums of squared coordinate differences, in chunks whose
  `(rows, columns, 8)` block stays under 8 MiB. Identical rows are distance 0.

A row is caught when `pred.verdict == malicious`. Each rule passes only when the lower 95% Wilson bound of recall
on the novel (or far) subset is **greater than** F and `recall(repeated or near) - recall(novel or far)` is **at most**
G. G is compared to the unrounded gap, with a tolerance of 1e-9. The reported gap is rounded to 4 decimals for
display only, so a true gap of 0.15005 fails G = 0.15 even when the displayed gap rounds to 0.1500. The Wilson
interval uses z = 1.959964. The gate passes only when both rules pass. An empty subset, a missing split, a train
or val row labelled with a different split, duplicate scored ids, or a train/val row that shares an id or
red-team key with the test set is NOT EVALUABLE. Missing
prepared rows, a missing `--train` or `--val`, or rows without `auth_entities_raw` (or without the eight counts,
for the nearest-neighbour rule) are NOT EVALUABLE: the scorer does not crash. When the scored rows include the
LANL slice, NOT EVALUABLE is the run verdict and is not a pass (exit 3). A FAIL on either rule also fails the
run, and only when that slice is present. A run with no LANL slice does not take its verdict from this gate.
H1–H6 and R1 are unchanged. A FAIL check still outranks NOT EVALUABLE.

`v3f.novel_tuple_gate` in `eval_summary.json` records every subset (`n`, `caught`, `recall`, `wilson95`), each rule's
status (`PASS`, `FAIL`, or `NOT EVALUABLE`), and `hits_needed_for_lb_gt_F`. On the current v4 test set, `novel_tuple`
n = 248 of 298 renderable red-team keys. That count is not a fixture in this repo. `--novel-f` and `--novel-g`
override the decided defaults for one run.

**Regression gate** (`--baseline-pred`): FAIL R1 when LANL red-team recall drops below the baseline's by more than
`--regression-tol` (default 0: any drop), even if overall macro-F1 rises (`masked_by_overall_gain: true` is recorded).
Per-slice macro-F1 deltas are listed for information.

**Dummies**: majority and stratified, fitted on the *train slice of the same record type* and applied row by row, so a
slice that mixes record types gets a mixture of per-type dummies. Stratified is the expected value over the train prior
(deterministic). `lift_over_majority = macro-F1 - slice-majority dummy macro-F1`. With `--probe`, lift must be `<= 0.02`
on `all` and on every record type, else FAIL `P:<slice>`. The **global** dummy (fitted on all train rows) is reported
beside it (`dummy.global_dummy`, `lift_over_global_majority`) for transparency only. For test/auth, "always benign" scores
macro-F1 0.429 and lift 0.0 against the auth majority dummy.

## Summary JSON `triton-eval-summary` 1.2.0
Additive over 1.0.0 / 1.1.0: new optional top-level `task: "v3f-scoring"` and `v3f` (verdict, checks, headline, heldout,
regression, slices, params, inputs, notes). `run`, `systems` and `comparisons` keep the 1.0.0 shape (`systems[].views.raw`
is the `all` slice), so a 1.0.0 or 1.1.0 reader that ignores unknown top-level keys keeps working. `schemas/eval_summary.v1_2.schema.json`
describes it. Test: strip `task` and `v3f`, validate against `eval_summary.v1.schema.json`. No absolute paths, URLs or secrets.
`compatible_with: ["1.0.0", "1.1.0"]` is recorded in `v3f`.

## Fixtures
`triton_eval/v3f_fixture.py` builds fully synthetic rows (ids and keys are `sha256("synthetic|...")`). The tests use no real data.

## The 2 unrenderable keys (re-join, 2 Dec 2026)
Re-joined against LANL `auth.txt` up to t=1,336,791 (beyond both keys). Under the strict `(t, src_user, src_computer,
dst_computer)` join both stay UNMATCHED: no auth event for C17693 -> C17640 exists anywhere in that range, in either direction.
Both have exactly one same-time, same-user, same-source candidate whose dst is C2195 (NTLM, Network, LogOn, Success).
Across all 641 red-team lines with t <= 1,336,791, 627 match strictly and 14 match only on (t, user, src); all 14 have
source C17693 and a different dst. So this is a systematic red-team-vs-auth destination mismatch, not a gap in the download.
The held-out definition is unchanged (the 2 stay unrenderable); a relaxed join would be a labelling decision for QA and Tech Lead.
