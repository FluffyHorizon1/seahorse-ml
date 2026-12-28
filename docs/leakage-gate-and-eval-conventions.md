# Leakage-gate and evaluation conventions

Conventions for the leakage audit, licence register, training exclusions, and
evaluation scoring used in this repository. They are meant to be reused on
other hardware and by other teams. The numbers below are taken from the
official audit and scorer implementations; where a value was not found in
those sources, the text says `TODO` rather than inventing one.

Intended repo path: `docs/leakage-gate-and-eval-conventions.md`.

Related files in this repository:

- Licence register (source of truth): `docs/audits/dataset_sources.json`
- Generated licence table: `docs/data-sources.md` (not a second register)
- Offline train/val leakage checks: `finetune/v3/audit_leakage.py` and
  `docs/audits/data-quality.md`
- Training-exclusion register (owned by QA): `eval/DO_NOT_TRAIN_REGISTRY.md`
- Evaluation scorer: `python -m triton_eval v3f-score` and
  `python -m triton_eval run`, documented in `eval/README.md`,
  `eval/docs/eval_summary.md`, and `eval/docs/v3f_scoring.md`.
- Proposed per-source gates (not in force): `docs/audits/per_source_gates.json`

The full leakage-audit script also implements the entity-only gate and the
format-only separability check described here. The offline module
`audit_leakage.py` does not itself enforce the per-slice lift limit or the
format-only AUC bands.

Public reports of these checks must follow the constraints in
[Public-safety constraints](#public-safety-constraints).

## 1. Roles

- **Project owner.** The only person whose sign-off creates or amends a
  gate-decision file. Exceptions to a failing gate are not official without
  that sign-off. See [Gate-decision files](#8-gate-decision-files).
- **QA.** Owns the DO_NOT_TRAIN register, the held-out definition, and the
  official evaluation scorer. QA accepted the per-slice dummy baseline as the
  leakage-gate rule from the v3f audit onwards (30 November 2026).
- **Tech lead / training prep.** Runs the leakage audit and the fail-closed
  exclusion and licence checks before a training set is used. Prep hard-fails
  if a listed exclusion is present or if the exclusion lists were not checked.

## 2. Entity-only gate and per-slice dummy baselines

A shallow model must not be able to recover the gold verdict from identity and
format features alone. That view is called **entity-only** or **shortcut**.

### 2.1 Shortcut features

The shortcut view uses only:

- entity names (`host`, `user`, `src_computer`, `dst_computer`)
- field presence and field count
- alert header (`source`, `rule`)
- prompt length (bucketed)

It does **not** include semantic fields such as `parent_image`, `auth_type`,
`logon_type`, `dst_port`, or `protocol`. Scores on a semantic view (those
fields added) are reported as information only; a high score there is not
treated as leakage.

### 2.2 Models and metric

On the shortcut features the audit fits:

- a majority dummy (`most_frequent`)
- a stratified dummy
- logistic regression
- gradient boosting

The metric is **macro-F1**. The entity-only score of a slice is the better of
logistic regression and gradient boosting on that slice. Macro-F1 is rounded
to three decimal places in the leakage audit.

Gold classes are `malicious`, `suspicious`, and `benign`.

### 2.3 Official pass rule (from v3f onwards)

QA accepted a **per-record-type dummy baseline, with no rebalancing**, as the
gate rule from the v3f audit onwards. It applies to every slice:

- splits: `val`, `test`
- record types: `auth`, `endpoint`, `netflow`, and `all`

A slice **passes** only if both of the following hold:

1. **Entity-only cap.** The slice's entity-only macro-F1 is at or under its
   per-slice cap. The cap is
   `max(slice-majority dummy macro-F1, slice-stratified dummy macro-F1) + 0.10`,
   with those dummies fitted on **that slice's train rows** (the same record
   type, or all train rows when the slice is `all`).
2. **Lift limit.** The lift over the slice majority dummy is **0.02 or less**:

   `lift_over_slice_majority = entity-only macro-F1 − slice-majority dummy macro-F1`

Rebalancing the training slice so that the minority class is no longer
minority is a rejected alternative: it changes the prior on purpose and is
treated as gaming the gate.

The earlier, superseded rule compared entity-only macro-F1 to a **global**
cap: the better of majority and stratified dummies fitted on all train rows,
plus 0.10. Those global-cap checks are still computed and kept visible in the
audit report, but from v3f onwards they do not decide the official pass or
fail. Both the global cap and the per-slice cap are reported.

### 2.4 When validation is not a gate for login rows

If the validation split has no held-out red-team login positives, the
validation `auth` entity-only score is reported for information and is **not**
a gate under the older “option C” wording. The entity-only F1 gate is then
computed on **test** (or on val and test when validation still has those
positives). The official per-slice rule in section 2.3 is still applied to
every named slice, including `val/auth` and `val/all`.

### 2.5 Probe mode in the evaluation scorer

The official scorer (`python -m triton_eval v3f-score --probe`) treats the
prediction file as a shortcut probe. It requires:

`lift_over_majority <= 0.02`

on the slice `all` and on every `record_type=*` slice. A breach is
`FAIL P:<slice>`. A mixed slice uses **per-record-type** dummies fitted on
the train slice of the same record type and applied row by row, so `all` is a
mixture of per-type dummies, not one dummy fitted on the pooled train set.
The global dummy (fitted on all train rows) and `lift_over_global_majority`
are reported for transparency only and are not the probe gate.

The scorer's stratified dummy is the expected value over the train prior
(deterministic). The leakage audit's stratified dummy is a scikit-learn
`DummyClassifier(strategy="stratified", random_state=0)`. The official cap
of “slice dummy + 0.10” is enforced in the leakage audit; probe mode of the
scorer enforces the **lift limit only**.

`TODO`: no source was found that reconciles the leakage-audit dummy on a
mixed `all` slice (one dummy fitted on all train rows) with the scorer's
row-by-row mixture of per-type dummies. Treat them as two published
procedures, not as interchangeable numbers.

## 3. Format-only separability AUC

The leakage audit also checks whether **rendered** (licensed, non-held-out)
login prompts can be separated from **real** held-out-corpus login prompts by
format alone.

The format-only view is value-agnostic: field keys, field order, punctuation,
padding markers and length remain; values and numbers are replaced. The
classifier is a character 3-to-5-gram logistic regression with length, field
count and field-order features, scored by five-fold stratified
cross-validation AUC.

Bands, applied to the **pooled** rendered-versus-real format-only AUC:

| Pooled format-only AUC | Result |
|---|---|
| `<= 0.65` | PASS |
| `> 0.65` and `< 0.75` | WARN |
| `>= 0.75` | FAIL |

The check is not computed (and fails closed unless the build has no login
training by design) unless each side has at least **10** rows.

A **content** view, which uses character n-grams over the whole prompt
including values and retrieved candidates, is reported as information only.
It is not a format shortcut and is not a pass/fail gate.

## 4. Per-source scoring

“Source” here means the underlying dataset origin, not the record type
(`auth` / `endpoint` / `netflow`).

### 4.1 Leakage audit

The format-only and content-view AUCs are also reported **per rendered
source**, alongside the pooled figure. The PASS / WARN / FAIL bands in
section 3 apply to the **pooled** format-only AUC. They are the in-force
rule. The per-source rules in this section are **PROPOSED, for Finnian's
approval**. They are not a gate-decision file. The leakage audit and the
scorer do not apply them until that approval is recorded. Recording approval needs a code change: `policy_problems` rejects any status other than
`PROPOSED`. Editing this prose does not record it. The numbers live
in `docs/audits/per_source_gates.json`.

#### Per-source format-only AUC (TODO 1)

The same bands apply to each rendered source that has a computable
format-only AUC:

| Per-source format-only AUC | Result |
|---|---|
| `<= 0.65` | PASS |
| `> 0.65` and `< 0.75` | WARN |
| `>= 0.75` | FAIL |

**Minimum size, per class.** Rendered and real are the two classes. The
check counts each class. It does not add them into one total. It is computed
only when each class has at least **10** rows. If either class is below 10,
the source is INFO. A missing per-source figure does not fail the build when
login training is absent by design. The pooled check still fail-closes when
it cannot be computed and login training was not absent by design.

**DeLong interval.** The 95% interval on a format-only AUC is DeLong's
variance, which is deterministic (no seed and no resample). The normal
quantile is 1.959963984540054. A class with fewer than 2 rows is not
evaluable; the floor of 10 already sits above that. Bounds are clipped to
[0, 1] after the approximation. Comparisons use full precision with a
tolerance of 1e-12. Figures in this document are rendered at 3 decimal
places and are not re-rounded before the comparison.

- **FAIL** if the point estimate is `>= 0.75` and **both** classes have at
  least **50** rows. The rendered class and the real class use that same
  cutoff. This replaces a rule that hard-failed on the rendered count alone.
- **FAIL** if the point estimate is `>= 0.75`, either class has fewer than
  50 rows, and the DeLong lower bound is also `>= 0.75`.
- **WARN** if the point estimate is in `(0.65, 0.75)`, or if the point
  estimate is `>= 0.75`, either class is below 50, and the DeLong lower
  bound is `< 0.75`.
- **NOT EVALUABLE** if that small-source FAIL needs the interval and the
  scores were not supplied, or DeLong cannot be formed. A caller does not
  pass a CI bound in.
- **PASS** if the point estimate is `<= 0.65`.

The content-view AUC stays information only, per section 3. A per-source
content AUC `>= 0.95` is a **review trigger** in the audit report, not a
hard fail: a value-aware model can separate that source from real held-out
logons, and the figure has to be read next to the scorer's per-source slices.

These are the pooled bands, not a tighter cut. The cited point estimates
below all sit under 0.65, so a tighter cut would be fit to one batch of
sources. The size hard-fail now requires 50 rows in **each** class. Using
the DeLong lower bound when either class is smaller is flagged for
Finnian's decision.

Cited format-only AUC. Each figure is `in_repo: false` and citation-only.
None of them is an audit result stored in this repository:

| Cited from | Source | Format-only AUC | Proposed result |
|---|---|---|---|
| QA brief, 13 Dec 2026 | `lanl-cyber1` | 0.502 | PASS |
| QA brief, 13 Dec 2026 | `winsec-otrf-security-datasets` | 0.467 | PASS |
| QA brief, 13 Dec 2026 | `winsec-splunk-attack_data` | 0.584 | PASS |
| QA brief, 13 Dec 2026 | pooled | 0.552 | PASS |
| 3 Dec 2026 draft | each rendered source, and the pool, on the v3f-lineage builds named there | 0.50 | PASS |

The 13 Dec brief is not the same shape as the 3 Dec draft. The draft recorded
0.50 for `winsec-splunk-attack_data` and `winsec-otrf-security-datasets` only,
and a content-view AUC of about 0.998 (attack_data about 0.997, OTRF about
0.999), which would be a review trigger under the 0.95 line. The brief's
highest format-only figure is 0.584, still a PASS, and it adds the login
corpus at 0.502. The brief called that corpus `triton-lanl-sim`. The register
id is `lanl-cyber1` (CC0-1.0, already on the licence register). OTRF
Security-Datasets is MIT (`winsec-otrf-security-datasets`) and Splunk
attack_data is Apache-2.0 (`winsec-splunk-attack_data`). Those two licence
rows are citation-only: the files are not in this repository, and `fine_tune`
stays `review`. Each row pins the upstream commit SHA
(`d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` for OTRF Security-Datasets,
`5950536c6392deaf5332da997ce41c48f4ac4e05` for Splunk attack_data) and the
sha256 of that commit's LICENSE file. The draft's audit files are not in
this repository either.
The bands are not rewritten around either citation. A format-only PASS is
not a clean bill of health for source prior or content; that is what the
content-view review trigger and the shortcut rule are for.

#### Per-source shortcut macro-F1 (TODO 2)

Per-source shortcut-view macro-F1 on **validation rows of each rendered
source** is proposed as a gate under the same lift limit as section 2.3,
with a small-n rule. It does not replace section 2.3, and it does not depend
on the mixed-`all` dummy in section 2.5 (TODO 3).

For each rendered source with a computable val slice:

- Fit the majority and stratified dummies on **that source's train rows
  only**.
- Entity-only macro-F1 is the better of logistic regression and gradient
  boosting on the shortcut view, as in section 2.2. Comparisons use full
  precision and a tolerance of 1e-12. Three decimal places are how a figure
  is rendered, not how it is compared.
- `lift = entity-only macro-F1 − per-source majority dummy macro-F1`.
- The slice **passes** only if entity-only F1 is at or under
  `max(per-source majority F1, per-source stratified F1) + 0.10` **and**
  lift is **0.02 or less**.

**Too few validation rows, counted per class.**

- Every gold class needs at least **10** validation rows before the slice is
  computed. A class below 10 is INFO, even when the total is 10 or more.
  Ten is the same per-class floor as the format-only check. Without class
  counts the slice is NOT EVALUABLE. It is not treated as a total.
- Exceeding the `+ 0.10` cap is a **FAIL at any computed slice, with no
  interval**. The lift limit is what the small-source rule softens. That
  split is flagged for Finnian's decision.
- Total validation rows below **200**, and a point lift above 0.02: the
  interval is a stratified bootstrap of the paired lift. **FAIL** only if
  the CI lower bound is greater than 0.02. If the point lift is greater than
  0.02 but the lower bound is not, the result is **WARN**. If the point lift
  is 0.02 or less and the cap holds, **PASS**. Without the validation rows
  the point lift above 0.02 stays WARN. It is not a FAIL, and a caller does
  not pass a CI bound in.
- Total validation rows **200** or more: the 0.02 lift is a hard FAIL. The
  200 cutoff is the total row count. The floor of 10 is per class.
- `n_val = 0`: not computed. **WARN** if that source has **50** or more
  train rows in total, because there is then no per-class val gate. Below
  50 train rows the absence stays INFO.

**Lift interval.** The lift CI is a percentile bootstrap. It is a stratified
bootstrap by gold class. Each class is redrawn with replacement to its own
count. `random.Random(0)` and **2000** resamples. The lift on a resample is
entity macro-F1 minus majority macro-F1 on that same index set (paired).
The 95% bounds are the type-7 percentiles at 0.025 and 0.975 of those
resampled lifts. The minority class is the smallest gold class, ties broken
by the label. A resample with no minority-class rows is skipped and counted.
If the skipped share is above **0.05**, or fewer than two resamples remain,
the result is **NOT EVALUABLE**. One gold class skips every resample.

Rebalancing a source's train rows so the minority class is no longer
minority remains a rejected alternative. The cited val totals below are 56
and 95. A hard 0.02 fail on those totals is the noise the lift rule avoids.
The brief does not report per-class counts, so those rows are a point-lift
reading that assumes every class has at least 10 rows.

Cited shortcut scores on val, **not stored as an audit result in this
repository**. Lift is `max(LR, GBDT) − majority` on the figures as cited.
The 13 Dec brief does not say whether the dummies were fit on that source's
train rows. The 3 Dec draft fit them on all train rows, so its lift is not
the proposed lift.

| Cited from | Source | n_val | majority | stratified | LR | GBDT | Proposed result |
|---|---|---|---|---|---|---|---|
| QA brief, 13 Dec 2026 | `lanl-cyber1` | 56 | 0.097 | 0.305 | 0.097 | 0.097 | **PASS** (entity-only 0.097, lift 0.000; cap 0.405) |
| QA brief, 13 Dec 2026 | `winsec-splunk-attack_data` | 95 | 0.228 | 0.344 | 0.228 | 0.322 | **WARN** (entity-only 0.322, lift 0.094; cap 0.444; no CI cited) |
| QA brief, 13 Dec 2026 | `winsec-otrf-security-datasets` | 0 | — | — | — | — | not computed. WARN only if train rows are 50 or more; the brief does not give that count |
| 3 Dec 2026 draft | `winsec-splunk-attack_data` | 95 | 0.414 | 0.292 | 0.228 | 0.228 | **PASS** (lift −0.186 against the printed majority) |
| 3 Dec 2026 draft | `winsec-otrf-security-datasets` | 0 | — | — | — | — | **WARN** on the draft's 250 train rows |

The cap those citations support is the section 2.3 pair, not a new margin.
On the brief's two computable slices the `+ 0.10` cap is 0.405 and 0.444,
and both entity-only scores (0.097 and 0.322) are under it. The brief's
attack_data lift of 0.094 is above 0.02 on 95 rows, so the result is WARN
until a CI lower bound is also above 0.02. The 3 Dec attack_data lift was
negative. The difference is kept: this proposal does not treat the brief's
0.094 as a decided FAIL, and it does not treat the draft's −0.186 as the
only figure.

### 4.2 Evaluation scorer

The official scorer reports, for every predictions file:

- `all`
- `record_type=*`
- `source=*`
- `source=*|record_type=*`
- `injection=true` and `injection=false` when that field is present

Each slice includes per-class precision, recall and F1, macro-F1 (classes
with gold support), accuracy, a confusion matrix, 95% bootstrap confidence
intervals (macro-F1, malicious precision, malicious recall), and the dummy
block described in section 2.5.

The `--probe` lift gate applies to `all` and to every `record_type=*` slice.
Source slices are reported; they are not a `--probe` hard fail. That is the
in-force scorer behaviour (`eval/triton_eval/v3f.py`).

**PROPOSED, for Finnian's approval**, and not applied by the scorer: the
0.02 lift limit also applies to every `source=*` slice with `n >= 200`. For
`10 <= n < 200`, a point lift above 0.02, or a macro-F1 of 1.0, is a
**WARN** and a review trigger, not a hard fail on its own. `n < 10` is INFO.
A confirmed drop in the headline held-out login recall remains a hard fail
with tolerance 0, which is already the rule above. A source slice with
near-perfect macro-F1, or a lift well above 0.02, next to a collapsed
held-out login recall is a **FAIL** of the evaluation, even when the
format-only AUC passed. "Near-perfect" and "collapsed" have no numeric cuts
in this repository or in the 3 Dec draft, so none are invented here
(`near_perfect_or_collapsed_numeric_cuts` is null in the gate file). The
3 Dec draft's per-source scorer table is not in this repository and is not
copied here.

Report headline: novel-tuple recall on LANL red-team test rows whose
`(user, source, destination)` is absent from train and validation positives
together (`seen` is train+val). The nearest-neighbour split uses train
positives only and includes the simulated LANL source.
The project owner, 13 Dec 2026 23:27 UK, set that headline and
F = 0.20, G = 0.15. Malicious recall on all designated held-out attack keys in the test
login slice stays in the report and is still the regression metric. A drop
relative to a baseline predictions file is a fail even if overall macro-F1
rises. The default regression tolerance is **0** (any drop fails).

Held-out scoring uses QA's frozen definition: score only the renderable
post-cut keys; fail if any renderable key has no prediction row, if a listed
unrenderable key appears in the predictions or keys file, or if a renderable
key's gold label is not malicious. The exact key counts and the unrenderable
list live in the held-out definition file, not in this document. That file and
the key list are supplied out of band and must never be committed. The
repository pins only the sha256 of the sorted, normalised key list.

That v3f definition is retired. The scorer refuses to load it as a gate and
names the registry row `v3f-heldout-definition`. It stays loadable for
historical reporting. The pin remains so the exposed list can be recognised
by hash and count. Section 6 is the exclusion rule. D1' as merged; adoption
as the gate is pending the owner's own written sign-off. Train is
`[1, 424800)` and `[525600, 950400)`; buffers `[424800, 432000)` and
`[518400, 525600)`; validation day 5 `[432000, 518400)`; held-out block
`[1036800, 1078024)` minus the previously exposed 300 and the dropped
held-out host; burned `t >= 1078024`. The retired v3f set stays loaded as
do-not-train.

## 5. Licence registry

The only licence register is `docs/audits/dataset_sources.json`.
`docs/data-sources.md` is generated from it and must not be maintained as a
second copy (`python scripts/render_data_sources.py`).

A training source must be in the register **before** its rows are used.

### 5.1 Record shape

Each source object must have `id` and `fine_tune`, plus provenance fields
`origin_url`, `version`, and `sha256`. `sha256` is either 64 hex characters
or a string that starts with `n/a:` and a reason. `origin_url`, when present,
must be an `http://` or `https://` URL. Optional `aliases` are used when
resolving a row's `meta.source` or `meta.dataset`.

`fine_tune` must be one of:

- `allow` — may appear in train or validation, provided the row also carries
  a `licence`, `licence_url` and `attribution`, and `licence_url` is an
  `http://` or `https://` URL
- `deny` — must not appear in train or validation
- `review` — inventoriable, but **not** usable for training until the value
  is changed to `allow`

If `verdict` is `exclude`, `fine_tune` must be `deny`. If `verdict` is `ok`,
`fine_tune` must be `allow` or `review`. Train and validation rows are a hard
finding unless the resolved record has `fine_tune` equal to `allow`. An
untagged or unlisted source on a train or validation row is also a hard
finding.

### 5.2 Additional provenance checks on rendered login rows

The leakage audit further requires that every rendered login row used in
train or validation has an allowlisted licence of **Apache-2.0 or MIT**, a
licence URL, an upstream commit, and a source-file sha256 listed in the
build's split manifest. Copyleft sources (GPL-3.0 in the builds that
established this rule) and the eval / synthgen trees are excluded from those
rows.

This rendered-login allowlist is narrower than the register as a whole. Other
registered sources may be `allow` under other licences (for example a public
dedication or a detection-rule licence). Do not treat Apache-2.0/MIT as the
register's only permitted licences.

Sources with non-commercial terms, unapproved licences, or a pending legal
or data-protection review are recorded as `fine_tune: deny` and must not be
ingested. Live or customer telemetry is denied until a data-protection
impact assessment is complete.

Publishing a model card as a product claim needs the project owner's
approval. This file does not do that. Base-weight names are not recorded in
this repository.

## 6. DO_NOT_TRAIN handling

QA owns `eval/DO_NOT_TRAIN_REGISTRY.md`. Any path, key or entity listed
there must never appear in training data. Training prep verifies each
list's sha256 and **hard-fails** if a listed key or content marker appears
in a split within that list's scope.

The offline audit fails closed: if the exclusion lists are not passed in,
`do_not_train_checked` is false and the audit is not ok. Loading exclusions
without the held-out key list is also a hard finding.

Standing exclusions recorded in the register include:

- the evaluation tree as a whole (harness, gold, and held-out sets)
- synthgen keys and the synthgen entity namespace
  (`SYN-U…`, `SYN-C…`, `@SYNDOM`); a synthgen entity in train or
  validation is a hard finding; held-out rows may contain them, because
  that namespace is the evaluation set
- frozen held-out keys
- the exposed v3f post-cut key list. Its hash and count are `keys_sha256` and
  `n_keys` in `eval/heldout/pin.json`. The list file stays out of git. Prep
  and the audit refuse a matching row in every split, including test and
  held-out scoring. The v3f definition row stays in the register with status
  retired. Old rows are retired, never deleted
- the malware-analysis evaluation seed and its expected outputs

**Synthgen is test-only and never enters training.**

**QA guard cases are test-only and never enter training.** Prompt-injection
and related guard corpora used by QA are flagged `do_not_train: true` and
must not be used as training rows.

The committed QA guard corpora are the two fixture files below. Both were
already named in the register with `sha256: n/a`. The sha256, id, kind,
count, scope and status cells are now filled from the committed file bytes.
No other register row was edited. No `do_not_train` flag inside a fixture,
and no `DO_NOT_TRAIN.txt`, was changed.

| Path | Kind | n | Scope |
|---|---|---|---|
| `tests/fixtures/pr39_guard_gaps.jsonl` | fixture-jsonl | 91 | train/val |
| `tests/fixtures/pr41_g09_new_failures.jsonl` | fixture-jsonl | 107 | train/val |

The sha256 cells are the sha256 of those file bytes. Case text is not
repeated here. `scripts/check_dataset_register.py` fails if an active
`fixture-jsonl` row's file is missing, the byte sha256 or the row count
does not match, or a row is missing `do_not_train: true`. It does not print
case text.

Pins enforced; copy refusal not installed (wiring is a separate, approval-gated change). `scripts/check_dataset_register.py` checks the file
pin only. `hash_set_from_rows` and `row_blocked` are test helpers. They are
not called from that script, from prep, or from the guard. The existing
registry text scan still applies to these paths when the files are present.

No separate decoy corpus and no refusal corpus were found in the tree. The
example `examples/alerts/decoy-login-with-injection.json` stays an example
alert. Its licence-register id is `triton-example-alerts` with
`fine_tune: allow`. It is not added here. The malware-analysis seed row is
unchanged: the seed files are not in this repository, so the truncated
hashes already in the register were not expanded and were not re-checked.

Prep must not read training source files from the evaluation tree.

## 7. Other leakage-audit checks

These checks run in the same official leakage audit. They are summarised
here because they share the same fail-closed posture. Details of identifier
and secret patterns are in `docs/audits/data-quality.md`.

| Check | Threshold or rule | Severity |
|---|---|---|
| Time split on the time-stamped corpus | D1' as merged; adoption as the gate is pending the owner's own written sign-off. Train `[1, 424800)` and `[525600, 950400)`. Buffers `[424800, 432000)` and `[518400, 525600)`. Validation day 5 `[432000, 518400)`. Held-out block `[1036800, 1078024)` minus the previously exposed 300 and the dropped held-out host. Burned `t >= 1078024`. No train or validation row in a buffer, the gap, the held-out block, or the burned region. | Hard fail |
| Designated held-out host | Absent from train and validation at every time. | Hard fail |
| Identical alert bodies across splits | None between train and val/test (non-injection rows). | Fail or warn as implemented in the audit |
| Command-line near-duplicates | Jaccard similarity of normalised bodies `>= 0.85`; bodies shorter than 30 characters ignored. | Hard fail if across the train/held-out cut |
| Alert header (`source`, `rule`) maps to a single verdict | Maximum class share must be `< 0.95`. | Hard fail |
| Labels mixed under every underlying dataset | Maximum class share must be `< 0.95`. | Hard fail |
| Frequent entity purity in train | A value with `>= 20` rows and `>= 95%` one verdict is reported. | WARN |
| Class balance | Every verdict `>= 5%` of each split. | WARN if missed |
| Validation counts | At least 5 malicious validation rows after rendering and dedupe (about 21 expected on day 5). The validation set is non-empty. Its benign share stays inside 30–70%. The validation row count is reported and has no floor. | Hard fail on the three checks. The row count is informational |
| Login-attack floor (later wording) | At least 48 non-held-out login-source malicious rows in train and 5 in validation. The earlier wording is `min(100, 5% of login-source rows)` in the same splits. | Hard fail when login training is in scope |
| Retrieval candidate count | Recorded `k` must be 8. | Checked in the audit |
| Integrity | Each split file's sha256 must match the split manifest. | Hard fail |

Confidence must vary within each `(source, verdict)` group (more than three
distinct values). Rendered login entities, before masking, must be disjoint
from every test login entity, and no rendered login rows may appear in test.

Owner answer, relayed by Han on 3 Dec 2026: entity disjointness (section 7)
is superseded for LANL v3g only; same-source-host benign FPR is reported,
not a gate. Not waived for other datasets. It does not authorise retraining,
a model swap, a serving change, a deploy, the history purge, or changes to
old prepared builds.

Recall on v3g partly measures memorisation of the shared source host and its
users. One source host originates all held-out events; many held-out events
share a user with train. The no-leakage claim covers keys, windows, the held
host and near-duplicates, not entities.

Run size is N = 2 x kept positives, as reported by the audit. `_compose`
ties benign rows to the non-benign count (50:50), so the kept train size the
audit reports is twice the kept positives. About 2 x 302 = 604 train rows,
or 42 for 21 validation positives, is what that report would show for those
kept counts, not a promise. The pilot is a pipeline and signal check, not a
final model. A larger run needs more positive sources or a policy change
(the 50:50 mix or the 30–70% band), which is the owner's decision. `cap` is
an upper bound only: the most rows the 30–70% band allows for the kept
positives. The audit still hard-fails when the train row count exceeds that
cap. The finding guards hand-edited or foreign train files and cannot fire
on a `_compose` build. Real kept counts come from the off-git re-prep and
are not in this repository.

## 8. Gate-decision files

A **gate-decision file** is a written addendum to a leakage-audit report. It
records a rule change or an accepted exception. The raw audit file is **not**
edited: original fail text stays in the audit row, and the decision file
states how that row is to be read.

The file is official only when it records the **project owner's sign-off**,
in the owner's own words. QA can propose or accept a scoring rule, and
training prep can draft the addendum, but neither act creates the file.
Without that sign-off there is no gate-decision file, and a failing audit
remains a failing audit.

`TODO`: this ownership rule is the working convention evidenced by the
existing gate-decision addendum (created only after the project owner's
verbatim approval) and by later builds that still have lift failures and
have no decision file. A standalone committed policy paragraph, separate
from that addendum, was not found in the repository docs.

## 9. Public-safety constraints

Public documents, pull requests and evaluation summaries must not include:

- model or provider names, or base-weight names
- secrets, tokens, or credentials
- hostnames, internal URLs, machine names, or private filesystem paths
- people's names (use roles: project owner, QA, tech lead)
- dataset contents (raw events, held-out keys, entity identifiers, or
  example rows)

Findings may name a row id and the kind of match. They must not repeat a
secret. Evaluation summary JSON must not contain absolute paths, URLs or
secrets.

## 10. TODO register

Items 1 and 2 are proposed in section 4 and are not in force. Item 4 is the
fixture pin in section 6. Items 3 and 5 are still open. None of this list is
a gate-decision file.

1. Per-source format-only AUC (section 4.1). **PROPOSED, for Finnian's
   approval**, in `docs/audits/per_source_gates.json`. Not in force. The
   pooled bands in section 3 are unchanged.
2. Per-source shortcut macro-F1 on validation (section 4.1), including the
   rule for too few val rows. **PROPOSED, for Finnian's approval**. Not in
   force. Section 2.3 is unchanged.
3. Left open. A source-conditional baseline on a mixed `all` slice
   (section 2.5): netflow and endpoint only; auth aborts.
4. QA guard-case corpora in `eval/DO_NOT_TRAIN_REGISTRY.md` (section 6).
   Pins enforced; copy refusal not installed (wiring is a separate, approval-gated change).
   A decoy corpus and a refusal corpus were not
   found, so they are not listed.
5. Left open. A standalone committed policy paragraph for gate-decision
   ownership, separate from the existing addendum (section 8).
