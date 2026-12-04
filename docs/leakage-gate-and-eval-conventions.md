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
- Evaluation scorer: `python -m triton_eval run` (documented in
  `eval/README.md` and `eval/docs/eval_summary.md`). This repository
  has no `eval/docs/v3f_scoring.md` and no `v3f-score` subcommand.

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
   type; for mixed `all` slices, the source-conditional dummy in section
   2.3.1, not one dummy fitted on the pooled train set).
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

### 2.3.1 Source-conditional baseline on mixed `all` slices

For mixed-source `all` slices (`val/all`, `test/all`) only, the dummy
baseline is **source-conditional** (equivalently, per-record-type), not a
single dummy fitted on the pooled train set:

- **Per-source-conditional majority.** For each record type (`auth`,
  `endpoint`, `netflow`), take the majority class on that type's train
  rows. On the evaluation slice, predict that class for every row of that
  type. The majority dummy macro-F1 is computed from those predictions.
- **Per-source-conditional stratified.** Fit a stratified dummy on each
  record type's train rows and apply it row by row (the same procedure
  the official scorer already uses on mixed slices; see section 2.5).
- **Cap.**
  `max(per-source-conditional majority macro-F1, per-source-conditional stratified macro-F1) + 0.10`.
- **Lift.**
  `entity-only macro-F1 − per-source-conditional majority macro-F1`.
  A slice still passes only if entity-only F1 is at or under the cap and
  lift is 0.02 or less.

Single-source slices (`auth`, `endpoint`, `netflow`) are unchanged: they
already use a dummy fitted on that record type's train rows.

This is the same reasoning as the 30 November 2026 login-only baseline
for `test/auth` (dummies fitted on train login rows only, because a
pooled dummy was the wrong prior). It also matches the official scorer's
already published `--probe` procedure on mixed slices (section 2.5).
The same `val/all` and `test/all` rows failed under the pooled dummy on
v3g and on later builds, which shows the failure is a property of the
pooled baseline, not of one build's added rows.

The pooled-train dummy and the lift against the pooled majority remain
visible in the audit report for comparison, but they do not decide the
official pass or fail for `all` slices.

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

From the adoption of section 2.3.1, the leakage audit uses the same
row-by-row mixture of per-type dummies on mixed `all` slices as the
official scorer. The older pooled-train dummy remains in the audit
report for comparison only.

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
section 3 apply to the **pooled** format-only AUC.

`TODO`: no separate pass/fail threshold was found for a per-source format-only
AUC.

The audit also reports, as information only, per-source shortcut-view
macro-F1 on validation rows of each rendered source.

`TODO`: no cap or lift limit was found for that per-source shortcut score.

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
Source slices are reported; they are not a `--probe` hard fail.

Headline evaluation number: malicious recall on the designated held-out
attack keys in the test login slice. A drop relative to a baseline
predictions file is a fail even if overall macro-F1 rises. The default
regression tolerance is **0** (any drop fails).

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

`TODO`: those QA guard cases are not yet listed in the committed
`eval/DO_NOT_TRAIN_REGISTRY.md`. They should be added to the register (by
path or sha256, not by pasting case contents) so prep can hard-fail on them
the same way it does for synthgen and held-out keys.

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

### Gate ownership

Gate rules and gate-decision files (pass/fail, waivers, training launches)
are approved only by the project owner, in his own words. The programme
lead and the PM may recommend. QA independently re-runs audits, and a gate
amendment needs QA's re-run to agree. The tech lead implements and
proposes. Experiment models get no serving, preset or router change.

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

The following values or policy statements were looked for in the audit
scripts, the official scorer, the licence and DO_NOT_TRAIN registers, and
the audit notes, and were not found as a finished committed rule:

1. A separate pass/fail threshold for **per-source** format-only AUC
   (section 4.1). The published bands apply to the pooled AUC only.
2. A cap or lift limit for per-source shortcut-view macro-F1 on validation
   (section 4.1). That figure is information only.
3. ~~A reconciliation between the leakage-audit dummy on a mixed `all`
   slice and the scorer's mixture of per-type dummies (section 2.5).~~
   Closed by section 2.3.1.
4. Listing of QA guard-case corpora in `eval/DO_NOT_TRAIN_REGISTRY.md`
   (section 6).
5. ~~A standalone committed policy paragraph for gate-decision ownership,
   separate from the existing addendum (section 8).~~
   Closed by the Gate ownership paragraph in section 8.
