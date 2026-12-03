# v3 fine-tune plan

Plan for issue #9. It does not train a model, and it does not add data, weights, or key lists.
Related issues: #3 (frozen prompt baseline), #4 (held-out gold set), #23 (preparation and leakage audit).
Dataset licences are the register in #27, `docs/audits/dataset_sources.json`. A shipped adapter may depend
only on a local base model whose licence is recorded there and is compatible with this repository.

Publishing a model card still needs the owner's approval. This file is not that model card.

## Training target

A QLoRA adapter on the local base model. No adapter is in this repository. No serving model is named.

The run size is N = 2 x kept positives, as reported by the audit. `_compose` ties benign rows to
the non-benign count (50:50), so the kept train size the audit reports is twice the kept positives.
About 2 x 302 = 604 train rows, or 42 for 21 validation positives, is what that report would show
for those kept counts, not a promise. The pilot is a pipeline and signal check, not a final model.
A larger run needs more positive sources or a policy change (the 50:50 mix or the 30–70% band),
which is the owner's decision. `cap` is an upper bound only: the most rows the 30–70% band allows.
The audit still hard-fails when train rows exceed that cap. That finding guards hand-edited or
foreign train files and cannot fire on a `_compose` build. Real kept counts come from the off-git
re-prep and are not in this repository. No learning rate, adapter rank, batch size, or sequence
length is set in this plan.

## Data

Each example is a LANL-derived pair: an alert rendered as `triton_lanl_auth_features_v1`, and a target
that validates as triage-v1 (`src/triton_triage/data/triage-v1.schema.json`).

The input fields, in the order fixed by `eval/triton_eval/render.py`, are `user`, `src_computer`,
`dst_computer`, `pair_seen_in_baseline`, `user_known_dst_count`, `dst_new_for_user`, and
`src_activity_baseline`. The renderer describes that format as one authentication event (user, source,
destination) plus the four baseline features. This plan does not define a new labelling rule. Targets are produced by the
preparation step in #23. The leakage guard already expects a row shaped as `id`, `alert`, `gold`, and
`meta` (`finetune/v3/v3_guard.py`).

The split is D1' as merged; adoption as the gate is pending the owner's own written sign-off. It is
the one in `lanl_split`. The v3f windows are retired. The v3f set stays loaded as do-not-train and
is not a scoring gate. Recall on v3g partly measures memorisation of the shared source host and its
users. One source host originates all held-out events; many held-out events share a user with train.
The no-leakage claim covers keys, windows, the held host and near-duplicates, not entities.

| Region | Window | Role |
| --- | --- | --- |
| Train | `[1, 424800)` and `[525600, 950400)` | The only rows a run may use. |
| Buffers | `[424800, 432000)` and `[518400, 525600)` | Neither train nor validation. |
| Gap | `[950400, 1036800)` | Neither train nor validation. |
| Validation | day 5, `[432000, 518400)` | Not part of the run. |
| Held-out block | `[1036800, 1078024)` | Minus the previously exposed 300 and the dropped held-out host. |
| Burned | `t >= 1078024` | Not train, validation, or the held-out block. |

Any record whose source or destination is the held-out host constant `HOLD_HOST` is dropped in every
region. The host identifier stays in `v3_guard.py` and is not repeated here. Benign features look
forward 7200 seconds. A benign row in the last 7200 seconds of the held-out block is burned, because
that window reaches `t >= 1078024`. A malicious row at the same time stays in the block.

Validation must be non-empty and must keep at least 5 malicious rows after rendering and dedupe
(about 21 are expected on day 5). Its benign share stays inside 30–70%. The validation row count is
reported and has no floor.

N = 2 x kept positives, as reported by the audit, counts train-split examples only. Validation
examples are not part of that run.

Every training example carries a `source` field and a `licence` field (#15, #23). Which corpora may be
used is `docs/audits/dataset_sources.json`. LANL-derived rows are allowed there. A research-only or
non-commercial source is excluded. UNSW-NB15 stays deny pending a follow-up: `unsw-nb15` is
`fine_tune: deny` in that register, and this plan does not ingest it. The frozen gold set from #4 is
never training data (#9). Lists named in `eval/DO_NOT_TRAIN_REGISTRY.md` are excluded, and those key
lists stay out of git.

`prep_v3.py` and the leakage-audit entry point are not in the repository yet (#23). Nothing is trained
until G2 is accepted.

## Compute

Training, if it is approved, uses fp32 compute. bf16 is not used. The local base
model is loaded with NF4 quantisation.

A larger local model is a memory probe only. It is not trained, it is not the adapter base, and it is
not shipped. This plan does not claim that either model fits. The probe writes down what happened.

## Ship gate

The same harness as #3 scores the adapter against the frozen prompt baseline. The adapter is kept only
if all of the following hold:

- It beats that baseline on the D1' held-out block. Issue #9 defines "better" as
  the agreed gate, including F1 and verdict quality, without a numeric margin in this plan.
- It does not lose benign accuracy (#9).
- It does not regress on the #4 gold set.
- It does not regress on the injection case. Issue #3 requires that case not to produce a benign or
  allow-list outcome.

There is no measured baseline score to cite yet. This plan does not invent one. When a frozen baseline
run exists, the comparison links that run definition and does not quote scores into this file.

The current model stays tagged `v0` so it can be restored (#9). A fine-tuned adapter becomes the
default only when the owner approves that promotion at G4. Weights, datasets, and key lists are not
committed (`scripts/check_repo_hygiene.py`).

## Gates

Triton QA accepts G0, G1, and G2. G3 and G4 are owner approvals of one specific decision each. Paid
cloud compute is not started without the G3 approval (#9). Public CI stays a CPU fixture run and does
not call a live model (#3).

### G0 — frozen baseline and gold set

The #3 prompt baseline can be reproduced from the harness on the exposed set. That baseline is not
a gate. The #4 gold set is frozen: at least 100 alerts, group-wise rather than row-wise, with a checksum
manifest, and never used as training data. It includes the injection case. Triton QA accepts the freeze.
Later comparison uses
this freeze and no later edit of it.

### G1 — licence register

`docs/audits/dataset_sources.json` (#27) is the register for #15, and it is clean for this run. Every
training example's `source` and `licence` are allowed there. A research-only or non-commercial source
is excluded. UNSW-NB15 stays deny pending a follow-up. Triton QA accepts that the register and the
prepared examples agree.

### G2 — data-quality audit

#23 preparation and the leakage audit run on the train split above. The audit emits a training manifest
in the shape of `eval/fixtures/train_manifest.synthetic.json`, suitable for
`python -m triton_eval check-overlap` and `check-window`, and a report of counts, hashes, and pass/fail
only. The report does not include key lists. Triton QA accepts the report only if every limit below
passes:

- Benign share is 30–70%.
- Validation is non-empty, has at least 5 malicious rows after rendering and dedupe, and stays inside that benign band. The validation row count is reported and has no floor.
- The train row count does not exceed the compose cap. That cap is an upper bound only and guards hand-edited or foreign train files. It cannot fire on a `_compose` build. Planned run size is N = 2 x kept positives, as reported by the audit. The pilot is a pipeline and signal check, not a final model. A larger run needs more positive sources or a policy change (the 50:50 mix or the 30–70% band), which is the owner's decision.
- Injection share is 2–15%.
- Inter-annotator kappa is at least 0.70 on a sample of max(100 rows, 5%).
- Any `DO_NOT_TRAIN` hit, or any held-out leakage hit, is an automatic fail.
- Live or customer telemetry is excluded pending a data-protection impact assessment (DPIA).

Missing or excluded `licence` values also fail the audit.

### Environment probe

This is a prerequisite for the G3 request, not a gate. On a consumer GPU, record whether the QLoRA
setup (NF4 quantisation, fp32 compute, no bf16) can run, and whether a larger local model loads as a
memory probe. The probe does not train and does not emit an adapter. The note does not approve a run.

### G3 — owner approves a specific run

The run does not start until G0, G1, and G2 are accepted and the owner approves this run, not training
in general. The private run request records the base model identifier, the example count, the number of
epochs, and the data time window. This public plan does not name that model. The run size is
N = 2 x kept positives, as reported by the audit, for one epoch, on the D1' train windows, with the
buffers, the gap, burned rows, and `HOLD_HOST` excluded. The pilot is a pipeline and signal check,
not a final model. Paid cloud compute needs the same approval. After the run, the
ship gate above is scored against the G0 freeze. If that gate fails, the adapter is not promoted and
`v0` stays the default.

### G4 — promotion

The adapter becomes the default only after the owner approves that promotion. The `v0` tag is kept for
rollback.
