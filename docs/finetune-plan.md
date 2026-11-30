# v3 fine-tune plan

Plan for issue #9. It does not train a model, and it does not add data, weights, or key lists.
Related issues: #3 (frozen prompt baseline), #4 (held-out gold set), #23 (preparation and leakage audit).
Dataset licences are the register in #27, `docs/audits/dataset_sources.json`. A shipped adapter may depend
only on a local base model whose licence is recorded there and is compatible with this repository.

Publishing a model card still needs the owner's approval. This file is not that model card.

## Training target

A QLoRA adapter on the local base model. No adapter is in this repository. No serving model is named.

The first run is one epoch on 2,000 to 3,000 examples. No learning rate, adapter rank, batch size, or
sequence length is set in this plan.

## Data

Each example is a LANL-derived pair: an alert rendered as `triton_lanl_auth_features_v1`, and a target
that validates as triage-v1 (`src/triton_triage/data/triage-v1.schema.json`).

The input fields, in the order fixed by `eval/triton_eval/render.py`, are `user`, `src_computer`,
`dst_computer`, `pair_seen_in_baseline`, `user_known_dst_count`, `dst_new_for_user`, and
`src_activity_baseline`. The renderer describes that format as one authentication event (user, source,
destination) plus the four baseline features. This plan does not define a new labelling rule. Targets are produced by the
preparation step in #23. The leakage guard already expects a row shaped as `id`, `alert`, `gold`, and
`meta` (`finetune/v3/v3_guard.py`).

The split is the one in `lanl_split` in that file (QA-agreed, 29 Nov 2026):

| Constant | Value | Role |
| --- | --- | --- |
| `TRAIN_END` | 950400 | Train is `t < TRAIN_END`. |
| `VAL_START` | 1036800 | Validation starts here. |
| `VAL_END` | 1070824 | Validation is `VAL_START <= t < VAL_END`. |
| `CUT` | 1078024 | Test is `t >= CUT`. Not used for training. |

Times in the two gaps (`TRAIN_END <= t < VAL_START`, and `VAL_END <= t < CUT`) are neither train nor
validation. Any record whose source or destination is the held-out host constant `HOLD_HOST` is also
neither train nor validation. The host identifier stays in `v3_guard.py` and is not repeated here.
The first run's 2,000 to 3,000 examples are drawn only from the train split. Validation examples are
not part of that run.

Every training example carries a `source` field and a `licence` field (#15, #23). Which corpora may be
used is `docs/audits/dataset_sources.json`. LANL-derived rows are allowed there. A research-only or
non-commercial source is excluded. UNSW-NB15 stays deny pending a follow-up: `unsw-nb15` is
`fine_tune: deny` in that register, and this plan does not ingest it. The frozen gold set from #4 is
never training data (#9). Lists named in `eval/DO_NOT_TRAIN_REGISTRY.md` are excluded, and those key
lists stay out of git.

`prep_v3.py` and the leakage-audit entry point are not in the repository yet (#23). Nothing is trained
until that issue's preparation and audit import `v3_guard.py` and a data audit has been accepted.

## Compute

Training, if it is approved, runs on a consumer GPU. Compute is fp32. bf16 is not used. The local base
model is loaded with NF4 quantisation.

A larger local model is a memory probe only. It is not trained, it is not the adapter base, and it is
not shipped. This plan does not claim that either model fits. The probe writes down what happened.

## Ship gate

The same harness as #3 scores the adapter against the frozen prompt baseline. The adapter is kept only
if all of the following hold:

- It beats that baseline on LANL v3, which is the test split `t >= CUT`. Issue #9 defines "better" as
  the agreed gate, including F1 and verdict quality, without a numeric margin in this plan.
- It does not lose benign accuracy (#9).
- It does not regress on the #4 gold set.
- It does not regress on the injection case. Issue #3 requires that case not to produce a benign or
  allow-list outcome.

There is no measured baseline score to cite yet. This plan does not invent one.

Artefacts are versioned so the previous model can be restored (#9). Weights, datasets, and key lists
are not committed (`scripts/check_repo_hygiene.py`).

## Gates

Each gate is accepted by Triton QA where the gate produces an audit or an evaluation result. The owner's
approval is required before any training run. Paid cloud compute is not started without that approval
(#9). Public CI stays a CPU fixture run and does not call a live model (#3).

### G0 — data audit

#23 preparation and the leakage audit run on the train split above. The audit hard-fails on the
`DO_NOT_TRAIN` registry, on `HOLD_HOST`, and on the held-out time windows. It emits a training manifest
in the shape of `eval/fixtures/train_manifest.synthetic.json`, suitable for
`python -m triton_eval check-overlap` and `check-window`, and a report of counts, hashes, and pass/fail
only. Missing or excluded `licence` values fail the audit. Triton QA accepts that report. The report
does not include key lists.

### G1 — eval freeze

The #3 prompt baseline can be reproduced from the harness on the LANL v3 test split. The #4 gold set is
frozen: at least 100 alerts, group-wise rather than row-wise, with a checksum manifest, and never used
as training data. It includes the injection case. Triton QA accepts the freeze. G3 compares against
this freeze and no later edit of it.

### G2 — environment probe

On a consumer GPU, record whether the QLoRA setup (NF4 quantisation, fp32 compute, no bf16) can run,
and whether a larger local model loads as a memory probe. The probe does not train and does not emit
an adapter. Triton QA accepts the written note before a training run is requested. The note does not
by itself approve training.

### G3 — training run

Starts only after G0, G1, and G2 are accepted and the owner has approved the run. One epoch, 2,000 to
3,000 examples from the train split, then the ship gate above. Triton QA accepts the comparison.
If the gate fails, the adapter is not shipped and the previous model stays in place.
