# Eval summary contract for Triton Analytics (v1)

- Schema: `schemas/eval_summary.v1.schema.json` (JSON Schema 2020-12); index: `schemas/eval_index.v1.schema.json`.
- Example (synthetic fixture + mocks): `examples/eval_summary.example.json`.
- `schema: "triton-eval-summary"`, `schema_version: "1.x.y"` (semver). Additive fields = MINOR bump; rename/removal/type
  change = MAJOR bump (new file `eval_summary.v2.schema.json`). Dashboard should accept any `1.*` and ignore unknown keys.
- Every key is always present; missing data is `null` (views carry `available` + `unavailable_reason`).
- Privacy: no secrets, env values, endpoint URLs, raw LANL lines/event fields, or absolute paths (file names + SHA-256 only).

## v3f scoring summary (1.2.0)

`schemas/eval_summary.v1_2.schema.json` is additive over 1.0.0: optional top-level `task` (`v3f-scoring`) and `v3f`
(verdict, checks, headline, held-out, regression, novel-tuple gate, slices). Strip those two keys and the rest still validates against
`eval_summary.v1.schema.json`. See `docs/v3f_scoring.md`. Synthetic example: `examples/v3f_summary.example.json`.
Real v3f predictions are not in this repo; the GPU eval re-run is pending.

## Top-level keys
`schema`, `schema_version`, `run`, `systems[]`, `comparisons[]`. Schema 1.2.0 also allows `task` and `v3f`.
- `run`: run_id, created_at (UTC `Z`), harness {name, version, git_sha|null, source_sha256}, config_sha256, seed, mode
  (mock|live|file|mixed), live, synthetic_fixture, secondary_experiment, split, dataset {id, key_scheme, n_rows,
  counts_per_class, eval_sha256, event_keys_sha256, manifest_sha256, sources[]}, attack {version, modified, sha256, file},
  training_manifest {file, sha256, seed}|null, overlap_check|null, input_format, labels, attack_labels {weak, gold},
  bootstrap {n_boot, seed, ci_level}, artifacts[{file, sha256}].
- `systems[]`: name, role (baseline|fine_tune|ablation), ablation_of, adapter {type, live, use_attack_candidates}, n,
  failures, views {raw, as_shipped} each with headline (malicious-vs-benign macro F1 + CI), escalate_vs_benign,
  multiclass (per_class list in label order, confusion_matrix with row_labels/col_labels), scores (PR/ROC-AUC + coverage,
  raw only), guardrails (as_shipped only); attack_validity (raw IDs); attack_match [weak, gold] with label_source.
- `comparisons[]`: a, b, delta_is "b_minus_a", kind (primary|ablation), views {raw, as_shipped}: headline_delta (+CI),
  accuracy_delta (+CI), mcnemar {a_right_b_wrong, a_wrong_b_right, p_exact}.

## Files
```
<summary_dir>/index.json                      runs newest-first {run_id, created_at, path, headline_*...}, latest
<summary_dir>/latest/eval_summary.json        copy of the newest run (temp file + fsync + rename: never partial)
<summary_dir>/<run_id>/eval_summary.json      per-run copy
results/<run_id>/eval_summary.json            always, next to metrics.json / report.md
```
`summary_dir` = config `summary.output_dir` (default: the results root). The index is updated under a file lock.

## Proposed handoff
- Publish only the summary tree (not eval.jsonl, predictions or LANL data) to the dashboard host. The push is one-way.
- Flip `latest/` and `index.json` together so a reader never sees a partial update.
- Dashboard reads `index.json` for the run list and `latest/eval_summary.json` for the default view; checks
  `schema == "triton-eval-summary"` and `schema_version` major == 1; shows empty states for nulls / missing files.
