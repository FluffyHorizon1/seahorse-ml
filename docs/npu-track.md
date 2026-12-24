# NPU and integrated-GPU inference track

Plan for running Triton triage inference on a local neural processing unit (NPU) or
integrated GPU (iGPU), without CUDA. This document is a plan only. It adds no weights,
no datasets, and no training runs, and it does not change the triage contract.

Related work:

- #9: keep a fine-tune only if it beats the frozen prompt baseline without losing benign
  accuracy or prompt-injection resistance. This track uses the same "no regression" idea
  for an inference-runtime change.
- #10: two-tier inference. A tier that is unavailable or times out returns `needs_human`,
  and local resource limits are respected.
- #16: a local live-model regression outside public CI, which fails on schema or
  injection regressions.
- #23 (closed): the data-preparation and leakage-audit gate. Its conventions are written
  up in [`docs/leakage-gate-and-eval-conventions.md`](leakage-gate-and-eval-conventions.md).
- #57: the offline CPU prompt-rule baseline (`score-public`) and the fail-closed
  `beats_baseline` gate on `eval/frozen/public-v1/`.

## Scope and ownership

- This track covers inference only: feasibility, conversion or quantisation, latency and
  memory measurement, and scoring. Fine-tuning (#9), its evals, and the data-quality and
  leakage audit stay with their current owners.
- Any data used by this track passes the existing leakage and data-quality gate unchanged
  (see #23 and [`docs/leakage-gate-and-eval-conventions.md`](leakage-gate-and-eval-conventions.md)).
  This track does not modify that gate, `finetune/v3`, `eval/frozen`, or the
  `DO_NOT_TRAIN` registry. A proposed change to the gate goes through its owners as a
  separate pull request.
- Public notes from this track follow the public-safety constraints in section 9 of the
  conventions document: no host names, machine names, model or provider names, absolute
  paths, secrets, or dataset contents.

## Steps

### (a) Feasibility

- Confirm that the NPU and the integrated GPU are visible to a supported local inference
  runtime.
- Record the supported Python and runtime versions, and the driver versions where the
  runtime reports them, as counts and version numbers only.
- The read-only helper [`scripts/npu_env_check.py`](../scripts/npu_env_check.py) reports the
  OS family, Python version, CPU count, total and available RAM, and whether optional
  accelerator runtimes are installed. By default it does not import those runtimes.
  With `--probe-devices` it imports the OpenVINO runtime, if installed, and reports the
  number of visible devices per class (CPU, GPU, NPU). Output is JSON with counts and
  flags only.

```bash
python scripts/npu_env_check.py
python scripts/npu_env_check.py --probe-devices
```

Exit criterion: a supported runtime lists at least one NPU or GPU device, and the Python
and runtime versions are recorded. If neither device is visible, the track stops here and
records why.

### (b) Conversion or quantisation and measurement

- Convert or quantise a small baseline model for the NPU or integrated GPU, using weights
  that are already licence-clean for this project. Converted artefacts stay out of git
  (the repo hygiene gate rejects weight and model files).
- Measure latency (for example median and p95 per alert) and peak memory on
  representative alert sizes: short, typical and near the maximum accepted alert size.
- Record the runtime, device class, precision and batch size with each measurement.

Exit criterion: a converted model loads and runs on the target device class, with latency
and peak memory recorded for each alert size.

### (c) Scoring against the frozen baseline

- Score the converted model with the existing frozen evaluation harness on
  `eval/frozen/public-v1/`, and compare it with the CPU prompt-rule baseline from #57
  (`python -m triton_eval score-public` and `beats_baseline`). See
  [`docs/leakage-gate-and-eval-conventions.md`](leakage-gate-and-eval-conventions.md) for the
  scoring conventions.
- `beats_baseline` is fail-closed. It requires higher macro F1, benign F1 that does not
  fall, no prompt-injection row predicted benign, `schema_invalid` of 0, and matching
  set, prompt and file hashes. A malformed report raises instead of passing.
- Beyond that gate, this track requires no regression in schema validity, benign
  accuracy, or prompt-injection cases compared with the same model on the CPU runtime.
  A conversion or quantisation that changes verdicts is treated as a regression until
  reviewed.
- Live-model scoring runs locally only, as in #16, never in public GitHub Actions. Only
  aggregate rates are reported. Prediction files and per-row answers are not committed.

Exit criterion: the comparison is recorded as aggregate numbers, and every no-regression
condition holds.

### (d) Documented local run path

- Document a local run path that respects host resource limits: one model loaded at a
  time where memory is tight, a bounded context length, and a per-alert timeout.
- Failures, timeouts, device errors, and invalid output return `needs_human` with no
  verdict, exactly as the existing validation path does. They never return a guessed
  verdict.
- The run path is opt-in configuration. The default CPU path is unchanged.

Exit criterion: the run path is documented, and tests show that a failure or timeout
yields `needs_human`.

## Status

Not started beyond this plan and the environment check. No feasibility result, converted
model, or measurement is recorded yet.
