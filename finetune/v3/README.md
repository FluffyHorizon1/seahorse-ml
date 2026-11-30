# finetune/v3

`v3_guard.py` holds the Triton v3 leakage rules that `prep_v3.py` and the leakage audit both import, so CI can test them on CPU
with no data, network or GPU:

- the QA-agreed LANL cyber1 slice (test is t >= 1078024; host C22409 is fully held out; train t < 950400;
  val 1036800 <= t < 1070824; the gaps are buffers)
- the `lanl-cyber1-v1` key scheme
- `DO_NOT_TRAIN` exclusion lists, sha256-verified, from QA's registry (`DO_NOT_TRAIN_REGISTRY.md`)
- the synthgen entity regex (`^SYN-(U|C)\d+`, `@SYNDOM`)
- command-line normalisation and near-duplicate detection

Datasets, key lists and checkpoints are never committed (see `scripts/check_repo_hygiene.py`).
