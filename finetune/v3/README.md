# finetune/v3

`v3_guard.py` holds the Triton v3 leakage rules that a future `prep_v3.py` and `audit_leakage.py` both import, so CI can test them on CPU
with no data, network or GPU:

- the QA-agreed LANL cyber1 slice (test is t >= 1078024; host C22409 before that cut is dropped, not labelled test;
  train t < 950400; val 1036800 <= t < 1070824; the gaps are buffers)
- the `lanl-cyber1-v1` key scheme
- `DO_NOT_TRAIN` exclusion lists, sha256-verified, from QA's registry (`DO_NOT_TRAIN_REGISTRY.md`).
  `exclusions.public.json` is the committed list for the synthetic public-v1 held-out set. Load it with
  `load_exclusions(path, root=<repo>)`. The LANL key file stays out of git; its expected sha256 is
  `eval/frozen/lanl-cyber1-v3.json`.
- the synthgen entity regex (`^SYN-(U|C)\d+`, `@SYNDOM`)
- command-line normalisation and near-duplicate detection

Datasets, key lists and checkpoints are never committed (see `scripts/check_repo_hygiene.py`).

`audit_leakage.py` is a small offline leakage check that `prep_v3.py` (issue #23) can import. It does not prepare rows and it does not keep a licence register.

```bash
python finetune/v3/audit_leakage.py --train train.jsonl --heldout heldout.jsonl --out report.json
```

It fails on train/held-out duplication, command-line near-duplicates, LANL window mistakes, synthgen entities in train or val, broken labels, and secrets or clear identifiers. The report is counts, hashes, and pass/fail. See `docs/audits/data-quality.md`.
