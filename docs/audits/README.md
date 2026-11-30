# Triton data-quality audits

Two checks, both offline and both in CI:

- [Dataset licence audit](dataset-licence-audit.md) inventories every dataset or source this repo uses or has planned, with the licence, the fine-tune decision, the attribution line, and a verdict of `ok`, `needs-owner-legal-review`, or `exclude`. `python scripts/check_dataset_licences.py` fails when a source shows up that is not listed, or when a listed source is not cleared for fine-tuning.
- [Leakage and data-quality audit](data-quality.md) is `finetune/v3/audit_leakage.py`. It compares train with held-out JSONL for exact and near-duplicate overlap, scans for secrets and identifiers, and reports label stats.

No dataset files are added by these audits. Training is not run from here.
