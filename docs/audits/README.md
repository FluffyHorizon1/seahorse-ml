# Audits

The licence register is [`dataset_sources.json`](dataset_sources.json). [`../data-sources.md`](../data-sources.md) is generated from it (`python scripts/render_data_sources.py`). The model-card stub is [`../model-card.md`](../model-card.md) (`python scripts/render_model_card.py`). It is not a product claim. Do not keep a second copy.

The leakage audit is [`data-quality.md`](data-quality.md). `finetune/v3/audit_leakage.py` reads the register and fails closed unless DO_NOT_TRAIN exclusions are checked.

Leakage-gate and evaluation conventions: [`../leakage-gate-and-eval-conventions.md`](../leakage-gate-and-eval-conventions.md).

No dataset files are added. Training is not run from here.
