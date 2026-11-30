# Model card attribution stub

Copy the lines below onto a future Triton model card. This stub records attribution and exclusions only. It states no quality numbers and it is not a published product claim. Publishing a model card as a product claim needs the approval in issue #15.

## Cleared uses

Cite Alexander D. Kent, Comprehensive, Multi-Source Cyber-Security Events, Los Alamos National Laboratory, 2015, doi:10.17021/1179829.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

Triton example alerts in examples/alerts/ are original Secured Cyber Solutions text under Apache-2.0.

SecureSeaHorse product documentation is first-party material under Apache-2.0.

## Not approved for fine-tuning

SigmaHQ rules are under the Detection Rule License 1.1. Keep each rule's author, a link to the rule, and the Detection Rule License notice when the rules are shared. Fine-tuning on rule text is not approved.

triton-synthgen output is evaluation-only and is not a training source.

The public-v1 held-out set (triton-heldout-public) is original synthetic evaluation data and is not a training source.

The malware-analysis eval seed is evaluation-only and is not in this repository.

Customer and live SIEM telemetry is not approved for training or for this public repository.

UNSW-NB15 is excluded. Commercial use is not granted.

CIC-IDS2017 is not approved for Triton training.

CSE-CIC-IDS2018 is not approved for Triton training.

NSL-KDD is not approved for Triton training.

## Rule

Research-only corpora, and any source whose terms do not grant commercial use, stay out of a model that ships with this Apache-2.0 project. A source has to be added to `dataset_sources.json` with verdict `ok` and `fine_tune: allow` before a training declaration may name it.
