# Triton model card (stub)

This is not a published product claim. Publishing one needs the owner's approval.
Base-weight names are not recorded in this repository. This card adds no dataset file.

Generated from `docs/audits/dataset_sources.json`. Edit the JSON, then run
`python scripts/render_model_card.py`. This file is not a second register.

## What may ship

A source may be used in a shippable commercial model only when `fine_tune` is `allow`
and `verdict` is `ok`. Research-only, evaluation-only, unapproved and encumbering
sources are excluded. A held-out set stays on `eval/DO_NOT_TRAIN_REGISTRY.md` as well.

## Excluded from a shippable model

- `triton-synthgen` (Apache-2.0): Evaluation holdout. Do not train on it.
- `triton-heldout-public` (Apache-2.0): Evaluation holdout. Do not train on it. The sha256 is eval/frozen/public-v1/manifest.json. Labels are AI-drafted and pending human review.
- `malware-analysis-eval-seed` (Apache-2.0): Eval-only items ma-01 through ma-06. Provenance is unknown. Do not train on them.
- `customer-siem-telemetry` (unapproved): Excluded from training until a GDPR data-protection impact assessment is complete.
- `unsw-nb15` (copyright, commercial use only with written author permission): excluded pending licence review. Do not ingest. The project page requires citation of Moustafa and Slay, MilCIS, IEEE, 2015; Moustafa and Slay, Information Security Journal: A Global Perspective, 2016; Moustafa et al., IEEE Transactions on Big Data, 2017; Moustafa et al., Data Analytics and Decision Support for Cybersecurity, Springer, 2017; and Sarhan, Layeghy, Moustafa, and Portmann, BDTA/WiCON 2020.
- `winsec-otrf-security-datasets` (MIT): MIT licence. Cite the OTRF Security-Datasets project. Cited gate figures are citation-only. The files are not in this repository. Pinned commit d9d40ef123d2c87d5d3df28c96bcab4f0faccc87. The sha256 is that commit's LICENSE file.
- `winsec-splunk-attack_data` (Apache-2.0): Apache-2.0. Cite the Splunk attack_data repository. Cited gate figures are citation-only. The files are not in this repository. Pinned commit 5950536c6392deaf5332da997ce41c48f4ac4e05. The sha256 is that commit's LICENSE file.

## Sources

| id | licence | fine-tune | verdict | attribution |
| --- | --- | --- | --- | --- |
| `lanl-cyber1` | CC0-1.0 | allow | ok | Cite Alexander D. Kent, Comprehensive, Multi-Source Cyber-Security Events, Los Alamos National Laboratory, 2015, doi:10.17021/1179829. |
| `mitre-attack` | ATT&CK-Terms | allow | ok | © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Prefer a technique ID, its name, and a short rationale. Do not train on long verbatim technique text. |
| `sigmahq-rules` | DRL-1.1 | allow | ok | Detection Rule License 1.1. For each rule used, keep the author, a link to the rule, and the DRL notice. |
| `triton-example-alerts` | Apache-2.0 | allow | ok | Original examples in this repository. |
| `triton-synthgen` | Apache-2.0 | deny | exclude | Evaluation holdout. Do not train on it. |
| `triton-heldout-public` | Apache-2.0 | deny | exclude | Evaluation holdout. Do not train on it. The sha256 is eval/frozen/public-v1/manifest.json. Labels are AI-drafted and pending human review. |
| `malware-analysis-eval-seed` | Apache-2.0 | deny | exclude | Eval-only items ma-01 through ma-06. Provenance is unknown. Do not train on them. |
| `customer-siem-telemetry` | unapproved | deny | exclude | Excluded from training until a GDPR data-protection impact assessment is complete. |
| `seahorse-product-docs` | Apache-2.0 | allow | ok | First-party product text. |
| `unsw-nb15` | copyright, commercial use only with written author permission | deny | exclude | excluded pending licence review. Do not ingest. The project page requires citation of Moustafa and Slay, MilCIS, IEEE, 2015; Moustafa and Slay, Information Security Journal: A Global Perspective, 2016; Moustafa et al., IEEE Transactions on Big Data, 2017; Moustafa et al., Data Analytics and Decision Support for Cybersecurity, Springer, 2017; and Sarhan, Layeghy, Moustafa, and Portmann, BDTA/WiCON 2020. |
| `cic-ids2017` | UNB dataset terms, citation required | allow | ok | Cite Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP, 2018. |
| `cse-cic-ids2018` | UNB dataset terms, citation required | allow | ok | Cite the CSE-CIC-IDS2018 dataset and Sharafaldin, Lashkari, and Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP, 2018. Link the AWS registry at https://registry.opendata.aws/cse-cic-ids2018/. |
| `nsl-kdd` | UNB dataset terms, citation required | allow | ok | Cite Mahbod Tavallaee, Ebrahim Bagheri, Wei Lu, and Ali A. Ghorbani, A Detailed Analysis of the KDD CUP 99 Data Set, IEEE CISDA, 2009. Credit the KDD Cup 99 data set that NSL-KDD is derived from. |
| `winsec-otrf-security-datasets` | MIT | review | ok | MIT licence. Cite the OTRF Security-Datasets project. Cited gate figures are citation-only. The files are not in this repository. Pinned commit d9d40ef123d2c87d5d3df28c96bcab4f0faccc87. The sha256 is that commit's LICENSE file. |
| `winsec-splunk-attack_data` | Apache-2.0 | review | ok | Apache-2.0. Cite the Splunk attack_data repository. Cited gate figures are citation-only. The files are not in this repository. Pinned commit 5950536c6392deaf5332da997ce41c48f4ac4e05. The sha256 is that commit's LICENSE file. |

## Citation-required corpora

ATT&CK, Sigma under the Detection Rule License, LANL cyber1, CIC-IDS2017,
CSE-CIC-IDS2018 and NSL-KDD require the attribution in the register on any
description of that corpus. UNSW-NB15 stays excluded until written author
permission is on file. Customer and live SIEM telemetry stays excluded until
a GDPR data-protection impact assessment is complete.
