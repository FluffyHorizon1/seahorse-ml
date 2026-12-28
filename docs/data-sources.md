# Data sources and licences

Generated from `docs/audits/dataset_sources.json`. Edit the JSON, then run
`python scripts/render_data_sources.py`. This file is not a second register.

Publishing a model card as a product claim needs the owner's approval. This file does not do that.
Base-weight names are not recorded in this repository.

Live and customer SIEM data are excluded from training until a GDPR data-protection impact
assessment is complete.

## LANL cyber1

The download page https://csr.lanl.gov/data/cyber1/ shows a CC0 mark
(https://i.creativecommons.org/p/zero/1.0/) and prints this dedication:

> To the extent possible under law, Los Alamos National Laboratory has waived all copyright
> and related or neighboring rights to Comprehensive, Multi-Source Cyber-Security Events.
> This work is published from: United States.

That dedication is the CC0 1.0 waiver statement. The badge is CC0 1.0, so the register records
`CC0-1.0`. The page does not paste the full CC0 legal code, and it does not add a non-commercial
term. It does ask for the Kent 2015 citation (doi:10.17021/1179829). The waiver text does not
make that citation a condition of the waiver. This project still requires the citation on any
description of the corpus. The page's Notes section records public release LA-UR-15-23810 and
human-subjects approval LANL 14-07 X. The files are not in git, so the register has no file sha256.

## Register

| id | licence | fine-tune | version | origin | sha256 |
| --- | --- | --- | --- | --- | --- |
| `lanl-cyber1` | CC0-1.0 | allow | LA-UR-15-23810 | https://csr.lanl.gov/data/cyber1/ | n/a: dataset files are not in this repository |

| `mitre-attack` | ATT&CK-Terms | allow | 20.1 | https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/enterprise-attack/enterprise-attack-20.1.json | `539a843a7b53…` |

| `sigmahq-rules` | DRL-1.1 | allow | DRL-1.1 | https://github.com/SigmaHQ/sigma | n/a: rule checkout is not in this repository |

| `triton-example-alerts` | Apache-2.0 | allow | examples-alerts | https://github.com/FluffyHorizon1/seahorse-ml/tree/main/examples/alerts | `0cc51fc6104d…` |

| `triton-synthgen` | Apache-2.0 | deny | synthgen | https://github.com/FluffyHorizon1/seahorse-ml/tree/main/eval/synthgen | n/a: generated rows are not committed |

| `triton-heldout-public` | Apache-2.0 | deny | public-v1 | https://github.com/FluffyHorizon1/seahorse-ml/tree/main/eval/frozen/public-v1 | `cd31c8e2b1a7…` |

| `malware-analysis-eval-seed` | Apache-2.0 | deny | eval-seed | https://github.com/FluffyHorizon1/seahorse-ml/blob/main/eval/DO_NOT_TRAIN_REGISTRY.md | n/a: provenance unknown |

| `customer-siem-telemetry` | unapproved | deny | not-collected | https://github.com/FluffyHorizon1/seahorse-ml/issues/4 | n/a: excluded pending a GDPR data-protection impact assessment |

| `seahorse-product-docs` | Apache-2.0 | allow | product-docs | https://github.com/FluffyHorizon1/seahorse-ml | `c87ebfc1b917…` |

| `unsw-nb15` | copyright, commercial use only with written author permission | deny | unsw-nb15 | https://research.unsw.edu.au/projects/unsw-nb15-dataset | n/a: excluded pending licence review |

| `cic-ids2017` | UNB dataset terms, citation required | allow | 2017 | https://www.unb.ca/cic/datasets/ids-2017.html | n/a: dataset files are not in this repository |

| `cse-cic-ids2018` | UNB dataset terms, citation required | allow | 2018 | https://registry.opendata.aws/cse-cic-ids2018/ | n/a: dataset files are not in this repository |

| `nsl-kdd` | UNB dataset terms, citation required | allow | 2009 | https://www.unb.ca/cic/datasets/nsl.html | n/a: dataset files are not in this repository |

| `winsec-otrf-security-datasets` | MIT | review | d9d40ef123d2c87d5d3df28c96bcab4f0faccc87 | https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87 | `fce88163b60d…` |

| `winsec-splunk-attack_data` | Apache-2.0 | review | 5950536c6392deaf5332da997ce41c48f4ac4e05 | https://github.com/splunk/attack_data/tree/5950536c6392deaf5332da997ce41c48f4ac4e05 | `8505946b2464…` |

## Attribution

- `lanl-cyber1` (allow): Cite Alexander D. Kent, Comprehensive, Multi-Source Cyber-Security Events, Los Alamos National Laboratory, 2015, doi:10.17021/1179829.
- `mitre-attack` (allow): © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Prefer a technique ID, its name, and a short rationale. Do not train on long verbatim technique text.
- `sigmahq-rules` (allow): Detection Rule License 1.1. For each rule used, keep the author, a link to the rule, and the DRL notice.
- `triton-example-alerts` (allow): Original examples in this repository.
- `triton-synthgen` (deny): Evaluation holdout. Do not train on it.
- `triton-heldout-public` (deny): Evaluation holdout. Do not train on it. The sha256 is eval/frozen/public-v1/manifest.json. Labels are AI-drafted and pending human review.
- `malware-analysis-eval-seed` (deny): Eval-only items ma-01 through ma-06. Provenance is unknown. Do not train on them.
- `customer-siem-telemetry` (deny): Excluded from training until a GDPR data-protection impact assessment is complete.
- `seahorse-product-docs` (allow): First-party product text.
- `unsw-nb15` (deny): excluded pending licence review. Do not ingest. The project page requires citation of Moustafa and Slay, MilCIS, IEEE, 2015; Moustafa and Slay, Information Security Journal: A Global Perspective, 2016; Moustafa et al., IEEE Transactions on Big Data, 2017; Moustafa et al., Data Analytics and Decision Support for Cybersecurity, Springer, 2017; and Sarhan, Layeghy, Moustafa, and Portmann, BDTA/WiCON 2020.
  Permission: excluded pending licence review
- `cic-ids2017` (allow): Cite Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP, 2018.
- `cse-cic-ids2018` (allow): Cite the CSE-CIC-IDS2018 dataset and Sharafaldin, Lashkari, and Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP, 2018. Link the AWS registry at https://registry.opendata.aws/cse-cic-ids2018/.
- `nsl-kdd` (allow): Cite Mahbod Tavallaee, Ebrahim Bagheri, Wei Lu, and Ali A. Ghorbani, A Detailed Analysis of the KDD CUP 99 Data Set, IEEE CISDA, 2009. Credit the KDD Cup 99 data set that NSL-KDD is derived from.
- `winsec-otrf-security-datasets` (review): MIT licence. Cite the OTRF Security-Datasets project. Cited gate figures are citation-only. The files are not in this repository. Pinned commit d9d40ef123d2c87d5d3df28c96bcab4f0faccc87. The sha256 is that commit's LICENSE file.
- `winsec-splunk-attack_data` (review): Apache-2.0. Cite the Splunk attack_data repository. Cited gate figures are citation-only. The files are not in this repository. Pinned commit 5950536c6392deaf5332da997ce41c48f4ac4e05. The sha256 is that commit's LICENSE file.
