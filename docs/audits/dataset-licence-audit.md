# Dataset licence audit

Reviewed 30 November 2026 for Triton, the SecureSeaHorse alert-triage model. This is the engineering inventory behind issues #7 and #15. The owner decides the rows marked `needs-owner-legal-review`. Counsel should confirm those rows before the source is used. Sources marked `exclude` stay out of fine-tuning.

The machine-readable inventory is [`dataset_sources.json`](dataset_sources.json). `python scripts/check_dataset_licences.py` fails if a tracked file declares a dataset id that is not in that inventory, declares one whose fine-tune column is not `allow`, or mentions a watchlist source outside `docs/audits/`. A new file under `finetune/` has to carry `source-id: <id>` for a source whose fine-tune column is `allow`. The check is stdlib-only and does not download data.

Prepared dataset files are not part of this audit and must not be committed. `scripts/check_repo_hygiene.py` already rejects them.

## Verdicts

| id | status | fine-tune | verdict |
| --- | --- | --- | --- |
| `lanl-cyber1` | in-use | allow | ok |
| `mitre-attack` | in-use | review | ok |
| `sigmahq-rules` | in-use | review | needs-owner-legal-review |
| `triton-example-alerts` | in-use | allow | ok |
| `triton-synthgen` | eval-only | deny | exclude |
| `triton-heldout-public` | eval-only | deny | exclude |
| `malware-analysis-eval-seed` | eval-only | deny | exclude |
| `customer-siem-telemetry` | planned | review | needs-owner-legal-review |
| `seahorse-product-docs` | planned | allow | ok |
| `unsw-nb15` | watchlist | deny | exclude |
| `cic-ids2017` | watchlist | review | needs-owner-legal-review |
| `cse-cic-ids2018` | watchlist | review | needs-owner-legal-review |
| `nsl-kdd` | watchlist | review | needs-owner-legal-review |

`ok` means the current use is permitted under the terms read for this audit. `fine-tune: review` on an `ok` row means that current use is not "train on the corpus". Declaring the id as a training dataset still fails the check.

## Sources in use or planned

### lanl-cyber1 — ok

LANL Comprehensive, Multi-Source Cyber-Security Events (cyber1) is the supervised telemetry corpus named by the eval harness and by the v3 split rules. The dataset page states: "To the extent possible under law, Los Alamos National Laboratory has waived all copyright and related or neighboring rights to Comprehensive, Multi-Source Cyber-Security Events." The same page asks for this citation: Alexander D. Kent, "Comprehensive, Multi-Source Cyber-Security Events," Los Alamos National Laboratory, doi:10.17021/1179829, 2015. The download form asks how the data will be used and does not add a non-commercial clause to the waiver text.

Fine-tuning is permitted. Record the citation on the model card. Do not commit the files. The v3 leakage rules still hold: train is `t < 950400`, validation is `1036800 <= t < 1070824`, test is `t >= 1078024`, and host C22409 is held out entirely. v2 key lists and the a2 manifests are splits of this same corpus, not a second licence.

Page: https://csr.lanl.gov/data/cyber1/

The in-repo reader also records release LA-UR-15-23810 and HSRRB approval LANL 14-07 X (`eval/triton_eval/lanl.py`). Users and computers are de-identified, with the exceptions the dataset page describes (well-known system accounts and well-known ports). The leakage audit still scans training rows for secrets and for identifiers outside that anonymised form.

### mitre-attack — ok for retrieval, not cleared as a training corpus

MITRE's terms grant a non-exclusive, royalty-free licence to use ATT&CK for research, development, and commercial purposes. Any copy made for those purposes has to reproduce MITRE's copyright designation and the licence: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." ATT&CK is a registered trademark. Do not imply MITRE endorsement.

The current use is a local retrieval index built at setup time from the official Enterprise STIX bundle (`scripts/fetch_attack.py`). The bundle is not committed. Technique ids in prompts and labels are part of that use.

Fine-tuning on verbatim technique descriptions is not cleared. `fine_tune` is `review`, so a training declaration of `mitre-attack` fails CI until the owner changes it. The model card still carries the copyright line for the retrieval use.

Terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

### sigmahq-rules — needs owner legal review

SigmaHQ publishes its rules under the Detection Rule License 1.1. DRL 1.1 allows use, copying, modification, and commercial distribution. A shared copy has to keep the rule author, a link to the rule, and the DRL notice. An individual rule can set a different SPDX id in its `license` field. Triton today only folds rule titles into the local ATT&CK index when an operator passes `--sigma-rules`. That checkout is not committed.

This audit does not clear fine-tuning on rule text. The owner needs to decide that, including how rules whose own `license` field is not DRL are filtered, before a training run names this source. Until that decision, the id stays `needs-owner-legal-review` and a training declaration fails CI.

Licence: https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md

### triton-example-alerts — ok

`examples/alerts/` is original text in this Apache-2.0 tree: four invented alerts, including one prompt-injection case. Fine-tuning on them is permitted by the licence. They are public fixtures. If the frozen gold set uses them, the leakage audit should be given those files as held-out so the same bodies cannot also sit in train.

### triton-heldout-public — exclude

`eval/frozen/public-v1/` is the frozen synthetic gold set (issue #4): original alerts, no customer telemetry, no LANL rows. The manifest names the dataset `triton-heldout-public`. That id is registered here so the manifest is not an unlisted source. The licence is this repository's Apache-2.0 licence. The verdict is `exclude` because the set is held out of training. A training file that declares it fails CI. Naming it from `eval/` or `tests/` does not. `finetune/v3/exclusions.public.json` is the DO_NOT_TRAIN config for those row ids and is not itself a training loader.

### triton-synthgen — exclude

`eval/synthgen/` generates the primary gold attacks. The entity namespace `SYN-U*` / `SYN-C*` / `@SYNDOM` and the key list are on the DO_NOT_TRAIN registry. The generator is first-party, and the verdict is `exclude` because the output is an evaluation holdout. Training rows that contain the namespace fail `finetune/v3/audit_leakage.py`. Generated JSONL stays out of git.

### malware-analysis-eval-seed — exclude

The QA registry lists six synthetic malware-analysis eval items under `$TRITON_WORK/malware-analysis/eval_seed/`, plus expected outputs. They are not in this repository, so their text was not reviewed here. They are excluded from training. The owner should confirm they are original synthetic text before anyone publishes them. A path containing `malware-analysis` fails this check.

### customer-siem-telemetry — needs owner legal review

Issues #4, #6, and #17 contemplate live or customer alerts. Issue #4 says that use needs approval and redaction before anything is committed. Nothing in this tree is that data. Mentioning the source outside `docs/audits/` fails CI. It is not a fine-tuning source.

### seahorse-product-docs — ok

Issue #11 plans a Triton Chat knowledge base of product documentation. That text is first-party. It may be committed later only with no secrets and no live alerts. It is not third-party training data.

## Watchlist

These corpora are not referenced in the tree. They are listed so a later change cannot add them quietly. Research-only terms, and terms that do not grant commercial use, stay out of a shippable model (issues #7 and #15).

### unsw-nb15 — exclude

The UNSW project page says free use for academic research is granted in perpetuity, and that commercial use should be agreed by the authors. There is no agreement on file. Do not download UNSW-NB15 for Triton.

Page: https://research.unsw.edu.au/projects/unsw-nb15-dataset

### cic-ids2017 — needs owner legal review

The Canadian Institute for Cybersecurity page says CIC-IDS2017 is publicly available for researchers and asks for a citation of Sharafaldin, Lashkari, and Ghorbani, ICISSP 2018. That wording is not a commercial grant. Do not add it unless the owner accepts it in this inventory.

Page: https://www.unb.ca/cic/datasets/ids-2017.html

### cse-cic-ids2018 — needs owner legal review

The same institute's page says CSE-CIC-IDS2018 may be redistributed if the use includes a citation and a link to the dataset page. Triton has not adopted that citation. The owner has to accept the source before it can be declared.

Page: https://www.unb.ca/cic/datasets/ids-2018.html

### nsl-kdd — needs owner legal review

The NSL-KDD page says the dataset may be redistributed with a citation to Tavallaee, Bagheri, Lu, and Ghorbani, CISDA 2009. It is a filtered derivative of KDD Cup 99, and that underlying set is not cleared here.

Page: https://www.unb.ca/cic/datasets/nsl.html

## What the owner still has to decide

1. SigmaHQ rule text as fine-tuning material, including rules whose own `license` field is not the Detection Rule License.
2. Whether verbatim ATT&CK descriptions may be training targets. Retrieval and technique ids are already covered by the terms above.
3. Any use of customer or live SIEM telemetry, which also needs the approval called for in issues #4 and #6.
4. CIC-IDS2017, CSE-CIC-IDS2018, and NSL-KDD, if anyone proposes them. They are not approved.
5. UNSW-NB15 stays excluded unless the authors agree in writing. That agreement is not on file.
6. The six malware-analysis eval items, before they are published. They stay excluded from training either way.

LANL cyber1, the example alerts, first-party product docs, and the original synthetic public-v1 holdout do not need a further licence decision for the uses in the table. Synthgen output and the public-v1 set stay evaluation holdouts.

Attribution lines to copy onto a future model card are in [`MODEL_CARD_STUB.md`](MODEL_CARD_STUB.md). That stub is not a published quality claim.
