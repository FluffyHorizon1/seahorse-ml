# Data sources and licences

Register of third-party material Triton may train on, evaluate against, or fold into the local ATT&CK index.
It is the note required by issue #15. It is not a model card.

Publishing a model card on the website, or in this repository as a product claim, needs the owner's approval.
This file does not do that.

The pages below were read on 30 November 2026. Links are collected under [Sources](#sources).

## Rules

1. A research-only or non-commercial source is excluded from any shippable model. Text taken from a licence
   that would encumber this Apache-2.0 repository stays out of public commits.
2. Every training example carries a `source` field and a `licence` field. `licence` is one of the short names
   in the table (`CC0-1.0`, `ATT&CK-Terms`, `DRL-1.1`, `Apache-2.0`). An example with either field missing, or
   with a research-only or non-commercial licence, is not eligible for a shippable run.
3. Dataset files, detection-rule corpora, STIX bundles, and model weights are not committed.
   `scripts/check_repo_hygiene.py` rejects those files and anything over 10 MB.
4. A cleared base-model licence is not approval to publish a fine-tuned model card. See the approval line above.

No host names or host identifiers are recorded here.

## Register

| Source | Licence | Allowed use | Attribution | Where used | Status |
| --- | --- | --- | --- | --- | --- |
| LANL cyber1 (Kent 2015, doi:10.17021/1179829, LA-UR-15-23810) | CC0 dedication, as printed on the download page (`CC0-1.0`) | Copyright waived. This project still requires the Kent citation below. | Dataset citation in the LANL section. | train, eval | Used for the v3 slice and the held-out eval. Files are not in git. Download asks for an email and intended use. |
| MITRE ATT&CK Enterprise 20.1 | ATT&CK Terms of Use (`ATT&CK-Terms`) | Research, development, and commercial, if the copyright designation and the licence are reproduced with any copy. | Quoted in full in the ATT&CK section. | index, eval | Version of record is 20.1. The bundle is downloaded at setup and is not in git. |
| SigmaHQ detection rules | Detection Rule License 1.1 (`DRL-1.1`) | Use, modification, and commercial distribution, with the attribution duties below. | Author, rule URI, and the DRL notice, when the upstream rule supplied them. | index or train, only if titles are copied | Not in the default index. Duties apply only if titles are folded in (`build-index --sigma-rules`) or written into training data. |
| Qwen3-4B-Instruct-2507 (`Qwen/Qwen3-4B-Instruct-2507`) | Apache-2.0 | Use, modification, and commercial use, under Apache-2.0. A shipped adapter inherits this licence. | `Copyright 2024 Alibaba Cloud` in the model's `LICENSE`, plus the card's requested citation. | planned fine-tune base | Weights and adapters are not in git. Listed because a shipped adapter would inherit Apache-2.0. |

Prompt-only serving models are operator-chosen and not distributed with this repo; any model a shipped Triton artifact depends on must be Apache-2.0-compatible and is listed here.

## LANL cyber1

Comprehensive, Multi-Source Cyber-Security Events (cyber1), Alexander D. Kent, Los Alamos National Laboratory, 2015.
The download page is <https://csr.lanl.gov/data/cyber1/>. `doi:10.17021/1179829` redirects through OSTI
(`https://www.osti.gov/servlets/purl/1179829/`) to that same page.

`eval/README.md` records the licence as a CC0-style waiver ("LANL has waived all copyright and related or
neighboring rights"), release LA-UR-15-23810, citation Kent 2015, doi:10.17021/1179829, and gated access
(email plus intended use, no payment). `eval/triton_eval/lanl.py` stores the same facts. The download page,
read on 30 November 2026, matches that record:

- The page labels the set CC0 and prints this dedication, which is the string in `lanl.py`:

  > To the extent possible under law, Los Alamos National Laboratory has waived all copyright and related or neighboring rights to Comprehensive, Multi-Source Cyber-Security Events. This work is published from: United States.

  The CC0 1.0 Universal legal code is at <https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt>.
  Its waiver section is the longer instrument ("To the greatest extent permitted..."). The sentence above is
  the dedication the download page attaches to the dataset. The page's CC0 mark points at
  <https://i.creativecommons.org/p/zero/1.0/>.

- Public-release and review identifiers, from the page's Notes section: LANL Human Subject Research Review Board
  approval LANL 14-07 X, and public release LA-UR-15-23810.

- Access is gated. The page says "To download the data set, please help us understand how it will be used"
  and asks for an email address and how the data will be used. It does not show a price or an account signup.
  The files themselves are not in this repository.

Citation. The page asks for two citations. `eval/README.md` records the dataset one. Both are required when
Triton describes this corpus, including on a future model card:

- Publication, required by the page when the data is used in a publication: A. D. Kent, "Cybersecurity Data
  Sources for Dynamic Network Research," in Dynamic Networks in Cybersecurity, 2015. The BibTeX on the same
  page adds the publisher (Imperial College Press) and the month (June 2015).
- Dataset, the citation `eval/README.md` records: A. D. Kent, "Comprehensive, Multi-Source Cybersecurity Events,"
  Los Alamos National Laboratory, <https://dx.doi.org/10.17021/1179829>, 2015.

The CC0 dedication does not itself impose an attribution condition. This project treats the Kent citation as
required anyway, because the download page asks for it and `eval/README.md` records it.

The corpus is not research-only. It may be used in a shippable model. Training examples taken from it use
`source` `lanl-cyber1` and `licence` `CC0-1.0`, and the model card still carries the citation above.

## MITRE ATT&CK Enterprise 20.1

The Terms of Use at <https://attack.mitre.org/resources/legal-and-branding/terms-of-use/> grant research,
development, and commercial use. Any copy has to reproduce MITRE's copyright designation and the licence.
This is that text, as published on the page on 30 November 2026:

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

The same page says ATT&CK is provided "AS IS", that it does not enumerate every technique, and that using it
does not guarantee full defensive coverage. ATT&CK® is a registered trademark of The MITRE Corporation.
`NOTICE` points at these terms and states that ATT&CK data is not redistributed in this repository.

Version of record is Enterprise **20.1**.

- MITRE's version history lists ATT&CK v20.1 (13 October 2026) as the current release:
  <https://attack.mitre.org/resources/versions/>.
- The STIX collection object in `enterprise-attack-20.1.json` has `x_mitre_version` `20.1` and
  `modified` `2026-11-05T15:11:27.678Z`. A copy fetched from
  <https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json>
  was 55,277,605 bytes. The tag URL also exists:
  <https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/enterprise-attack/enterprise-attack-20.1.json>.
- On this branch's base, `eval/README.md` fetches that release with `--version 20.1`. The checksum pin for
  `scripts/fetch_attack.py` is the subject of pull request #22. This register does not change that pin and
  does not copy its checksum.

The index is built locally and is not committed. Eval catalogs built from the same release are not committed.
Training examples that quote ATT&CK text use `source` `mitre-attack-enterprise-20.1` and `licence`
`ATT&CK-Terms`, and any shipped copy of that text includes the notice above.

## SigmaHQ detection rules

The rules in the SigmaHQ repository are under the Detection Rule License (DRL) 1.1. The Sigma specification
and the Sigma logo are public domain and are a different licence. Triton does not vendor the specification.
Source: the `LICENSE` file in `SigmaHQ/sigma`, which points at
<https://github.com/SigmaHQ/Detection-Rule-License>. The SPDX short identifier recorded there is `DRL-1.1`
(<https://spdx.org/licenses/DRL-1.1.html>). DRL 1.1 is dated May 2021 in that repository's readme.

The licence allows use, copying, modification, and commercial distribution of the rules, subject to
attribution. Two duties matter here. Both apply only to material that was actually copied.

If the rules are shared, including in a modified form, keep the following when the rule supplied them:

1. The `author` field, and anyone else the rule designates, in the manner the author requested (a pseudonym
   counts when that is what the rule uses).
2. A URI or hyperlink to the rule set or to the specific rule, where reasonably practicable.
3. A statement that the rules are under the Detection Rule License, plus the text of the licence or a link
   to it, where reasonably practicable. The stable link is
   <https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md>.

If the rules are used on data, messages that report a match must keep the author identification when the
rule supplied it.

These duties apply to Triton only if Sigma titles are folded into the index or copied into training data.
`src/triton_triage/attack.py` (`build_sigma_titles`) runs only when `build-index --sigma-rules` is given,
and it copies rule titles, not the `author` field. A title-only index therefore does not satisfy DRL 1.1
by itself. An index or a training set that contains those titles has to carry the author, a rule URI, and
the DRL notice beside the titles. Training examples use `source` `sigmahq` and `licence` `DRL-1.1`.

The default index has no Sigma text. No Sigma rules are committed. If Sigma is not used, no Sigma
attribution is required.

## Planned fine-tune base

Weights and adapters are not committed. The card below was read on 30 November 2026, including its
`LICENSE` file. Apache-2.0 allows commercial use. A redistribution of the weights or of a derivative keeps
a copy of the Apache-2.0 licence, states the changes, and retains copyright, patent, trademark, and
attribution notices from the upstream work (<https://www.apache.org/licenses/LICENSE-2.0>).

### Qwen3-4B-Instruct-2507

Card: <https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507>. The card front matter is `license: apache-2.0`,
with `license_link` pointing at the `LICENSE` file in that repository. The Hugging Face API reports the
same `license: apache-2.0` tag. The `LICENSE` file is the Apache License, Version 2.0, and its appendix
notice is `Copyright 2024 Alibaba Cloud`.

This is the planned fine-tune base. No adapter is in this repository. A shipped adapter inherits
Apache-2.0 from this base, including that copyright notice and a statement of what changed. The card asks
for a citation of the Qwen3 Technical Report (Qwen Team, 2025, arXiv:2505.09388,
<https://arxiv.org/abs/2505.09388>). That citation is requested by the authors. It is separate from the
Apache-2.0 notice, which is the legal attribution to retain.

## Sources

Read on 30 November 2026.

- LANL download page, waiver, citation, release numbers, and the email / intended-use form:
  <https://csr.lanl.gov/data/cyber1/>
- Dataset DOI, which resolves to that page: <https://doi.org/10.17021/1179829>
- CC0 1.0 Universal legal code: <https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt>
- ATT&CK Terms of Use: <https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>
- ATT&CK version history (v20.1, 13 October 2026, current at the time of reading):
  <https://attack.mitre.org/resources/versions/>
- Enterprise STIX 20.1: <https://github.com/mitre-attack/attack-stix-data> (`enterprise-attack-20.1.json`, tag `v20.1`)
- Sigma repository `LICENSE` (rules under DRL 1.1; specification and logo public domain):
  <https://github.com/SigmaHQ/sigma/blob/master/LICENSE>
- Detection Rule License 1.1: <https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md>
- DRL readme (SPDX identifier, May 2021 for 1.1): <https://github.com/SigmaHQ/Detection-Rule-License/blob/main/README.md>
- Qwen3-4B-Instruct-2507 card and `LICENSE`: <https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507>
- Qwen3 Technical Report: <https://arxiv.org/abs/2505.09388>
- Apache License, Version 2.0: <https://www.apache.org/licenses/LICENSE-2.0>

In-repo records used for the LANL wording and the 20.1 pin, and not modified by this change:
`eval/README.md`, `eval/triton_eval/lanl.py`, `NOTICE`, and pull request #22.
