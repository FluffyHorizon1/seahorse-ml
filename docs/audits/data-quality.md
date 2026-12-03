# Leakage and data-quality audit

`finetune/v3/audit_leakage.py` checks local JSONL before a training run. It is offline: no download, no model API, no paid service. CI runs it on synthetic fixtures only. Real LANL files stay out of git and out of GitHub Actions.

`prep_v3.py` (issue #23) writes the rows. `audit_v3.py` calls `audit` from this module with the exclusion configs and `exclusion_root` set to the repo, and it also calls `v3_guard.load_exclusions(..., root=<repo>)` and `hard_fail_checks` itself. The LANL key-list hash and count come from `eval/frozen/lanl-cyber1-v3.json`. Allowed training sources come from `docs/audits/dataset_sources.json`. This module does not prepare data.

```bash
python finetune/v3/audit_leakage.py --train train.jsonl --val val.jsonl --heldout heldout.jsonl --out report.json
```

`--heldout` may be repeated. The script exits 1 when a hard finding is present. The JSON report lists hard findings, warnings, and label stats. Findings name the row id and the kind of match. They do not repeat the secret.

Rows use the v3 shape `{"id", "alert", "gold", "meta"}`. `gold.verdict` is `malicious`, `suspicious`, or `benign`.

## Hard findings

- The same id in more than one split.
- The same alert body in train or val and in held-out data.
- The same `lanl-cyber1-v1` event key (`meta.auth_key`, `meta.redteam_key`, or `meta.event_key`) on both sides of that cut.
- Command lines whose normalised bodies have Jaccard similarity of at least 0.85, using the normaliser in `finetune/v3/v3_guard.py` (wrappers, users, hex, and numbers stripped). Bodies shorter than 30 characters are ignored.
- A train or val row whose LANL time and hosts are not that split. D1' as merged; adoption as the gate is pending the owner's own written sign-off. Train is `[1, 424800)` and `[525600, 950400)`. Validation is day 5, `[432000, 518400)`. The held-out block is `[1036800, 1078024)`, minus the previously exposed 300 and the dropped held-out host. `t >= 1078024` is burned. The held-out host is dropped at every time. The v3f set is retired and stays loaded as do-not-train.
- Validation is empty, has fewer than 5 malicious rows after rendering and dedupe, or its benign share is outside 30–70%. The validation row count is reported and has no floor.
- The train row count exceeds the compose cap. That cap is an upper bound only. Planned run size is N = 2 x kept positives, as reported by the audit. `_compose` ties benign rows to the non-benign count (50:50), so the kept train size the audit reports is twice the kept positives. About 2 x 302 = 604 train rows, or 42 for 21 validation positives, is what that report would show for those kept counts, not a promise. The pilot is a pipeline and signal check, not a final model. A larger run needs more positive sources or a policy change (the 50:50 mix or the 30–70% band), which is the owner's decision. The hard finding when rows exceed the cap guards hand-edited or foreign train files and cannot fire on a `_compose` build.
- A synthgen entity (`SYN-U*`, `SYN-C*`, `@SYNDOM`) in train or val. Held-out rows may contain them: that namespace is the eval set.
- A verdict outside the three triage classes, or a triage field that breaks `triage-v1` when it is present.
- Secrets and clear identifiers in any split: private keys, AWS access key ids, GitHub and Slack tokens, Google API keys, password or token assignments, email addresses, US social-security shapes, payment-card numbers that pass the Luhn check, and phone numbers. LANL's `U123@DOM1` form, `SYN-U*@SYNDOM`, and documentation domains (`.example`, `.test`, `example.com`) are not treated as emails. Documentation addresses in `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24` are not treated as public addresses.

Recall on v3g partly measures memorisation of the shared source host and its users. One source host originates all held-out events; many held-out events share a user with train. The no-leakage claim covers keys, windows, the held host and near-duplicates, not entities.

## Warnings

- The same alert body repeated inside train or val, with the same verdict. Different verdicts on one body are a hard finding.
- A triage target that has a verdict and is missing severity, confidence, summary, evidence, techniques, or next steps. Detection-only rows are expected to warn here.
- A public IP that is not in the documentation ranges above. That is a review item, not by itself a failed audit.

The report's `stats` object counts rows, verdicts, the benign share, the share of rows that look like prompt injection, exact overlaps, near-duplicate pairs, secrets, and identifier findings. Issue #7 asks for a benign share and a small adversarial share. The script reports both. It does not invent rows to fill them.

Pass the frozen gold files, including `examples/alerts/` once that set is frozen, as `--heldout` whenever train is audited. This script does not replace `v3_guard.hard_fail_checks` for the sha256-pinned DO_NOT_TRAIN lists. A prep tool still has to call that check. The placement rules, the synthgen namespace, and the command-line normaliser are the same module.
