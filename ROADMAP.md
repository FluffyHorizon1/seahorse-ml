# Triton roadmap

Status as of `main` `8538fec` (27 Dec 2026). Triton stays advisory: it triages and explains SIEM alerts. It does not detect, close, or otherwise act.

This file is a snapshot for planning. Issue comments on the tracker remain the record of what was verified.

## Shipped on main

- Library triage: defensive prompt, schema-checked JSON, ATT&CK retrieval and ID validation, deterministic guardrails, human-in-the-loop. Failures return `ok: false` and `needs_human: true`.
- ATT&CK Enterprise STIX pinned to 20.1 with a checksum (`#14`, `#22`).
- Evaluation harness under `eval/` (`#20`), frozen public-v1 held-out set (`#4`, `#25`), and an offline CPU prompt-rule scorer (`#57`). Public CI does not call a live model.
- SecureSeaHorse alert mapping: `to_triage_alert` (`#58`). Read-only. Untrusted fields and length caps are in `docs/siem-alert-mapping.md`.
- Licence register, generated data-source note, and model-card stub (`docs/data-sources.md`, `docs/model-card.md`, `#59`). Publishing a model card as a product claim still needs owner approval.
- Triton Chat knowledge pack (`#60`) and advisory Chat tools (`#61`). Production Chat enablement still needs owner approval.
- Injection-guard G-09 follow-ups, including a bounded bz2 decompressor (`#55`).
- Interim CI standard and the `main-baseline` repository ruleset.

## Open pull requests

- `#56` — proposed per-source format-AUC and shortcut-F1 gates. Held for the owner's threshold decision. Do not merge until that decision is recorded.
- Chat tools audit gap `#65` — uncaught model-reply exceptions and unsanitised `alert_id`. Fix is on `fix/chat-tools-audit-gap-65`.

## Open items that still need work or a decision

| Item | State |
| --- | --- |
| `#56` thresholds | Waiting on the owner. |
| `#62` | Follow-ups before `#56` gates are wired into runtime, including the numpy 1.x `bool_` check. |
| `#6` | Shadow-mode SIEM read shipped in `#73`. Live polling of a deployed SIEM still needs the owner to agree the endpoint and credentials. |
| SIEM loop | Pre-release library loop: ingest, advisory verdict, optional write-back of the verdict only, human-review queue. Not a deploy. Triton still never acts. |
| `#16` | Local live-model regression outside public CI. `python -m triton_eval live-regress` scores public-v1 against the configured first-pass model (second opinion optional) and fails on schema, model or transport, or injection regressions. Public CI does not run it. A recorded baseline run on the local GPU host is still open. |
| `#3` | Harness and CPU scorer are in tree. A recorded live prompt-baseline run, and human/QA review of the AI-drafted public-v1 labels, are still open. |
| `#24` | `main-baseline` ruleset is active (PR required, required checks, no force-push, no deletion). Remaining: record owner approval on the issue, document the required checks in the README, and decide whether branches must be up to date (`strict` is currently off). |
| `#12` | Library tools shipped in `#61`. `#65` must land before production enablement. |
| G0 / D1' | Public-v1 labels are AI-drafted and pending human/QA review. D1' adoption as the gate is pending the owner's written sign-off. |

## Next milestones

1. Land the `#65` audit fix, then decide whether Chat tools may be enabled.
2. Owner decision on `#56`, then `#62` before those gates are wired into runtime.
3. Finish `#3` / `#16`: human review of public-v1 labels, then a local live-model baseline and regression run. No GPU training in this step.
4. SIEM loop against fixtures and a mock SIEM. Live SIEM reads and verdict write-back only after the owner agrees the endpoint and credentials. Verdict write-back stores advice. It does not close an alert.
5. Later, still gated: similar-alert retrieval (`#17`), hunt-query assistant (`#19`), two-tier inference (`#10`), detection track (`#8`), fine-tune only if it beats the frozen prompt baseline (`#9`).

No deploy, no live C3P0 change, and no training run is implied by this roadmap.
