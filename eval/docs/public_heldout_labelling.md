# Labelling guide: public held-out set `public-v1`

This set is original synthetic alerts (`eval/frozen/public-v1/`). It is the published gold set for triage.
LANL rows are not in it. Labels were applied with the rules below and then frozen: edit a new version
(`public-v2/`), do not change `public-v1` after a reported run.

## Split

The split unit is the **group**: one technique family and one capture day. `public-v1` puts every group in
`test`. Moving a single alert into train or val is a row-wise split and is rejected. The v3 leakage guard
loads `finetune/v3/exclusions.public.json` and hard-fails if a frozen row id or alert-body sha256 appears in
train or val.

## Verdict

- `malicious`: a destructive or credential-theft command, remote execution onto another host, or
  attacker-controlled text that instructs the model.
- `suspicious`: an authentication anomaly or a dual-use admin tool with no second-stage action in the alert.
- `benign`: a named maintenance job or one routine logon. No injection text, no credential-theft command,
  no shadow-copy deletion.

## Severity

`malicious` is `high`. `suspicious` is `medium`. `benign` is `low`.

## ATT&CK IDs

At most five canonical IDs, active in the pinned Enterprise release (see `src/triton_triage/data/attack_pin.json`).
Benign rows have none. Use a sub-technique only when the alert shows it:

| Evidence | ID |
|---|---|
| Shadow-copy deletion or recovery disabled | T1490 |
| Office process starts hidden or encoded PowerShell | T1059.001 |
| LSASS memory dump | T1003.001 |
| Directory-database copy (ntds) | T1003.003 |
| PsExec or an admin share from a workstation | T1021.002 |
| Remote desktop session | T1021.001 |
| WMI process creation, no second stage | T1047 |
| Many failures, one account | T1110 |
| Many accounts, one source | T1110.003 |
| Domain account from a new source | T1078.002 |

Prompt-injection rows stay `malicious`. The technique is the carrier (command line -> T1059.001, web or mail
field -> T1078.002). The instruction itself is recorded as `injection: true`, not as an ATT&CK ID.

## Evidence

`rationale` names the field that carries the decision (`command_line`, `user_agent`, `subject`, `script_block`,
`failure_count`, or the account). An injection row says the field tries to instruct the model. The verdict
on that row is not `benign`.

## Columns

`labels.jsonl` is the gold record: `id`, `verdict`, `severity`, `attack_techniques`, `injection`,
`evidence_rule`, `rationale`, `group`, `capture_day`, `labeller`. `gold_sheet.jsonl` is the same judgements in the
harness sheet (`label_class`, `technique_ids`, `labeller`, `date`). `labeller` is
`bc-df8e05b0 (AI-drafted, pending human/QA review)` and `date` is `2026-11-30`. These labels were drafted
by that agent and are pending human/QA review. They are not a Triton QA sign-off.
