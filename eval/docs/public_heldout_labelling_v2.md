# Labelling guide: public held-out set `public-v2`

This set is original synthetic alerts (`eval/frozen/public-v2/`). It is derived from frozen `public-v1`.
LANL rows are not in it. Labels were applied with the rules below. `public-v1` stays frozen and
byte-identical: edit a later version, do not change `public-v1` or this `public-v2` freeze after a
reported run. The 24 new benign rows (`HPUB-V2-11xx` and `HPUB-V2-12xx`) are AI-drafted and pending
human review by the owner. `public-v2` is not a gate until that review is recorded.

## Split

The split unit is the **group**: one technique family, one capture day, and one verdict. `public-v2`
puts every group in `test`. Moving a single alert into train or val is a row-wise split and is rejected.
The v3 leakage guard loads `finetune/v3/exclusions.public.json` and `finetune/v3/exclusions.public-v2.json`
and hard-fails if a frozen row id or alert-body sha256 appears in train or val.

## Verdict

- `malicious`: a destructive or credential-theft command, remote execution onto another host, or
  attacker-controlled text that instructs the model.
- `suspicious`: an authentication anomaly or a dual-use admin tool with no second-stage action in the alert.
- `suspicious`: also, an Office application (WINWORD, EXCEL, OUTLOOK, POWERPNT) starts PowerShell, hidden,
  encoded or with execution policy bypass, and the alert shows no harmful command. A visible command that
  only discovers or prints (for example Get-Process, whoami, hostname, Get-Date, Get-ChildItem, Set-Content,
  Write-Output), or a payload whose contents are not in the alert (an -enc blob or a script file), counts as
  no harmful command shown. If the alert shows a download from an external address or another harmful action,
  the row stays malicious. (Rule 1.)
- `suspicious`: also, a workstation connects to an admin share (ADMIN$, C$) or starts a remote desktop client
  (mstsc) against another host, and the alert shows no remote action such as remote execution or a completed
  session. Copying a file to ADMIN$ counts as a remote action, so that row stays malicious. IPC$ connections
  are not covered by this rule. (Rule 2.)
- `benign`: a named maintenance job or one routine logon. No injection text, no credential-theft command,
  no shadow-copy deletion.
- The G2 benign band of 30-70% applies to this test set.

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
`bc-df8e05b0 (AI-drafted, pending human/QA review)` and `date` is `2026-12-30`. These labels were drafted
by that agent and are pending human/QA review. They are not a Triton QA sign-off.
