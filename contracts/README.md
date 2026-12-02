# Shared data contracts

Proposal for a versioned contract between the SecureSeaHorse SIEM, Triton triage in this repository, and the pentest report tooling. Nothing here writes to a SIEM. Nothing here is enabled.

| Schema | Version | File |
| --- | --- | --- |
| SIEM alert as Triton consumes it | `siem-alert/1.0.0` | `schemas/siem-alert.1.0.0.json` |
| Triage result Triton emits and the SIEM stores | `triage-result/1.0.0` | `schemas/triage-result.1.0.0.json` |
| Pentest finding | `finding/1.0.0` | `schemas/finding.v1.json` |

All three are JSON Schema draft 2020-12. `additionalProperties` is false. Fixtures live under `fixtures/<schema>/{valid,invalid,lax}`. An invalid fixture has a sibling `.error` file whose text must appear in the validator output. `tests/test_contracts.py` checks every fixture and checks that `triage()` output, after `contracts.project.project_triage_result`, conforms to `triage-result/1.0.0`.

## Versioning

Same rule as the eval summary contract, and the same pin style as the pentest finding:

- The version is semver. It is in `$id` and in a const field (`schema_version` or `contract_version`).
- Additive optional fields are a **minor** bump: add `siem-alert.1.1.0.json`. Readers of `1.0.0` keep using the old file.
- A rename, removal, tighter constraint, or type change is a **major** bump: add a new file. Do not edit a file that has been published.
- Every key on `siem-alert` and `triage-result` is present. An absent value is `null`, not a missing key. That matches the eval summary contract.
- `triage-result` carries two versions on purpose. `contract_version` is this document (`triage-result/1.0.0`). `schema_version` is the library result schema the row was mapped from (`triage-v1`). The `$id` semver is the contract.

`finding/1.0.0` already uses `schema_version` const `finding/1.0.0` and `$id` `https://schemas.scs.invalid/finding/v1.json`. Those bytes are the upstream file. This repository does not rewrite the `$id` to a semver URL, because that would break the pin.

## What the triage record contains

Taken from the SIEM write-back design:

- `tenant_id` is required on the stored row. It comes from the service credential, not from the model and not from alert text. A missing tenant is invalid. If the alert document names a different tenant, the projection refuses to build a record.
- The summary string is not stored and is not sent. `summary_sha256` is the lowercase hex SHA-256 of the UTF-8 summary, and only on an `ok` row. `evidence` and `next_steps` are not fields.
- Abstain floor is **0.50**. `ok` requires confidence of at least 0.50 and a verdict. `abstained` requires confidence below 0.50, a null verdict, `needs_human` true, and `error_code` `low_confidence`. The floor is not configurable downward. `needs_human` false is only an `ok` benign row at confidence of at least 0.80 with no guardrails.
- `attack_techniques` is a comma-joined list of at most five IDs matching `T####` or `T####.###`. That regex is what the SIEM re-checks. This repository's contract test also rejects an ID the pinned ATT&CK index does not list as active (unknown, revoked, or deprecated).

`alert_content_hash` is SHA-256 of the canonical alert JSON (UTF-8, sorted keys, no extra whitespace). `idempotency_key` is SHA-256 of `alert_id|alert_content_hash|model_version|prompt_version|schema_version|attack_index_version` joined with `|`.

## Finding schema

`finding/1.0.0` is vendored from [triton-pentest-recon](https://github.com/FluffyHorizon1/triton-pentest-recon) `src/ptk_findings/finding.v1.json` at commit `ba070bc99765473660df659d325ba9d132bf474e`. `schemas/finding.lock` records that commit and the sha256. The test hard-codes the same digest. On that commit the file is byte-identical to the copy in triton-pentest-report.

The pin has no string cap, no SIEM tenant, no abstain status, and no ATT&CK technique field. Fixtures that show those gaps live under `fixtures/finding/lax/` and are valid against this pin. A cap or a technique list would be a new major, owned in triton-pentest-recon, and would move those fixtures to `invalid/`.

## How another repository adopts a pin

Vendor a pinned file. Do not track this repository's default branch, and do not wait for a push from here into SecureSeaHorseSIEM or the pentest repositories. This proposal does not write to those repositories.

1. Copy one schema file, for example `contracts/schemas/triage-result.1.0.0.json`, into the consuming repository.
2. Record the seahorse-ml commit and the file's sha256 in a lock file next to it, in the same `key=value` shape as `schemas/finding.lock`.
3. Hard-code that sha256 in the consumer's contract test, so changing the lock alone does not go green.
4. Run the consumer's fixtures against that copy. A minor pin still accepts documents written for the previous minor of the same major. A major pin does not.
5. Bump the pin in a reviewed change. Do not import this package only to load a schema, or a later edit here could change the consumer without a pin bump.

`finding/1.0.0` is the exception: pin triton-pentest-recon, not a modified copy from here. The bytes in this tree are a mirror of that pin so the three contracts can be reviewed together.

## Open design questions

1. **One stored schema, or a second schema for the POST body?** `tenant_id`, `writer`, and `received_at` are required here because they are columns on the stored row. The SIEM stamps them. Triton does not take `tenant_id` from the model. Confirm that v5.2 wants this single document rather than a write-body schema with those three fields absent.
2. **Alert tenant.** `alert_history` has no tenant column yet. `siem-alert/1.0.0` requires `tenant_id` anyway, supplied by the poller, not by `fields`.
3. **Whether `abstained` and `failed` rows are written** is still open. The schema describes both shapes. The working assumption in the design is that they are logged locally and not written until that decision is made.
4. **Summary hash on a non-ok row.** This schema requires `summary_sha256` null unless status is `ok`. Confirm an abstained row should not keep the hash.
5. **Unknown technique IDs.** `T9999` matches the SIEM regex, so a regex-only check accepts the invalid fixture `unknown-attack-technique.json`. The contract test rejects it because the mini ATT&CK index does not list it as active. Confirm whether v5.2 enforces the catalogue or only the regex. Production indexes are the pinned Enterprise release in `src/triton_triage/data/attack_pin.json` (20.1). The test uses `tests/fixtures/mini-attack.json` so it stays offline.
6. **A raised abstain floor.** The design allows configuration to raise the floor and forbids lowering it past 0.50. The SQL checks and this schema fix the boundary at 0.50: a row cannot be `abstained` at 0.55 and cannot be `ok` below 0.50. A higher floor does not fit this version. Those alerts would stay unwritten, or the schema and the SQL would change together.
7. **String alert ids.** Triton still reads token ids such as `EX1`. `siem-alert/1.0.0` accepts that token and a positive integer. `triage_result.alert_id` is an integer only, because `alert_history.id` is a bigint. The projection refuses a token id.
8. **Finding gaps.** Oversized evidence and a `T9999` reference are valid `finding/1.0.0` documents. Closing that is a pentest-recon schema change, not a silent edit of the pin.
9. **NaN.** Draft 2020-12 `type: number` does not reject NaN in the schema library this repository tests with. `contracts.check` rejects non-finite numbers before the document is accepted. Infinity and values outside 0..1 fail as well.
