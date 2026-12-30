# Shared data contracts

Proposal for a versioned contract between the SecureSeaHorse SIEM, Triton triage in this repository, and the pentest report tooling.

The stored `triage-result/1.0.0` row and the poller's live read still depend on a scoped SIEM credential. `triton-verdict/1.0.0` is the advisory document the loop writes. Write-back of that document is opt-in and does not change a SIEM disposition.

| Schema | Version | File |
| --- | --- | --- |
| SIEM alert after poller coercion | `siem-alert/1.0.0` | `schemas/siem-alert.1.0.0.json` |
| Triage POST body | `triage-result-request/1.0.0` | `schemas/triage-result-request.1.0.0.json` |
| Stored triage row | `triage-result/1.0.0` | `schemas/triage-result.1.0.0.json` |
| Advisory loop verdict | `triton-verdict/1.0.0` | `schemas/triton-verdict.1.0.0.json` |
| Pentest finding | `finding/1.0.0` | `schemas/finding.v1.json` |

`$id` values use the non-resolvable host `schemas.scs.invalid`. All five are JSON Schema draft 2020-12 with `additionalProperties: false`. `tests/test_contracts.py` validates every fixture. Date-time fields use `format: date-time` with format checking enabled.

## siem-alert

`siem-alert/1.0.0` is the normalised document after coercion, not the raw `/api/alerts` bytes.

- The poller coerces all-digit strings to integers. A non-digit token stays a string and must match `^(?![0-9]+$)[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
- `""` and `NULL` on nullable text become `null`.
- `device_id`, `timestamp_ms`, `machine_ip`, `source`, `category`, `severity`, `mitre_id`, `description`, `disposition` and `analyst_id` are the columns `/api/alerts` emits. They are copied through. `device_id` is an opaque SIEM key and is not used for authentication or tenant selection.
- `rule` is `category` when that is a non-empty string, otherwise `source`.
- `fields` is `machine_ip`, `description` and `mitre_id`. A `fields.tenant_id` on the raw row is ignored.
- Chimera `detail` is a JSON string of at most 1024 UTF-8 bytes. It is passed through as a string and is not parsed or flattened.

`tenant_id` matches `^[a-z0-9][a-z0-9_-]{0,62}$` and is at most 63 characters. It is required. The SIEM sets it from authenticated context only. With RBAC off it is the constant `default`.

`to_triage_alert` projects this document onto the triage prompt shape. The column table, the untrusted fields, and the length caps are in `docs/siem-alert-mapping.md`. That function does not write to the SIEM.

## Triage result

`triage-result-request/1.0.0` is the poller POST body for a stored triage row. It has no `tenant_id`, `writer` or `received_at`. `additionalProperties` is false, so a body that names a tenant is rejected. The SIEM loop POSTs `triton-verdict/1.0.0`, not this document.

`triage-result/1.0.0` is the stored row. The SIEM stamps `tenant_id`, `writer` and `received_at`. Write-back re-derives the tenant from authenticated context and rejects a mismatch with the alert document. Only the `default` tenant is writable until SIEM v5.2 item 2.

The summary text is not a field. `summary_sha256` is present only on an `ok` row. The abstain floor is 0.50. A `failed` row has a null verdict and a null severity. `triaged_at` and `received_at` are RFC 3339 `date-time` values. The projector accepts fractional seconds and either `Z` or a numeric offset, then stores UTC. `2026-13-45T99:99:99Z` does not validate.

Chimera `detail` is placed inside the untrusted prompt block and is scanned for injection before the model is called.

A Chimera alert with `source` `chimera` and a `category` prefix of `deception.` takes the decoy floor. `deception.sensor.health` never escalates.

## Loop verdict

`triton-verdict/1.0.0` is the document `triton-triage loop` writes and, when write-back is enabled, POSTs to the SIEM. It carries `label`, `confidence`, `explanation`, `recommended_action`, `model` and `model_version`. `advisory` is always true. Triton does not execute `recommended_action`. A failed run has a null label and `needs_human` true. The older `triage-result/1.0.0` row stays in place and is not replaced.

## Versioning

A reader accepts only the exact pinned version string. A newer minor, an unknown major, or a missing `schema_version` / `contract_version` is rejected. The raw document is stored, counted, and never mapped. A minor bump is not treated as backward compatible.

Publishing a change still adds a new file and leaves the old file in place. Consumers do not follow the default branch. They copy one schema file, record the seahorse-ml commit and the sha256 in a lock file (same `key=value` shape as `schemas/finding.lock`), and hard-code that digest in their own test. This repository does not push schemas into SecureSeaHorseSIEM or the pentest repositories.

`finding/1.0.0` is vendored unchanged from triton-pentest-recon `src/ptk_findings/finding.v1.json` at `ba070bc99765473660df659d325ba9d132bf474e` (sha256 `1666f27c05669771e0a7486cddd42a2408f127a6559291050b1d5549e12ff658`). Pin that upstream file, not a modified copy from here. The pin has no string cap and no ATT&CK field. Those gaps are the fixtures under `fixtures/finding/lax/`.

## Open, not settled

- Whether write-back ships in SIEM v5.2 at all.
- Whether the SIEM enforces this tenant slug when a tenant is created.
- Whether `abstained` and `failed` rows are written. The schema describes both shapes. That decision is still open.
