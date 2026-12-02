# Changelog

Contract versions follow semver. The version is in the schema `$id` and in `schema_version` or `contract_version`.

- Additive optional fields are a minor bump. Publish a new file and leave the old file in place.
- A rename, a removal, a tighter constraint, or a type change is a major bump. Publish a new file. Do not edit a published file.
- `finding/1.0.0` is not published from this repository. Its bytes are the upstream pin. Its history stays in triton-pentest-recon.

## 1.0.0 - 2026-12-02

### Added

- `siem-alert/1.0.0`. Alert document Triton consumes. `tenant_id` is required.
- `triage-result/1.0.0`. Stored triage row. Summary text is not a field (`summary_sha256` only, and only when status is `ok`). Abstain floor is 0.50. Every key is present.
- Vendored `finding/1.0.0` from triton-pentest-recon `ba070bc99765473660df659d325ba9d132bf474e`, sha256 `1666f27c05669771e0a7486cddd42a2408f127a6559291050b1d5549e12ff658`. Unchanged.
