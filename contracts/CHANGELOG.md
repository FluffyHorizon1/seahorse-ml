# Changelog

A reader accepts only an exact pinned version. A newer minor, an unknown major, or a missing version field is rejected, stored raw, counted, and never mapped. Publishing a change adds a new file and leaves the old file in place.

`finding/1.0.0` is not published from this repository. Its bytes are the upstream pin.

## Unreleased

- `triton-verdict/1.0.0`. Advisory loop verdict: label, confidence, explanation, recommended action, model and version. Triton does not act on the recommendation.
- The projector accepts RFC 3339 timestamps, including a lower-case `t`/`z`, fractional seconds and numeric offsets, stores UTC with a four-digit year, and rejects an offset minute outside 00-59.
- A Chimera `detail` string of at most 1024 UTF-8 bytes is appended to the retrieval query as plain text. Longer text, and non-strings, are left out.
- Chimera `detail` is inside the untrusted prompt and is scanned before the model is called.
- The `deception.auth.credential` example severity is `high`.

## 1.0.0 - 2026-12-02

### Added

- `siem-alert/1.0.0`. Normalised `/api/alerts` document. `tenant_id` is required. Chimera `detail` stays a string.
- `triage-result-request/1.0.0`. POST body. No `tenant_id`, `writer` or `received_at`.
- `triage-result/1.0.0`. Stored row. The SIEM stamps those three fields. Summary text is not a field. Abstain floor is 0.50.
- Vendored `finding/1.0.0` from triton-pentest-recon `ba070bc99765473660df659d325ba9d132bf474e`, sha256 `1666f27c05669771e0a7486cddd42a2408f127a6559291050b1d5549e12ff658`. Unchanged.
