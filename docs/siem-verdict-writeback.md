# SCS SIEM verdict write-back

Spec for SecureSeaHorse SIEM v6.0.0. Pre-release. Advisory only.

This is the SIEM half of the Triton loop. Triton POSTs `triton-verdict/1.0.0`. The SIEM stores the document and lets an analyst read it. The SIEM must not treat the verdict as a disposition, a close, a block, or any other response action.

Do not change files that belong to the inline-enforcement work (sensor sources, sensor docs, and the sensor CI job).

## Auth

Use the existing REST gate. With RBAC off, the bearer token is required. With RBAC on, a JWT is required. POST requires analyst or above, matching `POST /api/alerts/disposition`. GET requires the same read credential as `GET /api/alerts`. Fail closed when no credential is configured.

## `POST /api/triton/verdicts`

- Body: one `triton-verdict/1.0.0` object. The SIEM enforces `contracts/schemas/triton-verdict.1.0.0.json` exactly, including all three `allOf` if/then rules. A null `alert_id` is valid for `ok: true` and `ok: false`, as the schema allows.
- Reject `advisory` other than `true`.
- Reject a body that names `disposition`, `close`, `block`, `quarantine`, or `action`. Those action-key checks stay in place.
- Body cap: 64 KiB.
- The idempotency key is unchanged. A second POST with the same `idempotency_key` does not store a second row.
- Replacement happens only when the stored verdict has `ok: false` and an empty `guardrails` array, and the incoming verdict with the same key has `ok: true`. A stored `ok: false` verdict that has guardrails is never replaced. Every other same-key case keeps the stored verdict and returns the duplicate response.
- Each replacement is recorded in the SIEM server log (`idempotency_key`, `alert_id`, old and new `triaged_at`). No extra fields are added to the stored document.
- Responses:
  - new: 201 `{"ok":true,"advisory":true}`
  - replaced: 200 `{"ok":true,"advisory":true,"replaced":true}`
  - duplicate: 200 `{"ok":true,"advisory":true,"duplicate":true}`
- The handler must not call `set_alert_disposition` and must not update `alert_history.disposition`.

## `GET /api/triton/verdicts`

- Query: `limit` (default 50), optional `needs_human=true`.
- Response: a JSON array of stored verdict objects, newest first.
- Read-only.

## Storage

An in-memory ring of at most 1000 verdicts is enough for the first SIEM change. A later change may persist the same JSON. Restart may drop in-memory rows. That limit must be documented. Verdicts stay advisory.

## Triton client

`triton-triage loop --write-back` POSTs to this path. `TRITON_SIEM_VERDICTS_PATH` overrides the path. The default stays `/api/triton/verdicts`. Write-back stays off unless `--write-back` is set or `TRITON_SIEM_WRITEBACK` is `1`, `true`, or `yes` after strip and lower-case. Other values, including `on`, leave write-back off.

The loop accepts a write only when the status and body match one of the three responses above. A 201 new write, a 200 replacement, and a 200 duplicate are counted separately. Any other status or body is a failed write. A 3xx write-back response is a failed write and is not counted as written. Redirects are not followed. Environment proxy variables are ignored. Logs may name an error category. They do not echo the response body, a token, or a redirect target.

The loop retries a SIEM read or write only for a transient error: HTTP 408, 429, or 5xx, a connection error, or a timeout. HTTP 401, 403, and 3xx are not retried.

## Out of scope

- Auto-close, auto-label, IR playbooks, sensor enforcement.
- Changing `GET /api/alerts` columns.
- Binding a new public port. The existing REST port is enough.
