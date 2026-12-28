# SCS SIEM verdict write-back

Spec for SecureSeaHorse SIEM v6.0.0. Pre-release. Advisory only.

This is the SIEM half of the Triton loop. Triton POSTs `triton-verdict/1.0.0`. The SIEM stores the document and lets an analyst read it. The SIEM must not treat the verdict as a disposition, a close, a block, or any other response action.

Do not change files that belong to the inline-enforcement work (sensor sources, sensor docs, and the sensor CI job).

## Auth

Use the existing REST gate. With RBAC off, the bearer token is required. With RBAC on, a JWT is required. POST requires analyst or above, matching `POST /api/alerts/disposition`. GET requires the same read credential as `GET /api/alerts`. Fail closed when no credential is configured.

## `POST /api/triton/verdicts`

- Body: one `triton-verdict/1.0.0` object. Reject any other `schema_version`.
- Reject `advisory` other than `true`.
- Reject a body that names `disposition`, `close`, `block`, `quarantine`, or `action`.
- Require `alert_id`, `label`, `confidence`, `explanation`, `recommended_action`, `model`, `model_version`, `needs_human`, `idempotency_key`.
- Body cap: 64 KiB.
- Idempotency: a second POST with the same `idempotency_key` returns 200 and does not store a second row.
- Success: 201 and `{"ok":true,"advisory":true}`.
- The handler must not call `set_alert_disposition` and must not update `alert_history.disposition`.

## `GET /api/triton/verdicts`

- Query: `limit` (default 50), optional `needs_human=true`.
- Response: a JSON array of stored verdict objects, newest first.
- Read-only.

## Storage

An in-memory ring of at most 1000 verdicts is enough for the first SIEM change. A later change may persist the same JSON. Restart may drop in-memory rows. That limit must be documented.

## Triton client

`triton-triage loop --write-back` POSTs to this path. `TRITON_SIEM_VERDICTS_PATH` overrides the path. The default stays `/api/triton/verdicts`.

## Out of scope

- Auto-close, auto-label, IR playbooks, sensor enforcement.
- Changing `GET /api/alerts` columns.
- Binding a new public port. The existing REST port is enough.
