# SecureSeaHorse alert mapping

`to_triage_alert` in `src/triton_triage/siem_map.py` is a read-only projection. It accepts one raw `/api/alerts` row or one `siem-alert/1.0.0` document and returns the object Triton puts in the prompt: `id`, `source`, `rule`, `category`, `fields`, and `detail` when the row has it. `category` is null when the row has none. The deception floor and the sensor-health exemption read that field.

The function does not open a connection and does not write a triage result, a disposition, or any other SIEM field. Write-back stays out of this repository until that work is approved on its own.

`tenant_id` is an argument the caller supplies from authenticated context. A tenant on the row, or `fields.tenant_id`, is ignored. `device_id`, `disposition`, `analyst_id`, `severity` and `timestamp_ms` are not copied into the triage document. They are not used to choose a tenant.

## Where each column goes

| SIEM column | Triage field | How it is treated |
| --- | --- | --- |
| `id` | `id` | Prompt header. An integer from 1 to 2^63-1, or a token string. Still scanned by the injection guard. |
| `source` | `source` | Prompt header and the decoy-source check. Required, non-empty. |
| `category` | `category` | Prompt header. Null when the row has none. The deception floor and the sensor-health exemption read it. |
| `category`, else `source` | `rule` | Prompt header and the retrieval query. |
| `description`, `machine_ip`, `mitre_id` | `fields` | Untrusted block. |
| `detail` | `detail` | Untrusted. At most 1024 UTF-8 bytes. Not parsed. |
| Any other key | `fields.untrusted_extra` | Untrusted. Not a column the contract knows. |

## Length caps

- `id` (when it is a string), `source`, `rule` and `category` are at most 64 characters (`HEADER_MAX_CHARS`), the same cap as `siem-alert/1.0.0`. An integer `id` must be from 1 to 2^63-1.
- Each string under `fields`, including strings inside `untrusted_extra`, is at most 8000 characters (`FIELD_MAX_CHARS`). Known field values (`machine_ip`, `description`, `mitre_id`) are a string or null.
- `detail` is a string of at most 1024 UTF-8 bytes, the same cap as `siem-alert/1.0.0`.
- `untrusted_extra` allows at most 32 keys, each key at most 128 characters, 65536 bytes in total, and a nesting depth of 8.
- Over-long text raises `AlertShapeError`. It is not truncated, so a cap cannot turn a long instruction into a shorter one that still parses.
- A value nested deeper than the depth cap raises `AlertShapeError`, not `RecursionError`.

## Types and mismatches

- `id` is required and is an integer or a token string. `source` is a required non-empty string. Missing or empty values are rejected.
- `detail`, when present, is a string or null. A number, list or object is rejected.
- A non-finite number is rejected.
- When `schema_version` is present it must be `siem-alert/1.0.0`. A raw row with no version is accepted. Any other version is rejected.
- A row-supplied `rule` that differs from the derived rule is rejected. A row-supplied `fields` object that differs from the derived fields is rejected. `fields.tenant_id` is ignored and is not copied.

The injection guard still walks every string that remains, including the header.

Shadow-mode reading (`triton-triage shadow`) calls this mapper and writes results only to a local JSONL file. See the README section "Shadow mode (read-only)".
