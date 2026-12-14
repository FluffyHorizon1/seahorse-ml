# SecureSeaHorse alert mapping

`to_triage_alert` in `src/triton_triage/siem_map.py` is a read-only projection. It accepts one raw `/api/alerts` row or one `siem-alert/1.0.0` document and returns the object Triton puts in the prompt: `id`, `source`, `rule`, `fields`, and `detail` when the row has it.

The function does not open a connection and does not write a triage result, a disposition, or any other SIEM field. Write-back stays out of this repository until that work is approved on its own.

`tenant_id` is an argument the caller supplies from authenticated context. A tenant on the row, or `fields.tenant_id`, is ignored. `device_id`, `disposition`, `analyst_id`, `severity` and `timestamp_ms` are not copied into the triage document. They are not used to choose a tenant.

## Where each column goes

| SIEM column | Triage field | How it is treated |
| --- | --- | --- |
| `id` | `id` | Prompt header. Still scanned by the injection guard. |
| `source` | `source` | Prompt header and the decoy-source check. |
| `category`, else `source` | `rule` | Prompt header and the retrieval query. |
| `description`, `machine_ip`, `mitre_id` | `fields` | Untrusted block. |
| `detail` | `detail` | Untrusted. At most 1024 UTF-8 bytes. Not parsed. |
| Any other key | `fields.untrusted_extra` | Untrusted. Not a column the contract knows. |

## Length caps

- Each string under `fields`, including strings inside `untrusted_extra`, is at most 8000 characters (`FIELD_MAX_CHARS`).
- `detail` is at most 1024 UTF-8 bytes, the same cap as `siem-alert/1.0.0`.
- Over-long text raises `AlertShapeError`. It is not truncated, so a cap cannot turn a long instruction into a shorter one that still parses.

The injection guard still walks every string that remains, including the header.
