# SIEM loop

Pre-release. Advisory only. Triton triages alerts. It does not detect, close, block, quarantine, or change a SIEM disposition.

## What runs

`triton-triage loop` is a local process:

1. Read alerts from `--alerts-file` or HTTP GET `{TRITON_SIEM_BASE_URL}/api/alerts`.
2. Map each row with `to_triage_alert` (`siem-alert/1.0.0` / issue `#5`).
3. Put new alert ids on a bounded queue. Duplicates in the same run are dropped. A full queue drops the extra row and counts it.
4. Retry a transient read or write with a short backoff. Transient means HTTP 408, 429, or 5xx, a connection error, or a timeout. HTTP 401 and 403 are not retried. HTTP 3xx is not retried.
5. Run the existing triage pipeline.
6. Write one `triton-verdict/1.0.0` object per accepted alert to `verdicts.jsonl`.
7. Copy every `needs_human` verdict to `review.jsonl`.
8. If `--write-back` is set, or `TRITON_SIEM_WRITEBACK` is `1`, `true`, or `yes`, POST each verdict to `{TRITON_SIEM_BASE_URL}/api/triton/verdicts`. A write counts as new, replaced, or duplicate only when the SIEM returns the documented status and body.

The SIEM URL and tokens stay in the environment. They are not logged. Credentials in the URL are rejected.

HTTP redirects are refused on the SIEM GET, the verdict POST, and the model POST. A 3xx response is a failure: a 3xx read is a read failure, and a 3xx write-back is a write failure. It is not counted as `written_back`, `written_new`, `written_replaced`, or `write_duplicates`. Environment proxy variables (`http_proxy`, `HTTP_PROXY`, `https_proxy`, `HTTPS_PROXY`, and the other proxy settings urllib would otherwise read) are ignored, so the bearer token is sent only to the configured URL.

## Verdict

Schema: [`contracts/schemas/triton-verdict.1.0.0.json`](../contracts/schemas/triton-verdict.1.0.0.json).

| Field | Meaning |
| --- | --- |
| `label` | `malicious`, `suspicious`, `benign`, or null when triage failed |
| `confidence` | Finite number from 0 to 1, or null |
| `explanation` | Model summary, or the fail-closed reason |
| `recommended_action` | Advisory text. Triton does not execute it |
| `model` | Local model name |
| `model_version` | Triton package version |
| `advisory` | Always `true` |
| `needs_human` | True unless the library cleared a confident benign verdict |

## Analyst view

```bash
export TRITON_ANALYST_TOKEN=...   # never logged
triton-triage analyst --store loop-results --host 127.0.0.1 --port 8091
```

The view binds to localhost, requires `Authorization: Bearer`, and answers GET only. It lists the review queue. It cannot label or close an alert. Ports 8080 and 8090 are not the default.

## SIEM write-back

SCS SIEM v6.0.0 on `main` has `GET /api/alerts` and `POST /api/alerts/disposition`. It does not yet store Triton verdicts. The companion change is specified in [`docs/siem-verdict-writeback.md`](siem-verdict-writeback.md). Until that SIEM change is deployed, leave write-back off and keep verdicts in the local JSONL files.

Write-back stores the verdict. It must not call `/api/alerts/disposition`.
