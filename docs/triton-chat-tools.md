# Triton Chat tools

Chat can call three library functions in `src/triton_triage/chat_tools.py`. They are advisory. None of them closes or disposes a SIEM alert, changes infrastructure, or calls a model-server administration API.

| Tool | What it does |
| --- | --- |
| `triage_alert` | Runs `triage` and returns the schema-checked result. |
| `validate_attack_ids` | Checks technique IDs against a local ATT&CK index. |
| `lookup_techniques` | Returns ID, name and tactics from that index. |

A missing model client or a missing index fails closed (`ok: false`, `needs_human: true`, no verdict). Tool arguments are untrusted. A hard injection string is not logged and does not become a benign verdict.

Each call appends one local audit line: tool name, UTC time, outcome (`ok`, `rejected`, `needs_human`, or `error`), and a sanitised alert id when the document has one (safe IDs matching `[A-Za-z0-9._:-]{1,64}` without injection signals are kept; other IDs up to 64 chars are stored as a `sha256:` 12-hex prefix). Neither alert text nor exception text is written. Pass a path to `AuditLog` to keep the file; with no path the records stay on the object.

Public docs for these tools name no model provider. A live model is still configured by the caller outside this module. Production enablement, and any change to who can use Chat, needs the owner's approval.
