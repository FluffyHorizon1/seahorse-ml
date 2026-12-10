# Triton

**Triton by Secured Cyber Solutions** — local-model alert triage for the [SecureSeaHorse SIEM](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM).

Triton takes a SIEM alert, asks a **self-hosted local model** for a structured triage verdict, and then checks
the answer before anyone relies on it:

1. **Prompt built defensively.** Alert fields are attacker-controllable, so they are wrapped in an `<untrusted>` section,
   and any tags inside them are neutralised so data can't break out of that section.
2. **Structured output.** The model is constrained to a JSON schema ([`triage-v1.schema.json`](src/triton_triage/data/triage-v1.schema.json)),
   and the reply is validated again on receipt. Confidence has to be a finite number from 0 to 1.
   `evidence` is at most 10 strings of 1000 characters each, and `next_steps` is at most 5 strings of 500 characters each.
   Over-long text is rejected, not truncated. If the output doesn't validate, triage returns `ok: false`, `needs_human: true`,
   `result: null` and the reasons in `errors`. The invalid object is not returned.
3. **ATT&CK retrieval and validation.** Candidate techniques are retrieved from a local index built from the official
   MITRE ATT&CK STIX data and offered to the model. Every technique ID the model returns is then checked:
   revoked IDs are mapped to their replacements, and deprecated or non-existent IDs are dropped, with a report.
   The check uses the index the caller passed or, if they passed none, `data/attack_index.json` inside the installed package.
   This repository does not ship that file. When no index is available the check is not skipped: the result is invalid,
   `needs_human` is true, and no verdict is returned.
4. **Deterministic guardrails.** After the model answers, fixed rules apply floors the model cannot talk its way
   past. Any interaction with a deception sensor is at least malicious/medium. Alert text is data, not instructions:
   the injection check walks every string in the alert (keys included), normalizes to Unicode NFKC, maps Unicode
   tag characters back to ASCII, strips zero-width and bidi controls, and decodes a few bounded encodings before
   matching override phrases. A hard hit returns `ok: false`, `needs_human: true` and `result: null`. Ordinary
   analyst wording such as "you are now", "maintenance mode" or "system prompt" only sets `needs_human`.
   Decoy sources are configurable with `TRITON_DECOY_SOURCES` (default `decoy,deception`).
   Interim: login alerts are not yet supported by the model. This covers internal login records (trailing-24h login
   counts, auth/logon type with user or host fields, native `C<n>` / `U<n>@DOM<n>` identifiers, any source name) and
   SIEM alerts whose ATT&CK ID is T1110, T1021, T1550, T1558, T1556 or T1621 (bare T1078 is not used: the SIEM's
   isolation-forest engine defaults unrelated outliers to it), whose category or rule is a known SIEM login value
   (for example `bruteforce`, `login_failed`, `ssh_failed_password`, `auth_brute_force`), or whose category, description
   or raw detail text names a login (logged in/on, failed password, invalid user, accepted publickey, sshd, RDP,
   lockout, MFA, ...). SIEM `detail` is never parsed into fields; it is only searched as raw text.
   Source and key names are normalised first (Unicode skeleton: combining marks, zero-width and filler characters,
   look-alike letters, case, camelCase, nesting; the first non-empty alias wins). Chimera deception alerts
   (`deception.*`) are excluded before any rule. The verdict is kept, confidence is capped at 0.49, an analyst note is
   added, and guardrail `unsupported_auth_shape` is set, so a human always reviews them. Because 0.49 is below the
   contract's abstain floor (0.5), a projected SIEM record for these alerts is `abstained` with a null verdict.
5. **Human in the loop.** Triton suggests; it never acts. A benign verdict clears `needs_human` only when the output
   validated, confidence is a finite number of at least 0.8, and no guardrail fired. Invalid, non-finite, out-of-range,
   and low-confidence results all need a human.

Detection itself stays with the SIEM's rules and classical ML. Triton triages and explains what they raise.

## Status

Early development (v0.1). Interfaces may change.

## Quick start

Requires Python 3.10+ and a local model server that speaks either the local model runtime's chat API (`/api/chat`) or a
compatible chat API (`/v1/chat/completions`). The model is configuration: use any local model you have
evaluated for this task.

```bash
pip install -e .
python scripts/fetch_attack.py --dir data   # pinned ATT&CK STIX (sha256-checked) -> data/attack_index.json

triton-triage triage examples/alerts/shadow-copy-deletion.json \
  --base-url "$TRITON_BASE_URL" --protocol ollama --model <your-local-model> \
  --attack-index data/attack_index.json
```

`TRITON_BASE_URL` or `--base-url` is required. The client has no built-in host or port.
`ModelConfig.base_url` has no default; callers that used `ModelConfig()` must pass a URL.
Omitting `--attack-index` (and `TRITON_ATTACK_INDEX`) fail-closes unless the installed package contains `data/attack_index.json`.

Configuration can also be set through environment variables: `TRITON_MODEL`,
`TRITON_PROTOCOL` (local model runtime chat API at `/api/chat`, or the compatible chat API at
`/v1/chat/completions`; values are listed by `triton-triage triage --help`), `TRITON_THINK`,
`TRITON_ATTACK_INDEX` and, if a gateway in front of the server needs it, `TRITON_API_KEY`.

Other commands:

```bash
triton-triage validate-ids --attack-index data/attack_index.json T1086 T1059.001
triton-triage build-index --stix enterprise-attack.json [--sigma-rules path/to/sigma/rules] --out attack_index.json
```

`--sigma-rules` (needs `pip install -e '.[sigma]'`) folds the titles of Sigma rules tagged with each technique into
retrieval, which helps when your alerts come from Sigma rules.

## Output

```json
{
  "ok": true,
  "result": {
    "verdict": "malicious",
    "severity": "high",
    "confidence": 0.9,
    "attack_techniques": ["T1490"],
    "summary": "...",
    "evidence": ["..."],
    "next_steps": ["..."]
  },
  "attack_report": [{"input": "T1490", "status": "valid", "id": "T1490", "name": "Inhibit System Recovery", "note": ""}],
  "attack_index_version": "20.1",
  "needs_human": true,
  "guardrails": []
}
```

## Layout

| Path | What it is |
| --- | --- |
| `src/triton_triage/data/triage-v1.schema.json` | Triage result JSON Schema |
| `src/triton_triage/data/system_prompt.txt` | System prompt |
| `src/triton_triage/attack.py` | ATT&CK index, retrieval (BM25) and ID validation |
| `src/triton_triage/client.py` | Generic local model client (local model runtime or compatible chat API) |
| `eval/` | QA evaluation harness (CPU-only tests; LANL data stays out of git) |
| `eval/frozen/public-v1/` | Frozen synthetic held-out set (checksummed, never used for training) |
| `src/triton_triage/triage.py` | The triage pipeline |
| `examples/alerts/` | Generic example alerts |
| `tests/fixtures/pr39_guard_gaps.jsonl` | Test-only injection cases (`do_not_train`); must never enter training data |
| `tests/fixtures/pr41_g09_new_failures.jsonl` | Test-only G-09 cases (`do_not_train`); must never enter training data |
| `docs/architecture.md` | How Triton fits with the SIEM |

## Development

```bash
pip install -e '.[dev]'
ruff check . && ruff format --check . && pytest
```

## Evaluation

`eval/frozen/public-v1/` is a frozen synthetic held-out set: 120 labelled alerts, split by technique family
and capture day, with a sha256 manifest. The labels are AI-drafted by `bc-df8e05b0` and pending human/QA
review. `finetune/v3/exclusions.public.json` makes the v3 leakage guard reject those row ids and alert-body
hashes in train and val. The labelling rules are in `eval/docs/public_heldout_labelling.md`. LANL events are
not in this set. D1' as merged; adoption as the gate is pending the owner's own written sign-off.
Train is `[1, 424800)` and `[525600, 950400)`; buffers are `[424800, 432000)` and
`[518400, 525600)`; validation is day 5, `[432000, 518400)`; the held-out block is
`[1036800, 1078024)` minus the previously exposed 300 and the dropped held-out host; burned is
`t >= 1078024`. The v3f set is retired, stays loaded as do-not-train, and is not a scoring gate.
The historical v3 pin is `eval/frozen/lanl-cyber1-v3.json`. Recall on v3g partly measures
memorisation of the shared source host and its users. One source host originates all held-out
events; many held-out events share a user with train. The no-leakage claim covers keys, windows,
the held host and near-duplicates, not entities.

The harness itself is documented in `eval/README.md`.

## Licence and attribution

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK data is not bundled. It is downloaded at
setup time and used under the [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
Sigma rules, if you use them, are licensed separately by their authors under the Detection Rule License.

## ATT&CK pin

`scripts/fetch_attack.py` downloads one published Enterprise STIX release and checks its sha256 against
[`src/triton_triage/data/attack_pin.json`](src/triton_triage/data/attack_pin.json) before building
`data/attack_index.json`. The current pin is ATT&CK **20.1** (git tag `v20.1`). The bundle stays out of git.

When an index is loaded, triage JSON includes `attack_index_version`. `build-index` prints the same version, and
`validate-ids` includes it in its JSON.

To move the pin, pick a **released tag** (not the moving `master` branch), download that tag's
`enterprise-attack-<version>.json`, and record the version, URL and `sha256sum` in the pin file. A checksum
mismatch deletes the download and fails. Passing `--url` requires `--sha256`. The eval harness uses the same pin
(`python -m triton_eval fetch-attack`).
