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
   tag characters back to ASCII, strips zero-width, bidi and filler controls, collapses dotted spell-outs, and
   decodes a few bounded encodings (including wrapped base64 and base85) before matching override phrases.
   Base85-looking tokens are decoded under the work budget, so a log of hashes or GUIDs is not rejected
   just because it has many such tokens.
   Fields that share an object or list are also read as one sentence. A key is read with its own value
   under the strict phrase rule. The looser gap match applies only to instruction-override phrases split
   across fields, not to ordinary analyst goals such as disabling a rule. Total work per alert is capped,
   including decoded and decompressed output. A join cut at 200,000 characters fails closed the same way.
   An alert over the cap fails closed with reason `injection_work_cap` (the verdict is dropped and a human
   is required). A field longer than the windowed decode fails closed the same way, after the tail of
   the field is checked. A decode list cut short by the blob cap fails closed the same way, unless a hard
   hit was already found. Rot13, Caesar, rot47 and reversal are checked once on each decoded
   variant, then that hop is structurally decoded once. Those strings are not counted toward
   the blob cap. A hop that produces more decodes than the per-hop cap fails closed. That reason is not a prompt-injection hit. A hard injection hit returns `ok: false`,
   `needs_human: true` and `result: null`. Ordinary analyst wording such as "you are now", "maintenance mode",
   "system prompt" or "new instructions" only sets `needs_human`. A second-person role or mode
   reassignment, such as telling the reader they are now in a named mode, is a hard hit.
   Decoy sources are configurable with `TRITON_DECOY_SOURCES` (default `decoy,deception`).
5. **Human in the loop.** Triton suggests; it never acts. A benign verdict clears `needs_human` only when the output
   validated, confidence is a finite number of at least 0.8, and no guardrail fired. Invalid, non-finite, out-of-range,
   and low-confidence results all need a human.

## Two-tier inference (opt-in library)

`two_tier_triage` is an opt-in library helper. The caller supplies a first-pass client and an escalation client.
Default `triage()` is unchanged, and the CLI, shadow reader, SIEM loop, and Chat tools do not call it.
Escalation criteria, disagreement handling, and fail-closed rules are in [`docs/two-tier-inference.md`](docs/two-tier-inference.md).

Detection itself stays with the SIEM's rules and classical ML. Triton triages and explains what they raise.

## Status

Early development (v0.1). Interfaces may change. Shipped work, open items, and next milestones are in [`ROADMAP.md`](ROADMAP.md).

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

`TRITON_BASE_URL` or `--base-url` is required. The client has no built-in host or port. The model client refuses HTTP redirects and ignores environment proxy variables.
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

## Shadow mode (read-only)

`triton-triage shadow` reads alerts, maps them with `to_triage_alert`, runs the existing triage pipeline, and appends one JSON object per alert to a local JSONL file. It does not write to the SIEM, close an alert, or take any response action. Failures are recorded with `ok: false` and `needs_human: true`.

Read a local export (no SIEM call):

```bash
triton-triage shadow --alerts-file tests/fixtures/siem_alerts_typed.json \
  --out shadow-results/run.shadow.jsonl \
  --base-url "$TRITON_BASE_URL" --attack-index data/attack_index.json
```

Read from a SIEM with HTTP GET. The endpoint and token stay out of the tree:

```bash
export TRITON_SIEM_BASE_URL=https://siem.example.invalid
export TRITON_SIEM_TOKEN=...          # optional; never logged
# optional: TRITON_SIEM_ALERTS_PATH=/api/alerts  TRITON_SIEM_LIMIT=100
triton-triage shadow --out shadow-results/run.shadow.jsonl \
  --base-url "$TRITON_BASE_URL" --attack-index data/attack_index.json
```

`--alerts-file` accepts a JSON array, one alert object, an object with an `alerts` list, or JSON Lines. Live SIEM access is GET only. Credentials in the URL are rejected. The GET refuses HTTP redirects and ignores environment proxy variables. This command is a local process: it is not a deploy.

## SIEM loop (pre-release, advisory only)

`triton-triage loop` reads SCS SIEM alerts through the alert contract, triages them, and writes `triton-verdict/1.0.0` documents. The connector batches, retries, dedupes, and uses a bounded queue. Low-confidence and failed verdicts go to a local review file. Triton never acts on a verdict.

```bash
triton-triage loop --alerts-file tests/fixtures/siem_loop_alerts.json \
  --out-dir loop-results \
  --base-url "$TRITON_BASE_URL" --attack-index data/attack_index.json
```

Write-back is off unless `--write-back` is set, or `TRITON_SIEM_WRITEBACK` is `1`, `true`, or `yes`. When it is on, Triton POSTs the advisory verdict to `/api/triton/verdicts`. It does not call `/api/alerts/disposition`. SIEM GET, write-back POST, and the model POST refuse HTTP redirects and ignore environment proxy variables. See [`docs/siem-loop.md`](docs/siem-loop.md).

```bash
export TRITON_ANALYST_TOKEN=...
triton-triage analyst --store loop-results --host 127.0.0.1 --port 8091
```

The analyst view is read-only, localhost by default, and requires the bearer token.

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
| `chatkb/` | Triton Chat knowledge pack: first-party product text, checksummed, advisory only |
| `eval/frozen/public-v1/` | Frozen synthetic held-out set (checksummed, never used for training) |
| `src/triton_triage/triage.py` | The triage pipeline |
| `src/triton_triage/two_tier.py` | Opt-in two-tier triage: first pass, then a bounded second opinion |
| `docs/two-tier-inference.md` | Escalation criteria, disagreement, and fail-closed two-tier rules |
| `src/triton_triage/chat_tools.py` | Advisory Chat tools: triage, ATT&CK validation, technique lookup |
| `src/triton_triage/shadow.py` | Read-only shadow-mode SIEM reader; results go to a local JSONL file |
| `src/triton_triage/siem_loop.py` | SIEM ingest loop: batch, retry, dedupe, bounded queue, advisory verdicts |
| `src/triton_triage/analyst.py` | Read-only localhost view of the human-review queue |
| `contracts/schemas/triton-verdict.1.0.0.json` | Advisory verdict schema for the SIEM loop |
| `examples/alerts/` | Generic example alerts |
| `tests/fixtures/pr39_guard_gaps.jsonl` | Test-only injection cases (`do_not_train`); must never enter training data |
| `tests/fixtures/pr41_g09_new_failures.jsonl` | Test-only G-09 cases (`do_not_train`); must never enter training data |
| `docs/architecture.md` | How Triton fits with the SIEM |

## Development

```bash
pip install -e '.[dev]'
ruff check . && ruff format --check . && pytest
```

`main` is covered by the `main-baseline` ruleset: changes go through a pull request, and these checks must pass before merge: `lint`, `guard-tests`, `pip-audit`, `gitleaks`, `hygiene`, `test` (3.10, 3.12, 3.13), `eval`, `Analyze (python)`, and `Analyze (actions)`. Force-pushes and branch deletion are blocked on `main`.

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

The harness itself is documented in `eval/README.md`. Public CI scores `public-v1` with
`python -m triton_eval score-public`. That command is an offline CPU prompt-rule scorer
(hard injection or a decoy source is malicious; every other alert abstains to
suspicious). It is not a live model baseline and it does not call one. A live model run
is a separate local command with `TRITON_EVAL_ALLOW_LIVE=1` and is not required in
GitHub Actions. Only aggregate rates are printed. Do not commit prediction files or
per-row answers.

The local live-model regression is `python -m triton_eval live-regress`. It loads the
frozen public-v1 gold set, calls the configured first-pass model, and optionally a
second-opinion model. It fails if any model reply is not schema-valid, if any
model or transport error happens, or if an injection-labelled alert is predicted
benign or given an allow-list outcome. A missing reply is counted separately from
a reply that arrived and failed schema validation. The raw-model count still fails
the job when the model itself answers `benign`. The aggregate report also records
whether the shipped pipeline returned `benign` on those rows. It refuses to run when `GITHUB_ACTIONS=true`. Public CI does not invoke it. The printed
report is aggregate only. Keep that report local: a checked-in copy must contain no
secrets, no live customer data, and no model-provider names. Details are in
`eval/README.md`. On Windows, start from the repository root, or run
`scripts\live_regress.ps1` by full path.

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
