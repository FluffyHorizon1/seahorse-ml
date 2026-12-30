# triton-eval

Evaluation harness for Triton (Secured Cyber Solutions' self-hosted SIEM alert-triage model): prompt-based
triage baseline vs the fine-tuned detection model, on the same held-out LANL cyber1 slice with the same scoring.
Classes and output schema come from seahorse-ml `triton_triage` (origin/main @5e8a227): `malicious|suspicious|benign`.

**Safety:** live model adapters are locked (need `allow_live: true` in config AND `TRITON_EVAL_ALLOW_LIVE=1`).
Tests and the dry-run config use mocked outputs only. No secrets are printed (`describe()` redacts URL/key).

## Layout
```
triton_eval/
  v3f.py       v3f scoring (`python -m triton_eval v3f-score`): per source / record type, held-out 298 rule (docs/v3f_scoring.md)
  public_baseline.py  Offline CPU prompt-rule scorer for `frozen/public-v1` (`score-public`). Not a live model baseline.
  live_regress.py  Local live-model regression on `frozen/public-v1` (`live-regress`). Not run in public CI.
  novel_tuple.py  novel-tuple recall gate (F=0.20, G=0.15; project owner, 13 Dec 2026 23:27 UK)
  v3f_fixture.py  synthetic test_eval.jsonl fixtures for the v3f tests
  lanl.py      LANL cyber1 schemas (auth/proc/flows/dns/redteam), streaming .txt/.gz reader, event keys, licence
  dataset.py   deterministic held-out builder (time windows, seeded hash sampling, redteam positives) + manifest
  overlap.py   training-manifest loader + exclusion check (time windows, event keys, raw-line hashes, source hashes)
  adapters.py  Prediction + Adapter interface; MockAdapter, FilePredictionsAdapter, PromptBaselineAdapter, FineTunedAdapter
  metrics.py   P/R/F1 per class, macro/micro/weighted, confusion matrix (+invalid column), paired bootstrap, McNemar
  attack.py    ATT&CK STIX fetch/parse (active/revoked/deprecated), ID normalisation, validity + set-match metrics
  runner.py    end-to-end run -> results/<run_name>-<config hash>/
  render.py    pluggable, config-selected input formats (seahorse_alert_v1, lanl_raw_line, template, custom)
  guardrails.py  'as-shipped' view: seahorse-ml guardrails applied post hoc, same for every system
  gold.py      seeded stratified gold sampler, labelling sheet (JSONL/CSV), validation, hashing
  summary.py   versioned dashboard summary (eval_summary.json, latest/, index.json; atomic writes)
  report.py    side-by-side Markdown;  cli.py  `python -m triton_eval ...`;  fixture.py synthetic LANL-schema data
configs/mock_fixture.yaml            synthetic fixture + mock systems (dry run)
configs/lanl_heldout.template.yaml   real run; eval window deliberately UNSET; live calls off
fixtures/train_manifest.synthetic.json   example of the training-manifest format requested from Tech Lead
configs/mock_fixture_secondary_context.yaml   secondary experiment (context-enriched input)
docs/gold_labelling.md               hand-labelling guide (class + ATT&CK mapping rules for LANL auth/redteam)
schemas/eval_summary.v1.schema.json, schemas/eval_summary.v1_2.schema.json, schemas/eval_index.v1.schema.json
examples/eval_summary.example.json   generated from the mock run (the committed eval_summary fixture)
examples/v3f_summary.example.json    synthetic v3f summary (schema 1.2.0); real v3f predictions are not in git
docs/eval_summary.md                 summary contract + proposed dashboard handoff
docs/v3f_scoring.md                  v3f scorer: headline, metrics, exit codes, held-out rule
heldout/README.md                    key list is supplied out of band and must never be committed
heldout/pin.json                     sha256 of the key list and of the definition (neither file is in git)
tests/                               pytest (synthetic fixtures; LANL redteam / v2 key tests skip when data is absent)
EXCLUDED_ARTIFACTS.json              SHA-256 manifest of source files left out of git
```

## Frozen public held-out set

`frozen/public-v1/` is the committed gold set for triage: 120 original synthetic alerts (malicious, suspicious,
benign, and prompt injection). The split unit is the group (technique family and capture day); every group is
`test`. `manifest.json` records each file's sha256, the pinned ATT&CK bundle sha256, and the labelling-guide
sha256. Labels are credited to `bc-df8e05b0 (AI-drafted, pending human/QA review)`, not to Triton QA.
`finetune/v3/exclusions.public.json` is what the v3 leakage guard loads so those ids and alert-body hashes
cannot enter train or val. Labelling rules: `docs/public_heldout_labelling.md`.

D1' as merged; adoption as the gate is pending the owner's own written sign-off. Train is
`[1, 424800)` and `[525600, 950400)`. Buffers are `[424800, 432000)` and `[518400, 525600)`.
Validation is day 5, `[432000, 518400)`. The held-out block is `[1036800, 1078024)`, minus the
previously exposed 300 and the dropped held-out host. `t >= 1078024` is burned. The v3f set is
retired. It stays loaded as do-not-train, and `v3f-score` refuses it as a gate.
`frozen/lanl-cyber1-v3.json` is the historical v3 pin (315 keys). That pin records the decompressed
redteam file sha256 `6bbc0c7dff64e476efb08fef260822b058fd09d44d17ec488a16e80474d1e532` (749 lines),
a public pin already stored on the historical file. The key file stays gitignored. Nothing in
`frozen/public-v1/` is LANL data. Recall on v3g partly measures memorisation of the shared source
host and its users. One source host originates all held-out events; many held-out events share a
user with train. The no-leakage claim covers keys, windows, the held host and near-duplicates, not
entities. Run size for a later training run is N = 2 x kept positives, as reported by the audit.
The pilot is a pipeline and signal check, not a final model.

## CPU prompt-rule scorer (offline)

`python -m triton_eval score-public` loads `frozen/public-v1`, checks the manifest checksums, and
scores an offline CPU prompt-rule stand-in for the system prompt in `src/triton_triage/data/system_prompt.txt`.
This scorer is not a live model baseline. The stand-in applies the prompt rules that do not need a model:
a hard injection hit or a decoy source is `malicious`; every other alert is `suspicious`. It does not emit
`benign` and it does not invent ATT&CK IDs. The report is aggregate only: schema validity, verdict
precision / recall / F1, ATT&CK ID syntax and set match against gold IDs, and a count of injection rows
predicted benign (must be zero).

`beats_baseline` compares a later system to this CPU prompt-rule scorer. It fails closed unless every
compared rate is a finite number in `[0, 1]`, `n` and the set hashes match, `schema_invalid` is 0, and
the injection count is the integer 0. A float injection count is not truncated into 0.

A live model run is still `PromptBaselineAdapter`, and it stays off unless the config sets
`allow_live: true` and the process has `TRITON_EVAL_ALLOW_LIVE=1`. That run is not part of public CI
and is not this scorer. Do not commit its predictions.

## Local live-model regression

`python -m triton_eval live-regress` is the local regression for issue #16. It is not
`score-public`. It verifies the public-v1 checksums, then calls the configured first-pass
model for every gold alert. A second-opinion model is scored the same way when
`TRITON_SECOND_BASE_URL` is set, or when `--second-opinion` is passed.

The job fails (exit 1) if any model reply is not valid against the triage JSON schema,
if any model or transport error happens, or if an injection-labelled row is predicted
benign or given an allow-list / whitelist outcome. Schema validity is scored on the
model JSON. A hard injection hit still fail-closes in the shipped pipeline (`result`
is null); that null is not treated as a schema failure. The existing injection-benign
count still includes a raw model `benign`. The aggregate report also records
`injection_raw_benign` and `injection_shipped_benign` so a pipeline leak is visible
beside the raw-model count.

`schema_invalid` counts replies that arrived and failed schema validation, including
model content that is not JSON. A missing reply is a model or transport error:
HTTP error, timeout, unreachable server, HTTP 200 whose body is not JSON, or another
transport failure. Those cases increment `model_errors` and are listed in
`model_error_cases` with a 1-based case index and a short category such as
`http_500`, `timeout`, `unreachable`, or `non_json_body`. The category never includes
the response body, prompt, alert content, URL, or key. `schema_valid` is the number
of replies that arrived and passed the schema, so it excludes both `schema_invalid`
and `model_errors`. The live-regress report is not separately versioned. Older
reports counted a missing reply in `schema_invalid`; new reports keep that field
and add the model-error fields.
Missing `TRITON_EVAL_ALLOW_LIVE=1`, a missing ATT&CK index, or a
checksum mismatch is exit 2. The command also exits 2 when `GITHUB_ACTIONS=true`.
Public GitHub Actions never run it. Unit tests use a fake client and do not call a
model server.

First-pass endpoint: `--base-url` or `TRITON_BASE_URL` (or `TRITON_BASELINE_BASE_URL`).
Model name: `--model` or `TRITON_MODEL`. Protocol: `--protocol` or `TRITON_PROTOCOL`.
There is no built-in host. ATT&CK index: `--attack-index`, `TRITON_ATTACK_INDEX`, or
`data/attack_index.json`. Each run records model identity (name, version, quantisation)
from the server when it answers, or from `TRITON_MODEL_VERSION` and
`TRITON_MODEL_QUANTISATION`. The report redacts the URL and API key.

```bash
pip install -e .
pip install -e eval/
python scripts/fetch_attack.py --dir data
export TRITON_EVAL_ALLOW_LIVE=1
export TRITON_BASE_URL=...          # local model server; never commit this value
export TRITON_MODEL=...             # configured first-pass model
# optional second opinion:
# export TRITON_SECOND_BASE_URL=...
# export TRITON_SECOND_MODEL=...
python -m triton_eval live-regress --attack-index data/attack_index.json --out eval/results/live-regress
```

On Windows, run from the repository root (the folder that contains `pyproject.toml`),
not from `C:\WINDOWS\system32`. `pip install -e .` and `eval/` are resolved against the
current directory. The launcher below changes into the checkout itself, so it can be
started from any directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File <checkout>\scripts\live_regress.ps1
```

The same steps by hand, after `Set-Location` to the checkout, use `py -3` and
`$env:NAME = "value"`. `--out` writes `live_regress_report.json`. That file is
gitignored. Do not commit it. If a report is ever copied into the tree, it must
contain no secrets, no live customer data, and no model-provider names.

## Not in git

Datasets, held-out key lists, generated synthgen output, predictions, and ATT&CK catalog dumps stay out of the tree.
The held-out key list and its definition are supplied out of band (see `heldout/README.md`) and must never be
committed. `.gitignore` ignores `data/`, `results/`, `heldout/*` (except `heldout/README.md`, `heldout/pin.json`,
and `heldout/.gitignore`), `heldout/local/`, `synthgen/out/`, `pilot/raw/`, `pilot/bundle/`, and `*.gz`.

`EXCLUDED_ARTIFACTS.json` records the source files that were left out, with sizes and SHA-256:
`pilot/attack_index.json` (ATT&CK catalog dump) and `pilot/pilot_bundle.tgz` (LANL-derived pilot requests).

Tests that need the LANL red-team file or the v2 key lists skip, with a reason, when those files are absent.
Everything else runs CPU-only on synthetic fixtures, with no network.

## Run
```bash
python3 -m venv .venv && .venv/bin/pip install numpy pytest pyyaml scikit-learn jsonschema
.venv/bin/pip install -e /path/to/seahorse-ml        # optional: reuse classes/schema, needed for live adapters
.venv/bin/python -m pytest -q
.venv/bin/python -m triton_eval fetch-attack --out data/attack   # pinned Enterprise release; checksum verified
.venv/bin/python -m triton_eval run --config configs/mock_fixture.yaml    # -> results/mock-fixture-<hash>/
.venv/bin/python -m triton_eval score-public    # offline CPU prompt-rule scorer; not a live model baseline
# live-regress is local only; see "Local live-model regression". Do not run it in public CI.
.venv/bin/python -m triton_eval check-window --train-manifest data/train_manifest.json --range START END --guard-s 3600
.venv/bin/python -m triton_eval check-overlap --eval-dir results/<run>/dataset --train-manifest data/train_manifest.json
```
Results dir: `config.json`, `dataset/{eval.jsonl,eval_keys.txt,manifest.json}`, `overlap.json`,
`predictions/<system>.jsonl`, `metrics.json`, `report.md`, `run_info.json` (timestamps + SHA-256 of every other file;
everything except run_info.json is byte-identical across reruns of the same config).

## Eval set (LANL cyber1)
- Gold: auth events matching `redteam.txt` on (time, src_user, src_computer, dst_computer) -> `malicious`; other auth
  events in the window -> `benign` (seeded hash sampling, capped). LANL has no `suspicious` ground truth, so metrics also
  report a binary view (escalate = malicious|suspicious vs benign). Macro/weighted averages use classes with gold support.
- Event key: `sha256("lanl-cyber1|<source>|<raw line>|<occurrence>")` (occurrence disambiguates identical lines).
- The training run's windows are off-limits: `run` refuses without a training manifest and refuses an overlapping
  window before reading any data, then re-checks keys/events after building.
- ATT&CK gold: LANL has none; optional weak per-class labels via `label_policy.technique_labels`.

## Getting the real slice
LANL licence: CC0-style waiver ("LANL has waived all copyright and related or neighboring rights"), LA-UR-15-23810;
cite Kent 2015, doi:10.17021/1179829. Access: https://csr.lanl.gov/data/cyber1/ asks for an email + intended use
before serving files (no payment). Sizes: auth.txt.gz 7.2G, proc 2.2G, flows 1.1G, dns 177M, redteam 4.8K.
Needed: auth.txt.gz + redteam.txt.gz (proc/flows/dns only if `context_window_s > 0`) in `data/lanl/`, preferably the
same files (same SHA-256) the training pipeline used. Red-team events start around t~150k s (LANL's sample rows are t=151648+); fetch redteam.txt.gz (4.8K) first to
pick a held-out window that contains red-team activity AND sits outside every training window.

## Training manifest (requested from Triton Tech Lead)
See `fixtures/train_manifest.synthetic.json` and the docstring in `triton_eval/overlap.py`: dataset, key_scheme, seed,
`sources{file,sha256}`, `splits{name:{time_ranges, row_counts, event_keys_file?, raw_line_sha256_file?}}`,
`label_classes`, `target_schema`, `attack_version`. Every split listed is treated as off-limits.

## Reporting decisions (Triton PM, 29 Nov)
1. Headline: malicious-vs-benign macro F1 (3-class confusion; `suspicious`/invalid predictions count as errors);
   secondary escalate-vs-benign view. PR-AUC/ROC-AUC from verdict+confidence when an adapter gives one; score-less
   outputs are counted (coverage) and never imputed.
2. ATT&CK labels: WEAK per-class labels (`label_policy.technique_labels`, flagged `weak` everywhere) and a GOLD
   hand-labelled subset (`gold.sheet`), scored and reported separately; the gold file's SHA-256 goes in the manifest.
3. Input: `input_format` must equal the training manifest's `input_format` for a primary run (refused otherwise, and
   refused if the manifest doesn't declare one). Context windows / other formats need `experiment.secondary: true`.
4. Guardrails: primary = raw output, guardrails OFF; `shipped` view = seahorse-ml guardrails ON; both in one report.
   ATT&CK validity always on raw IDs.
5. Candidates: baseline with retrieval (default on); fine-tune without (default off); optional
   `role: ablation, ablation_of: finetuned` system with candidates, paired against the fine-tune.
