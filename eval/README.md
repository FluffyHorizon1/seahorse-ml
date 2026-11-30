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

## Prompt baseline

`run_definitions/prompt_baseline_public_v1.json` freezes the prompt-baseline run: config hashes, the public-v1 manifest hash,
and the ATT&CK pin hash. Two configs share that set and the same scoring.

```bash
# CI / offline. Mock outputs, no model server.
python -m triton_eval run --config configs/prompt_baseline_public_v1.mock.yaml

# Later, against a model server you name. Needs the pinned STIX fetched first
# (repo root: python scripts/fetch_attack.py --dir data && python -m triton_eval fetch-attack --out data/attack).
TRITON_EVAL_ALLOW_LIVE=1 TRITON_BASELINE_BASE_URL=<model-server-base-url> \
  TRITON_MODEL=triton-triage:v0 TRITON_SYSTEM_PROMPT_FILE=<prompt-file> \
  python -m triton_eval run --config configs/prompt_baseline_public_v1.live.yaml
```

The live config does not contain a host, port, or model name. `TRITON_BASELINE_BASE_URL` is the only base URL
and it has no default. `TRITON_MODEL` must be `triton-triage:v0`; a bare name or `:latest` is rejected. This baseline is the v0 tier only.
`TRITON_MODEL_DIGEST` must be the 64-hex digest of that tag or a live run refuses to start.
`TRITON_SYSTEM_PROMPT_FILE` selects the prompt. The run records the sha256 of both candidates:
`src/triton_triage/data/system_prompt.txt` (opens with "You are Triton") and the live Modelfile (opens with
"You are SeaHorse Triage"). The Modelfile is not in this repository; its sha256 is filled when that file is
the one selected. The wire protocol in the config is the chat-completions API (`openai`, path
`/v1/chat/completions`). Set `TRITON_BASELINE_PROTOCOL=ollama` if the server speaks `/api/chat`. Live calls
also require `TRITON_EVAL_ALLOW_LIVE=1`. The mock config is what CI runs.

## Frozen public held-out set

`frozen/public-v1/` is the committed gold set for triage: 120 original synthetic alerts (malicious, suspicious,
benign, and prompt injection). The split unit is the group (technique family and capture day); every group is
`test`. `manifest.json` records each file's sha256, the pinned ATT&CK bundle sha256, and the labelling-guide
sha256. Labels are credited to `bc-df8e05b0 (AI-drafted, pending human/QA review)`, not to Triton QA.
`finetune/v3/exclusions.public.json` is what the v3 leakage guard loads so those ids and alert-body hashes
cannot enter train or val. Labelling rules: `docs/public_heldout_labelling.md`.

`frozen/lanl-cyber1-v3.json` pins the LANL v3 held-out (test is t >= 1078024; C22409 before that cut is
dropped rather than labelled test; 315 keys, sha256 `875e7ccc…`). The keys come from
`triton_eval.lanl_eval_sets.build_v3_heldout` on main, over decompressed `redteam.txt` sha256
`6bbc0c7dff64e476efb08fef260822b058fd09d44d17ec488a16e80474d1e532` (749 lines). The key file stays gitignored.
Nothing in `frozen/public-v1/` is LANL data.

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
