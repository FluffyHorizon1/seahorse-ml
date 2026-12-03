# A1 phase 2 eval sets (LANL v3) - build status

Three eval sets. D1' as merged; adoption as the gate is pending the owner's own written sign-off. Train `[1, 424800)` and `[525600, 950400)`; buffers `[424800, 432000)` and `[518400, 525600)`; validation day 5 `[432000, 518400)`; held-out block `[1036800, 1078024)` minus the previously exposed 300 and the dropped held-out host; burned `t >= 1078024`. The v3f set is retired, stays loaded as do-not-train, and is not a scoring gate. The notes below that still say `t >= 1078024` describe the retired v3f cut. Recall on v3g partly measures memorisation of the shared source host and its users. One source host originates all held-out events; many held-out events share a user with train. The no-leakage claim covers keys, windows, the held host and near-duplicates, not entities. The training input format
`triton_lanl_auth_features_v1` (one auth event: user/src/dst + 4 baseline features, k=5 ATT&CK candidates, no window).

## 1. PRIMARY (headline): gold set ~150 malicious + ~150 benign
- **Malicious:** synthetic attacks from `synthgen/` (version + code SHA-256 in `synthgen/out/manifest.json`).
  Entity namespace `SYN-U<d>@SYNDOM` / `SYN-C<d>` (regex `^SYN-(U|C)\d+`), disjoint from LANL and every train tuple.
  Features assigned to BREAK the training shortcuts (realistic non-zero `src_activity_baseline`, mixed seen/new pairs).
  Scenarios: lateral movement (valid accounts), pass-the-hash/NTLM, credential misuse, brute force, password spray,
  off-hours admin, new-source fan-out. Labels come from scenario ground truth; labeller = Triton QA.
- **Benign:** seeded sample from auth **t >= 1078024** (Network/Success/src!=dst/non-machine), features over the same
  baseline training used, preferring hosts/users not in the train tuples. **Pending the auth download reaching t>=1078024**
  (~day 12.5); `build_primary_benign` completes and returns the set as soon as the file is long enough.
- Gold labelling sheet per `docs/gold_labelling.md`; synthetic rows pre-filled, benign rows reviewed when built.

## 2. SECONDARY: 233 red-team events not in training (entity_leaky=true)
- Keys = `a2-redteam-all-keys.txt` minus `a2-train-redteam-keys.txt` (749 - 516 = 233). `join_redteam_auth` renders
  them once auth covers their times (up to t~2.56M, i.e. the near-complete file). Flagged entity_leaky in the summary.

## 3. lanl_v3_heldout (second headline once v3 trained): real LANL positives
- `heldout/v3_test_redteam_keys.txt` (315 keys = 300 at t>=cut + 15 pre-cut C22409) and
  `heldout/v3_heldout_definition.json` (cut, held-out host C22409, subsets).
- Subsets: unseen_user (146), unseen_user_and_dst (88), unseen_source_host = C22409 (26).
- Benign for this retired v3f description was taken from `t >= 1078024`. D1' as merged locks validation to day 5, `[432000, 518400)`, and burns `t >= 1078024`. Adoption as the gate is pending the owner's own written sign-off.
- Overlap vs the v2 516-key superset is expected (228/315); it resolves under v3, which holds C22409 and t>=cut out.
- v3f scoring uses the out-of-band definition in `heldout/local/` (never commit it or the key list): those 300 post-cut keys, 298 renderable,
  footnote `excluded 2 unrenderable (source join gap)`. `heldout/pin.json` stores only the key-list sha256 and the definition hashes. The 315-key list above stays gitignored. See `docs/v3f_scoring.md`.
- That v3f definition is retired. The post-cut list remains a permanent exclusion, identified by the pin's hash and count, from every split including scoring. The registry row stays. Old rows are retired, never deleted.

## Leakage / overlap controls
- `triton_eval/v2_overlap.py`: asserts no primary/gold/v3 benign key appears in any v2 key file
  (`a2-v2-benign-keys-{train,val,test}.txt`, `a2-v2-train-all-keys.txt`); records their SHA-256 in the eval manifest.
  Hook checks `$TRITON_WORK/v3-keys/*.txt` when present. v2 has no checkpoint (run stopped).
- Shortcut ablation: renderer param `neutralise_shortcuts=true` blanks `src_activity_baseline` and strips the
  source/rule header, so header->label and the all-zero tell can't inflate scores. Report the metric drop vs primary.

## Hand-off to Tech Lead (v3 prep exclusions)
- synthgen tree: `eval/synthgen/` (prep hard-fails on this path).
- DO_NOT_TRAIN key list: `eval/synthgen/out/synth_keys.txt` (+ `DO_NOT_TRAIN.txt`, `manifest.json`).
- Entity namespace to reject: `^SYN-(U|C)\d+` (users `@SYNDOM`).
- v3 heldout key list for Tech Lead to lock: `eval/heldout/v3_test_redteam_keys.txt`.

## Waiting on
- auth.txt.gz to reach t>=1078024 (primary benign + v3 benign) and to finish (secondary joins); verify final
  sha256 == 9c6b0cc2…bf672.
- Tech Lead: exact val boundaries and v3 train/val key lists; v2 split-file hashes.
- The retrieval ATT&CK index: candidates 3-5 differ from the training example because my index has no Sigma titles
  folded in. Need Tech Lead's `finetune\code\attack_index.json` (or confirmation it is the plain v20.1 build) to match
  the k=5 candidates exactly.
