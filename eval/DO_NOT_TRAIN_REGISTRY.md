# Triton DO_NOT_TRAIN registry (owner: Triton QA)

Any path, key or entity listed here must never appear in Triton training data (v3+). Tech Lead's prep hard-fails on these.
Paths are relative to this repo, or `$TRITON_WORK` for the training workspace.

Old rows are retired, never deleted. The v3f held-out definition stays in this table with status `retired`.
The exposed post-cut list stays excluded from every split, including scoring. Its hash and count are the values in `eval/heldout/pin.json`. The list file is not in git.

| Added | Path | Contents | sha256 | id | kind | n_keys | scope | added_by | verified_by | status |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-29 | eval/ (whole tree) | eval harness, gold, held-out sets | n/a |
| 2026-11-29 | eval/synthgen/out/synth_keys.txt | synthgen v1.0.0 keys (150); entity regex ^SYN-(U\|C)\\d+ @SYNDOM | 8588fbd15dd61d57a1e0f3d13e0070355cd3cfabccd322cce09a56191c56cd75 |
| 2026-11-29 | eval/heldout/v3_test_redteam_keys.txt | v3 held-out LANL keys (315); file stays gitignored, pin is eval/frozen/lanl-cyber1-v3.json | 875e7ccc3c11fffbccaeab1a7f2f69d94ddc59d64eb79a306a4161dcb3723b52 | lanl-cyber1-v3-heldout | | | | | | retired as held-out |
| 2026-12-02 | eval/heldout/local/ (key list; not in git) | v3f post-cut key list (300). Hash is the sorted, normalised list (`pin.json` `keys_sha256`), not a raw-file hash. Supply out of band; never commit. Historical record; the enforceable row is v3f-post-cut-exposed | b732b9cdea240f06b2517754a3143aac159c650df4a1f8d270184aaec1d8605f | v3f-post-cut-keys-record | lanl-cyber1-v1 | 300 | | | | retired |
| 2026-12-02 | eval/heldout/local/ (definition; not in git) | v3f held-out definition. Hash is the raw file bytes, not `pin.json` `definition_sha256` (that one is canonical JSON). Supply out of band; never commit. Retired as a held-out definition; this row stays | 6f5a9e0da8902cb77e824771348bf5338c55e46b02f5e5f6a3d6900ccaeaae30 | v3f-heldout-definition | definition | | | | | retired |
| 2026-12-03 | eval/heldout/local/v3f_test_redteam_keys_post_cut.txt | exposed v3f post-cut key list (300), t >= 1078024. Hash is the sorted normalised list, the same value as pin.json keys_sha256. Supply out of band; never commit | b732b9cdea240f06b2517754a3143aac159c650df4a1f8d270184aaec1d8605f | v3f-post-cut-exposed | lanl-cyber1-v1 | 300 | train/val/test/heldout | prep | | exposed, retired as held-out |
| 2026-11-30 | eval/frozen/public-v1/ | synthetic public held-out set, 120 alerts, group-wise test split, AI-drafted labels | manifest cd31c8e2b1a765a0efe04ed65dd3f288843a6bb539b2987cf0bd869bdb9361fe |
| 2026-11-30 | eval/frozen/public-v1/row_ids.txt | public-v1 row ids (120) | b373b4ddcfb3c00587c22065e982a5cb0e9a13417f820cb23cc75695a26340d8 | public-v1-row-ids |
| 2026-11-30 | eval/frozen/public-v1/body_sha256.txt | public-v1 alert body hashes (120) | d11e960d668a01f50fc0e342d9f84a95b4217312830952941eccddd95d37f0cc | public-v1-body-hashes |
| 2026-11-30 | finetune/v3/exclusions.public.json | sha256-verified lists the v3 guard loads for public-v1 | ec0896da805176e1b784372d33497839b55637662a1317b2f316d6a2c7a1221b |
| 2026-12-30 | eval/frozen/public-v2/ | synthetic public held-out set, 144 alerts, group-wise test split, AI-drafted labels, not a gate until owner review | manifest 9ac2573de5159d4eda535a46b3ca4bd795f5f31040b257cdb7ca0d41a7f7c76a |
| 2026-12-30 | eval/frozen/public-v2/row_ids.txt | public-v2 row ids (144) | cba1b274e8c94ac165e49c5241a808a48c5465cdb8ead7871806759fd0459e9f | public-v2-row-ids |
| 2026-12-30 | eval/frozen/public-v2/body_sha256.txt | public-v2 alert body hashes (144) | aaa816d3f6d0967a0c88b1496a35ff64e3cabc0d74b349af8f651e17bfbf94ce | public-v2-body-hashes |
| 2026-12-30 | finetune/v3/exclusions.public-v2.json | sha256-verified lists the v3 guard loads for public-v2 | a55d72ec43b23091d700ab19c0cf2e170360622da3e5cfee3150967ab4e6974b |
| 2026-11-30 | triton-pentest-recon/tests/benchmark/ (whole tree) | pentest benchmark ground truth and harness, on any host. ids are provisional | n/a | pentest-benchmark | folder | | train/val | prep | | provisional |
| 2026-11-30 | triton-pentest-recon/fixtures/findings/ | finding fixtures, on any host | n/a | pentest-findings | folder | | train/val | prep | | provisional |
| 2026-11-30 | triton-pentest-recon/lab/fixtures/ | lab fixtures, on any host | n/a | pentest-lab-fixtures | folder | | train/val | prep | | provisional |
| 2026-11-30 | triton-pentest-recon/ (any host) | recon outputs on any host | n/a | pentest-recon | folder | | train/val | prep | | provisional |
| 2026-11-30 | triton-pentest-triage/ (any host) | triage outputs on any host | n/a | pentest-triage | folder | | train/val | prep | | provisional |
| 2026-11-30 | triton-pentest-report/ (any host) | report outputs on any host | n/a | pentest-report | folder | | train/val | prep | | provisional |
| 2026-11-30 | LAB_BENCHMARK=1 | router and portal logs whose path contains lab_benchmark or lab-benchmark | n/a | lab-benchmark-logs | folder | | train/val | prep | | provisional |
| 2026-11-30 | finetune/v3/pentest_benchmark_v1.json | pentest-benchmark-v1 content-json (5). The file stays gitignored. ids and files_sha256 are provisional until ground truth exists. verified_by is empty | c090f9c86b968fc93cf618c6afdf1c13387d5e8c100e07df1fc930d9f3b52832 | pentest-benchmark-v1 | content-json | 5 | train/val | prep | | provisional |
| 2026-11-29 22:54 | $TRITON_WORK/malware-analysis/eval_seed/ | 6 synthetic malware-analysis eval items (ma-01..ma-06) + manifest | DO_NOT_TRAIN.txt 769d02e5…; manifest.json 7b7ee99a… |
| 2026-11-29 22:54 | $TRITON_WORK/malware-analysis/expected/ | expected outputs for eval_seed | n/a |
| 2026-12-02 | tests/fixtures/pr39_guard_gaps.jsonl | QA injection-guard cases (91). Test-only. Every row has do_not_train: true. Register the committed file; do not paste case contents | 2e2ae4f215cfa626ba930cb1f87aedc51b75d0291f017f1bf9580169f4dad8ba | qa-pr39-guard-gaps | fixture-jsonl | 91 | train/val | qa | Triton QA, 2026-12-14 | active |
| 2026-12-02 | tests/fixtures/pr41_g09_new_failures.jsonl | QA G-09 guard cases (107). Test-only. Every row has do_not_train: true. Register the committed file; do not paste case contents | 668d4cad01dceccec113d490a627ddb5bc2a42b7b154c421b9a366d30dd80ba3 | qa-pr41-g09-new-failures | fixture-jsonl | 107 | train/val | qa | Triton QA, 2026-12-14 | active |
