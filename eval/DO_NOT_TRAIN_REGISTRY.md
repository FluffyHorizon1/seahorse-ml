# Triton DO_NOT_TRAIN registry (owner: Triton QA)

Any path, key or entity listed here must never appear in Triton training data (v3+). Tech Lead's prep hard-fails on these.
Paths are relative to this repo, or `$TRITON_WORK` for the training workspace.

| Added | Path | Contents | sha256 |
|---|---|---|---|
| 2026-11-29 | eval/ (whole tree) | eval harness, gold, held-out sets | n/a |
| 2026-11-29 | eval/synthgen/out/synth_keys.txt | synthgen v1.0.0 keys (150); entity regex ^SYN-(U\|C)\\d+ @SYNDOM | 8588fbd15dd61d57a1e0f3d13e0070355cd3cfabccd322cce09a56191c56cd75 |
| 2026-11-29 | eval/heldout/v3_test_redteam_keys.txt | v3 held-out LANL keys (315) | 875e7ccc3c11fffbccaeab1a7f2f69d94ddc59d64eb79a306a4161dcb3723b52 |
| 2026-11-29 22:54 | $TRITON_WORK/malware-analysis/eval_seed/ | 6 synthetic malware-analysis eval items (ma-01..ma-06) + manifest | DO_NOT_TRAIN.txt 769d02e5…; manifest.json 7b7ee99a… |
| 2026-11-29 22:54 | $TRITON_WORK/malware-analysis/expected/ | expected outputs for eval_seed | n/a |
