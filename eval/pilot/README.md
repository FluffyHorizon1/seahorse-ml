# PILOT — baseline-only, NOT reusable for the fine-tune comparison (not-final)
Model: seahorse-triage:v0 on the C3P0 CPU local model runtime (:11435) (same digest aabc2710… as triton-triage:v0; already loaded, so no extra load).
Bundle: bundle/{eval.jsonl,requests.jsonl,manifest.json,pilot_runner.py}; C3P0 copy: C:\Users\Colonel Mortimer\triton-qa-pilot\
Build: .venv/bin/python pilot/build_pilot.py seahorse-triage:v0 /tmp/auth_prefix_snapshot.gz
Run (C3P0): py -3 pilot_runner.py --stages smoke|smoke,stage1|smoke,stage1,remainder   (resumable; STOP file or kill PID in runner.pid)
Score (box): CopyToBox predictions.jsonl -> pilot/raw/predictions.<stage>.jsonl, then
  .venv/bin/python pilot/score_pilot.py pilot/raw/predictions.stage1.jsonl stage1 pilot-stage1
