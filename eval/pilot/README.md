# PILOT — baseline-only, NOT reusable for the fine-tune comparison (not-final)
Model: seahorse-triage:v0 on the CPU local model runtime (same digest aabc2710… as triton-triage:v0; already loaded, so no extra load).
Bundle: bundle/{eval.jsonl,requests.jsonl,manifest.json,pilot_runner.py}; copy on the inference host: <pilot dir>\
Build: .venv/bin/python pilot/build_pilot.py seahorse-triage:v0 <data-dir>/auth_prefix_snapshot.gz
Run (inference host): py -3 pilot_runner.py --url <chat-url> --stages smoke|smoke,stage1|smoke,stage1,remainder   (resumable; STOP file or kill PID in runner.pid)
Score: copy predictions.jsonl to pilot/raw/predictions.<stage>.jsonl, then
  .venv/bin/python pilot/score_pilot.py pilot/raw/predictions.stage1.jsonl stage1 pilot-stage1
The score file labels the endpoint `cpu-instance` unless `TRITON_PILOT_ENDPOINT` is set.
