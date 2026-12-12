# Notes for 2026-12-12_194446Z_labartex_23cfb08

## 2026-12-12 19:56 UTC

Image = increment 4 plus 23cfb08 only. Worked: UTF-8 database with scram auth (login without a password refused), 0700 folders, self-test passed, login, task, scope, and qwen2.5-coder:7b driving set_goals, add_intent, workers, Bash and record_fact through the JSON bridge. ARTEX recorded one real finding: SQL injection in app.py. FAULT: that finding is missing from the report. startArtex uses exec.CommandContext with the wall-budget context, so ARTEX is killed at the deadline and ListFindings cannot read it. FAULT: the broker allows 30 calls a minute, one at a time (same limits as internal/node/lab_broker.go); ARTEX runs a planner and 3 workers, so 621 calls were refused (509 rate_limited, 112 busy) and 50 answered, and refused retries also use up the rate allowance. Correct: incomplete banner, executionSuccessful=false, exit 1.
