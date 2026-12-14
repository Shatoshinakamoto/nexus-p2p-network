# Notes for 2026-12-12_195216Z_labartex_23cfb08

## 2026-12-12 19:56 UTC

Same image with qwen2.5:3b. Self-test passed; the model drove set_goals, add_intent, workers and record_fact, but never Bash or a finding. 82 calls answered, 84 refused (71 rate_limited, 13 busy). Time limit reached; the report is marked incomplete and the exit code is 1. Not tested on the PC: the failed-task path (both runs hit the time limit), a task that completes, dynamic mode, and the full gateway, node and p2psandbox path with its canaries.
