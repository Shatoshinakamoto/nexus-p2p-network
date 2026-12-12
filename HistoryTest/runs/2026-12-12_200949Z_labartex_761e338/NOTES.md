# Notes for 2026-12-12_200949Z_labartex_761e338

## 2026-12-12 20:27 UTC

Image used unchanged. Worked: database with password auth and UTF-8, self-test, login, task, findings read after the time limit (the list was empty). No finding was recorded: qwen2.5-coder:7b listed the target folder and searched it for words such as password, never opened app.py, and then sent the same report_planning_wait call with no prerequisite ids about 50 times, which ARTEX refuses. Broker: 120 calls answered, 48 refused, all by the 30 a minute cap, none for concurrency (increment 4 run: 50 answered, 509 rate and 112 concurrency refusals).
