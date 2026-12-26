# Notes for 2026-12-22_190052Z_embodied-irreversible_a4b1722

## 2026-12-22 19:04 UTC

What the numbers cover: the recorder counted 64 results in the mixed log. In the parts of the log: embodiedpack 30 tests with the race detector, the commons and embodied tests of the gateway 23 with the race detector, the whole gateway package 1,753 tests (1,735 passed, 18 skipped because they need Docker, Redis or another service), 20 deliberate changes in copies of the code, all noticed, and 400,000 random targets with the same answer from Go and Rust. Nothing failed.

## 2026-12-26 13:06 UTC

Correction of the earlier note: the 18 skipped gateway tests do not all need Docker or Redis. 12 need a real Redis server (they passed in run 2026-12-26_125016Z_ci-replay_6f8a978), 2 need a real nexus-runtime program, 1 the agent command line tools, 1 the official Python SDKs, 1 a live exchange rate, and 1 is a helper process that other tests start.
