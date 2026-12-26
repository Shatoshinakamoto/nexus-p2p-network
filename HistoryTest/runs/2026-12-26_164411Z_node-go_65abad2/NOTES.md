# Notes for 2026-12-26_164411Z_node-go_65abad2

## 2026-12-26 16:49 UTC

TestRealToolsOffline runs the scanners it finds on PATH. gosec was there, and the lab now reports a package that gosec could not fully load (commit 968e68d10 on main), which this test treats as a failure. The branch does not touch internal/lab. Without gosec on PATH, as in CI, the package passes: 2026-12-26_164849Z_node-go_65abad2.
