# Notes for 2026-12-26_164411Z_node-go_65abad2

## 2026-12-26 16:49 UTC

TestRealToolsOffline runs the scanners it finds on PATH. gosec was there, and the lab now reports a package that gosec could not fully load (commit 968e68d10 on main), which this test treats as a failure. The branch does not touch internal/lab. Without gosec on PATH, as in CI, the package passes: 2026-12-26_164849Z_node-go_65abad2.

## 2026-12-26 16:49 UTC

Correction: commit 968e68d10 is not the cause; it is only where this shallow clone's history starts. The same test fails the same way on main before pull request 817 (parent of d1981e10a) when gosec is on PATH, so the fault is older. Which change caused it was not looked into.
