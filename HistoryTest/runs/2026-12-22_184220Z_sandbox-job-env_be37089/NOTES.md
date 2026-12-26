# Notes for 2026-12-22_184220Z_sandbox-job-env_be37089

## 2026-12-22 18:52 UTC

What the numbers cover: 150 is the sum of the four test groups (Go on Linux 65, Go as a Windows program under Wine 36, Rust on Linux 22, Rust as a Windows program under Wine 27); 9 skipped is the sum of the skips (5 and 4). Not counted in it: the 9 Go tests left out by name under Wine, the 36 deliberate changes (all noticed: Go 20, Rust 9 and 7), the three checks with both real programs, and the whole Go node module with the race detector (39 packages, 0 failed).
