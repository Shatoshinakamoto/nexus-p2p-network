# Notes for 2026-12-26_160810Z_node-go_ff2c40f

## 2026-12-26 16:11 UTC

The one failure, TestRealToolsOffline in internal/lab, comes from this run's own set-up: the folder of the security scanners was on the PATH, so the test found gosec, which cannot load a package without the network. The package was not changed. It was run again without that folder, see the next node-go run.
