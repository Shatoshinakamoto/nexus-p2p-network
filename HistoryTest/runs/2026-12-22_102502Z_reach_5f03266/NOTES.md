# Notes for 2026-12-22_102502Z_reach_5f03266

## 2026-12-22 10:41 UTC

2026-12-22: the one failure is TestInjectRelayRestartNeedsOwnerOptIn in the gateway module (routing_inject_test.go:148, a 3 s wait), a timing fault of that test: SHP-N15 changes no gateway file, and the test alone failed about 1 time in 8 with the race detector on this machine. Not fixed here. The Nodes module (with SHP-N15), gofmt, vet, build, govulncheck, API docs, DCO and the 14 real-binary checks passed in this run. The gateway module passed when run again on the same commit: 2026-12-22_103549Z_gateway_5f03266.
