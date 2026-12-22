# Notes for 2026-12-22_120832Z_fleet_995160a

## 2026-12-22 12:30 UTC

Analysis (2026-12-22): the one failure is internal/reach TestPunchTCPRefusesWrongKeyAndALPN, 'listen tcp 127.0.0.1:<port>: bind: address already in use'. The SHP-N1 keeper change does not touch internal/reach; the test picks a loopback port and binds it again, and another test process held it at that moment. Everything else in this replay passed: node module 36 packages ok and 1 failed (8 without tests), gateway module 23 ok and 0 failed (6 without tests), govulncheck no vulnerabilities in both modules, API docs 548 routes 0 missing, DCO 1 commit 0 unsigned, SAST gate 0 new findings, Windows cross-build and vet of the keeper, real-binary check E2E-OK. Run 2026-12-22_122608Z_fleet_995160a repeats that test 20 times and the whole node module on the same commit: 37 packages ok, 0 failed. The summary's counts (0 passed, 2 failed) are the recorder's reading of the log, which prints the failing package twice.
