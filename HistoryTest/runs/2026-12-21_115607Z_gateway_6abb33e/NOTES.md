# Notes for 2026-12-21_115607Z_gateway_6abb33e

## 2026-12-21 12:02 UTC

Analysis (2026-12-21 11:59Z): the gateway module passed in full (gateway=0). The only Nodes failure was internal/reach TestPunchTCPMappedCandidate, a package this change does not touch (last changed in 85d17253). It passed 3/3 alone with -race and the whole reach package passed with -race right after; it failed once while both modules' race tests ran in parallel on the few cloud cores. Treated as a load flake, not a regression from NBS-16. All NBS-16 tests (gateway TestBench*, internal/benchprov, cmd/p2pbench) passed in this run.
