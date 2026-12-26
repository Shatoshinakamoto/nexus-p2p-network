# Notes for 2026-12-26_162543Z_fleet-ci_bfef2ce

## 2026-12-26 16:32 UTC

Not run: the full replay (the integrator does it once), C++ and Docker jobs (Go-only change), govulncheck (no dependency changed), Windows and macOS (compiled and vetted only). The suite of internal/fleetci was also run once by hand as uid 65534: all passed, not archived. gosec v2.30.0 reports three high findings that are not in the baseline, in files this change does not touch (internal/node/crypto.go, internal/labartex/serve.go); v2.31.0 reports none.
