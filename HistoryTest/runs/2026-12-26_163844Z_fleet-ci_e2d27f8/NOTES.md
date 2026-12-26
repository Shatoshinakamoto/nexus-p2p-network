# Notes for 2026-12-26_163844Z_fleet-ci_e2d27f8

## 2026-12-26 16:44 UTC

Not run: the full replay (the integrator does it once), C++ and Docker jobs (Go-only change), govulncheck (no dependency changed), Windows and macOS (compiled and vetted only), a real gateway for the dispatch client. gosec v2.30.0 reports three high findings that are not in the baseline, in files this change does not touch; v2.31.0 reports none.
