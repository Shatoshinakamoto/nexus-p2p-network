# Notes for 2026-12-22_114628Z_site_96195fb

## 2026-12-22 11:47 UTC

2026-12-22: the exit code 2 comes from the third command only. scripts/build_docs_bundle.py --check stops on docs/roadmap/universal-100k/D01.md, which is larger than its 2 MiB cap (2,356,634 bytes; last changed on main by commit 14c1e23ed on 2026-12-21, not by this branch). The two site checks before it passed: check.mjs reported no problems in 663 pages and check-ecosystem.mjs reported 0 problems. CI runs only the bundle generator's unit tests, not --check. Verdict stays fail for the whole command; the site part passed.
