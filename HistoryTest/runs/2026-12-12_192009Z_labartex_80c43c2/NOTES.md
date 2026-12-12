# Notes for 2026-12-12_192009Z_labartex_80c43c2

## 2026-12-12 19:24 UTC

Product fault. Root start, runuser drop and PostgreSQL work, but ARTEX's own self-test refuses: an agent process can open the trust-auth database. Cause: the Dockerfile makes /work/artex-pg 0775, Podman copies it into the /work tmpfs, so MkdirAll(0700) in startPostgres changes nothing. A 0700 socket folder makes the self-test pass (2026-12-12_192032Z_labartex_80c43c2). Suggested fix: explicit chmod 0700 in startPostgres, 0700 in the Dockerfile, and preferably scram password auth instead of --auth=trust (CWE-306, CWE-732).
