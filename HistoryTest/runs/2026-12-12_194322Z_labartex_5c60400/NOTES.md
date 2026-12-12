# Notes for 2026-12-12_194322Z_labartex_5c60400

## 2026-12-12 19:56 UTC

Product fault, unchanged increment 4 image: startPostgres writes .pwfile into /work/pgdata and initdb refuses a folder that is not empty, so PostgreSQL and ARTEX never start. Fixed in 23cfb08 (password file directly under /work). Second fault: a failure before the driver starts writes no report at all (exit 1, /work/out missing), so the 'always writes a report' rule does not cover startup. This image was not corrected by the harness in any way.
