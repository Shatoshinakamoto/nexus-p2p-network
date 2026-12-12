# Notes for 2026-12-12_182326Z_labartex_c69b129

## 2026-12-12 18:29 UTC

Product fault (Dockerfile): Debian keeps initdb and pg_ctl off PATH. Fixed in 1bd8883. The lab kept network none; only the stand-in broker container had a network.
