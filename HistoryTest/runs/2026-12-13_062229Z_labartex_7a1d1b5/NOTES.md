# Notes for 2026-12-13_062229Z_labartex_7a1d1b5

## 2026-12-13 06:44 UTC

Two causes. 1: the gateway does not send P2P_LAB_MAX_WALL_S, so the driver plans for 1800 s while the runner kills it at wall_s (600 s); no report is written. 2: the signature was refused because only the runner had been recreated; the node re-sends capabilities only when the runner appears or disappears, so after a quick restart the gateway keeps the old key until the node restarts.
