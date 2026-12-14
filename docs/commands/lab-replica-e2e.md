# `scripts/lab_replica_e2e.py` — recorded-capture replica end-to-end check

Added 2026-12-12 (B5). It checks [features/recorded-capture-replica.md](../features/recorded-capture-replica.md)
with a real browser and no network.

## Synopsis

```
python3 -I scripts/lab_replica_e2e.py [--keep] [--p2plab PATH]
```

Required privileges: a normal user on Linux. The script needs:

- `unshare` (util-linux) with unprivileged user namespaces, to make a fresh network namespace;
- `go`, to build `p2plab`, unless `--p2plab` is given;
- `node` with Playwright and Chromium (pre-installed in the cloud container).

It never needs root.

## What it does

1. Starts a small test app on `127.0.0.1:<free port>`. The app has an HTML page with a CSP and an HttpOnly session
   cookie with a random fake value, a script, and a JSON endpoint the script fetches.
2. Chromium records the app into a HAR file (`scripts/lab_replica_e2e_browser.mjs record`). The script checks that
   the HAR really holds the cookie value; otherwise the test would prove nothing.
3. Stops the app.
4. Runs itself again under `unshare -rn` (`--inner`). Inside the new namespace it:
   - brings `lo` up with `SIOCSIFFLAGS`;
   - checks that `192.0.2.1:80` (TEST-NET-1) is unreachable;
   - starts `p2plab replica` on loopback;
   - opens the replica in Chromium (`... browser.mjs replay`).
5. Checks:
   - status 200 with `X-P2P-Replica: 1`;
   - the same title and list;
   - the CSP is replayed;
   - cookie `sid=REDACTED`;
   - an unknown path gets the replica's 404;
   - no failed requests;
   - the recorded cookie value appears nowhere in the replay results.
6. Runs `p2plab replica --summary` and checks that it lists `/`, `/app.js` and `/api/items` without the cookie value.

## Options

| Option | Default | What it does |
|---|---|---|
| `--keep` | off | Keep the working folder (`.lab-replica-e2e-*` in the repo root, git-ignored) with the HAR and results. |
| `--p2plab PATH` | build `./cmd/p2plab` into the working folder | Use an existing binary, for example the one in a lab image. |
| `--inner`, `--har`, `--out` | | Internal: used when the script calls itself inside the namespace. |

The browser helper `scripts/lab_replica_e2e_browser.mjs` takes `record|replay http://127.0.0.1:<port>/ <path>`. It
accepts loopback URLs only (CWE-918).

## Security

Python standard library only, plus the Node helper. The test app binds `127.0.0.1` only. The cookie value is random
and fake on every run (CWE-798). The working folder is removed unless `--keep`. The replay runs in a namespace with
no route out, which the script verifies.

## Exit codes and output

`0` all checks passed; `1` a check failed, or recording or replay failed; `2` missing `unshare`, `node` or Linux.
The script prints one `ok` or `FAIL` line per check and a final `PASS` or `FAIL` line.

## Examples

```sh
python3 -I scripts/lab_replica_e2e.py                    # build p2plab, run all checks
python3 -I scripts/lab_replica_e2e.py --keep             # keep the HAR and results to look at
python3 -I scripts/lab_replica_e2e.py --p2plab /tmp/p2plab
# archived:
python3 scripts/history_test.py run --area labreplica-e2e --kind e2e -- python3 -I scripts/lab_replica_e2e.py
```
