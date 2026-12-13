# 2026-12-13_055449Z_labartex_9e44104 — ARTEX full container e2e: the lab runner refuses to start, no lab ran

- **Date (UTC) / duration:** 2026-12-13T05:54:49Z / not recorded
- **Requested by / task or thread:** ARTEX offline lab thread
- **Commit / branch / PR:** 9e441045419d6ed1e221902b277215256ce04259 / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

The full path gateway, p2p-node-lab, lab-sandbox-artex at 9e441045 in static mode: can a person's lab request reach ARTEX and return a signed report?

## How it was run

setup.sh --offline-lab with Podman and the host Ollama; then only the offline-lab-artex profile (compose.lab.yml says never to enable both lab profiles, they share one socket), GATEWAY_OFFLINE_LAB_ENGINES=native,artex, P2P_LAB_ARTEX_MODE=static. Two temporary local changes, both in logs/: compose.e2e-local.yml removes uid=0,gid=0 from the tmpfs options, which Podman refuses; e2e-201.patch lets the test script accept HTTP 201 for an upload. The unisolated flag was never set and no guard was changed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Images built. Gateway, guard, sandbox and both nodes ran; the broker served the model. lab-sandbox-artex never stayed up. POST /v1/labs answered 503 no_lab_runner. No canary, attestation, report or finding exists.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

1 (product) compose.lab.yml gives lab-sandbox-artex tmpfs uid=/gid=, so Podman refuses to create it. 2 (product) p2psandbox exits with 'refusing to run as root' because the service runs as 0:0; this stops the path. 3 (product, shown with a stand-in) a socket made by container root is root:root 0660, so the node (10001:10001) gets Permission denied. 4 (product, shown with the image's own helper) the runner's Landlock confinement lets a job write only in its own job folder, but p2plab-artex writes /work/pgdata, /work/artex-pg and others. 5 (test script) it accepts only HTTP 200 for the upload, the gateway answers 201, and its default address is http while this stack serves https.

## Verdict: fail

No lab ran, so the gate for PR 720 is not met.

## How to reproduce

Check out commit `9e441045419d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/compose-up-unchanged.log`: log of the run
- `logs/compose.e2e-local.yml`: log of the run
- `logs/e2e-201.patch`: log of the run
- `logs/e2e-patched.log`: log of the run
- `logs/gateway.log`: log of the run
- `logs/lab-sandbox-artex.log`: log of the run
- `logs/landlock-probe.txt`: log of the run
- `logs/ollama-guard.log`: log of the run
- `logs/p2p-node-lab.log`: log of the run
- `logs/ps.txt`: log of the run
- `logs/socket-probe.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_055449Z_labartex_9e44104`
