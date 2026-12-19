# 2026-12-19_190000Z_ci-local-compose_664cbe5 — Local replay of component-stack and root compose-smoke jobs, P2P relay acceptance, Linux script/scan jobs

- **Date (UTC) / duration:** 2026-12-19T19:00:00Z / not recorded
- **Requested by / task or thread:** thread-sync-repos-fix-ci
- **Commit / branch / PR:** 664cbe51 / not recorded
- **Area / components under test:** ci-local-compose (e2e test)
- **Machine:** cloud container

## What was tested and why

Owner rule: every GitHub Actions job must pass locally before a push. These are the Docker and script jobs that failed on main (component-stack, compose-smoke) plus the Linux jobs the fixes touch.

## How it was run

Images built through the cloud proxy (proxy CA injected into temporary Dockerfile copies only; Debian snapshot over HTTPS via a build-context override for the local build). Then the jobs' own commands without --build: deploy/compose.yml up + smoke; root compose with direct-ollama up, model pull, compose-smoke.py with COMPOSE_FILE and COMPOSE_PROFILES; p2p.py docker-p2p --no-build --no-pull (model pulled into a host folder by Ollama 0.40.13). Scripts job checks, Dockerfile pins, trivy config, govulncheck v1.9.0 (built with go1.27.5), DCO, compose config with placeholder secrets.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Component stack: up OK, smoke 36/36, fail-closed without secrets OK (with no deploy/.env). Root compose smoke 23/23 after the COMPOSE_PROFILES fix (19/23 before: missing profile). P2P relay 35/35 after the --no-pull manifest-link fix. Scripts job checks, pins, trivy config, govulncheck (no vulnerabilities), DCO all pass. trivy image node:python 0 fixable HIGH/CRITICAL.

passed 94, failed 0, skipped not counted.

## Failures and analysis

Before fixes: root smoke 19/23 (compose profile), --no-pull refused Ollama 0.40 Linux manifest link. Not replayable here: runtime-tests image (github archive downloads refused by the proxy) and the Windows test-all job (needs the PC; owner deferred).

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `664cbe51` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/component-stack.log`: log of the run
- `logs/linux-jobs.log`: log of the run
- `logs/p2p-relay.log`: log of the run
- `logs/root-compose-smoke.log`: log of the run
- `logs/trivy-node-python.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_190000Z_ci-local-compose_664cbe5`
