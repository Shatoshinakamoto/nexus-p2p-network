# 2026-12-26_133442Z_ci-checks_23597fd — Script job, web app, component stack, protocol and secret scan

- **Date (UTC) / duration:** 2026-12-26T13:34:42Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults
- **Commit / branch / PR:** 23597fd0b77c40afbe8c9ad4a05d65caa2737c72 / claude/project-thread-asvsel
- **Area / components under test:** ci-checks (other test)
- **Machine:** cloud container

## What was tested and why

The other jobs of the CI workflow that a container can run.

## How it was run

The script job's 19 steps on this commit. Web app lint, type check, tests and build, the component stack smoke test with a mock model server, the conformance suite and gitleaks over the whole history on b5771a7dc. govulncheck for gateway and nodes and npm audit for the web app and the TypeScript node on 3332a4af6; no dependency changed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Script job 19 of 19; web app all steps; component stack 36 of 36; conformance 129 of 129; gitleaks 3,229 commits without a leak; govulncheck and npm audit without a finding. Not run here: the compose smoke test with a real model, the Windows and desktop jobs, trivy.

passed 187, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `23597fd0b77c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/conf.log`: log of the run
- `logs/gitleaks.log`: log of the run
- `logs/scripts/scripts-1.log`: log of the run
- `logs/scripts/scripts-10.log`: log of the run
- `logs/scripts/scripts-11.log`: log of the run
- `logs/scripts/scripts-12.log`: log of the run
- `logs/scripts/scripts-13.log`: log of the run
- `logs/scripts/scripts-14.log`: log of the run
- `logs/scripts/scripts-15.log`: log of the run
- `logs/scripts/scripts-16.log`: log of the run
- `logs/scripts/scripts-17.log`: log of the run
- `logs/scripts/scripts-18.log`: log of the run
- `logs/scripts/scripts-19.log`: log of the run
- `logs/scripts/scripts-20.log`: log of the run
- `logs/scripts/scripts-3.log`: log of the run
- `logs/scripts/scripts-4.log`: log of the run
- `logs/scripts/scripts-5.log`: log of the run
- `logs/scripts/scripts-6.log`: log of the run
- `logs/scripts/scripts-7.log`: log of the run
- `logs/scripts/scripts-8.log`: log of the run
- `logs/scripts/scripts-9.log`: log of the run
- `logs/scripts/scripts.sum`: log of the run
- `logs/stack.log`: log of the run
- `logs/vuln-gw.log`: log of the run
- `logs/vuln-node.log`: log of the run
- `logs/web.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133442Z_ci-checks_23597fd`
