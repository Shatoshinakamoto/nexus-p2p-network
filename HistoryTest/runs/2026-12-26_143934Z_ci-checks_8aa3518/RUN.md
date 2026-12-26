# 2026-12-26_143934Z_ci-checks_8aa3518 — Code scan, script checks and container stack: sections B to E of the fault list

- **Date (UTC) / duration:** 2026-12-26T14:39:34Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 8aa351832b78115879f41c089905052c3a33faf0 / claude/project-thread-asvsel
- **Area / components under test:** ci-checks (other test)
- **Machine:** cloud container

## What was tested and why

The remaining CI jobs that a container can run.

## How it was run

SAST gate and the 19 script steps on the commit before the repair of the Python node's copied file; the stack after it, with copies of the Dockerfiles that trust this container's proxy certificate.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

SAST gate: 229 findings, all reviewed, 0 new. Script steps 19 of 19. Component stack 36 of 36. npm audit without a finding.

passed 56, failed 0, skipped 0.

## Failures and analysis

Not run here: Windows and desktop shell jobs, the compose smoke test with a real model, trivy.

## Verdict: pass

Everything that ran passed.

## How to reproduce

The steps of .github/workflows/ci-cd.yml.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/audit.log`: log of the run
- `logs/sast.log`: log of the run
- `logs/scripts.log`: log of the run
- `logs/smoke.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143934Z_ci-checks_8aa3518`
