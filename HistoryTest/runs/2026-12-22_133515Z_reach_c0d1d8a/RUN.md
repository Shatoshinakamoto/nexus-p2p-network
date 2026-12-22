# 2026-12-22_133515Z_reach_c0d1d8a — Reach test helpers step off an unusable port number (SHP-PC-N15 find): Go job and SAST gate replay

- **Date (UTC) / duration:** 2026-12-22T13:35:15Z / 648.8 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud)
- **Commit / branch / PR:** c0d1d8a25d52755bfdf4464add40ed55bdcd5006 / not recorded
- **Area / components under test:** reach (integration test)
- **Machine:** cloud container

## What was tested and why

TestPunchTCPMappedCandidate failed on the Windows PC because all 8 tries of the test helper stayed inside a block of TCP ports Windows reserves. The helper now asks for a number that is free on TCP and UDP below the dynamic range, also when another program holds the port; a new test runs that branch on every system. Test code only. This run replays the CI go job for both Go modules, the API docs and DCO checks and the sast job, then repeats the changed tests 25 times with the race detector.

## How it was run

The script in artifacts/replay.sh: gofmt, vet, go test -race, build and govulncheck in P2P-AI-Nodes/Go and P2P-AI-Gateways/Go with Go 1.27.5; scripts/check_api_docs.py; scripts/check_dco.py; bandit 1.9.4, gosec v2.30.0, semgrep 1.184.0 and scripts/sast_gate.py; then go test -race -count=25 of the three changed tests. Linux cloud container. The Windows case itself can only be confirmed on the PC.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 61, failed 0, skipped 14 (packages); exit code 0; duration 648.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c0d1d8a25d52` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133515Z_reach_c0d1d8a`
