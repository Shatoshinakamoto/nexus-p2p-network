# 2026-12-22_170841Z_ci-reach-windows_fef9381 — Post-quantum key exchange (SHP-N3): what GitHub's own CI showed, with the Go tests on a real Windows machine

- **Date (UTC) / duration:** 2026-12-22T17:08:41Z / 869.0 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud), SHP-N3
- **Commit / branch / PR:** fef9381e06558fe5ba731da7dac3c8413d5a2a42 / PR #773 (merge 7f26d3ed into main 95d455b80)
- **Area / components under test:** ci-reach-windows (unit test)
- **Machine:** CI runner

## What was tested and why

SHP-N3 was cross-compiled and vetted for Windows in the cloud, not run there. GitHub's CI for another thread's pull request holds all of SHP-N3 (the Go files of the row are the same as on main) and nothing of SHP-N7. Its job scripts/test-all (windows-latest) runs go test ./... of P2P-AI-Nodes/Go on Windows Server 2025, so it is the first time the tests of internal/reach, internal/node, internal/egress, cmd/p2preach and cmd/p2pegress met Windows.

## How it was run

Read only: the job list and the log of GitHub Actions run 51117844768, taken with gh. Nothing was started or changed there. logs/windows-test-all.txt holds the lines about the machine, the Go modules and the failure; results/jobs.tsv holds every job of the run with its end and times. Windows Server 2025 (10.0.26100), Go 1.27.5 windows/amd64, git 2.56.1.windows.2; go test without the race detector.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Windows: the gateway module passed (2345 test actions). In P2P-AI-Nodes/Go one test failed, TestHFLicenceList in internal/benchprov, which is another area's; no test of SHP-N3 is named as failed. The same run on GitHub's Linux machines: the Go jobs of all three modules (with the race detector where the workflow uses it), both Python jobs, SAST, the secret scan and the dependency scans passed.

passed not counted, failed 1, skipped not counted; duration 869.0 s.

## Failures and analysis

TestHFLicenceList: data/unx-license-flags.json is not the reviewed copy on that machine, probably because git writes Windows line ends there (not checked further, not part of this row). scripts/test-all (ubuntu-latest) failed in a gateway test about a Rust manifest, also another area. Limit of this evidence: when a test fails by name, scripts/test-all.ps1 lists the names only, so a package that ended without naming a test (a crash or a build error) would not have been listed. The tests of the row do compile for Windows (vetted in run 2026-12-22_153801Z_reach_4b682df), and the whole module took four minutes, so no package ran into its ten-minute limit.

## Verdict: partial

The job is red because of another area's test, and its log names failures only. For SHP-N3 it shows no failure on Windows; the check by hand (SHP-PC-N3) is still open.

## How to reproduce

On Windows with Go 1.27.5: go test ./internal/reach ./internal/node ./internal/egress ./cmd/p2preach ./cmd/p2pegress in P2P-AI-Nodes/Go.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/windows-test-all.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/jobs.tsv`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_170841Z_ci-reach-windows_fef9381`
