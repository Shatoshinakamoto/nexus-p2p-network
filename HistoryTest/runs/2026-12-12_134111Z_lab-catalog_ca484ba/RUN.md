# 2026-12-12_134111Z_lab-catalog_ca484ba — internal/lab unit tests with the toolbox's real tools on PATH

- **Date (UTC) / duration:** 2026-12-12T13:41:11Z / 28.1 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** ca484ba93f8c28b0456f7cb4b09e0e5b117f3eb3 / claude/project-thread-iq0mie
- **Area / components under test:** lab-catalog (unit test)
- **Machine:** cloud container

## What was tested and why

The offline lab's catalogue validation (27 hostile entries), profiler, selector gates, tool runner (fresh env, broken-tool reporting, output health), redaction of all report files, scratch placement, parsers on real outputs, and the six installed toolbox tools run offline against a fixture.

## How it was run

go test ./internal/lab/ -count=1 -v in P2P-AI-Nodes/Go with PATH holding the toolbox tools as the Dockerfile builds them: gosec v2.30.0 and gitleaks v8.30.1 built from deploy/lab/gotools with Go 1.27.5 (-mod=readonly), semgrep 1.189.0 + bandit 1.9.4 from deploy/requirements/sandbox-lab-toolbox.txt (--require-hashes --only-binary), Debian 13 flawfinder/shellcheck/checksec, go 1.27.5. trivy is not installed (not in any image yet).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 0; duration 28.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && PATH=<toolbox tools>:$PATH go test ./internal/lab/ -count=1 -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134111Z_lab-catalog_ca484ba`
