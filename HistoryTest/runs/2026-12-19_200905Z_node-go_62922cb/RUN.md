# 2026-12-19_200905Z_node-go_62922cb — embodiedpack: hybrid v2 (Ed25519 + ML-DSA-65) envelope reader

- **Date (UTC) / duration:** 2026-12-19T20:09:05Z / 0.1 s
- **Requested by / task or thread:** thread: Audit and finish all roadmaps (hybrid-pack reader, NTI-106)
- **Commit / branch / PR:** 62922cbea911de72e563177ad37bfa89a8727372 (plus uncommitted changes) / claude/project-thread-usvjvd
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Go reader now accepts v2 hybrid embodied packs (Ed25519 + ML-DSA-65 over the NEXUS-HYBRID-SIG-V2 message), keeps v1, enforces NEXUS_REQUIRE_PQ, and refuses tamper/partial/downgrade. Cross-library interop with the Rust aws-lc-rs writer verified separately (see artifacts/).

## How it was run

cd P2P-AI-Nodes/Go && go test -race ./embodiedpack/... (go1.27.4). Full-module gofmt/vet/test -race/build also green; consumer modules (Gateways/Clients) gofmt/vet/build green.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `62922cbea911` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/aws_lc_rs_mldsa65_vector.txt`: other evidence
- `artifacts/interop-result.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_200905Z_node-go_62922cb`
