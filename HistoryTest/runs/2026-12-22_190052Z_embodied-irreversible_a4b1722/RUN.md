# 2026-12-22_190052Z_embodied-irreversible_a4b1722 — Embodied commons: the rule for steps that send, pay, publish or delete (ENW-12), Go and the gateway

- **Date (UTC) / duration:** 2026-12-22T19:00:52Z / 200.6 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** a4b1722fece26f0d2e079d10384c636733270b03 / not recorded
- **Area / components under test:** embodied-irreversible (integration test)
- **Machine:** cloud container

## What was tested and why

The change of 2026-12-22 (docs/SECURITY-LOG.md): the commons reads the whole name of a button, by the rule of nexus-database, refuses such a skill at publish, and checks its stored packs again at each start.

## How it was run

irr_check.sh (attached): format and vet; the tests of embodiedpack with the race detector, among them the 61 targets that nexus-database wrote (the file is compared with the one on its main branch); the same 400,000 random targets given to the Go rule and to the Rust rule of nexus-database, both built from the sources; the commons and embodied tests of the gateway with the race detector; 20 deliberate changes in copies of the code that a test must notice; the whole gateway package.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 64, failed 0, skipped 0 (tests); exit code 0; duration 200.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash irr_check.sh <P2P-AI checkout> <nexus-database checkout> <folder of the attached files> ; needs Go 1.27.5 and rustc

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/irr_check.sh`: other evidence
- `artifacts/irr_faults.py`: other evidence
- `artifacts/irr_same_answers.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_190052Z_embodied-irreversible_a4b1722`
