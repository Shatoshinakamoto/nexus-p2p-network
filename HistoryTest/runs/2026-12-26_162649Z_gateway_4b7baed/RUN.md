# 2026-12-26_162649Z_gateway_4b7baed — All local checks after merging main ec2e4480b (training board)

- **Date (UTC) / duration:** 2026-12-26T16:26:49Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 4b7baed91 / PR 817
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Main got the training board in the gateway while pull request 817 waited, so the merged tree was tested again.

## How it was run

Go suites with -race, SAST gate, script job, web and desktop app, Python node, gitleaks over the history of HEAD.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go: gateway 2,592, nodes 1,885, client 30 results passed. SAST gate 0 new findings. Web and desktop app pass. Python node 1,085 passed in the full run.

passed 4507, failed 0, skipped 37.

## Failures and analysis

Two first results were red and are explained. (1) The licence mirror check compared with a nexus-engine checkout four days old; with the current one it passes, 19 of 19 script steps. (2) test_fake_toolkit_ping_and_crash_loop failed once: a replacement child that started just before the test asked for crashes kept answering pings, so the test waited for nothing. The fault is in the test. Such a child now stops answering too; six runs side by side and the whole file (17) passed.

## Verdict: pass

Everything passes after the repair of the test and the update of the reference checkout.

## How to reproduce

The jobs of .github/workflows/ci-cd.yml.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/desk.log`: log of the run
- `logs/leaks.log`: log of the run
- `logs/pynode.log`: log of the run
- `logs/sast.log`: log of the run
- `logs/scripts2.log`: log of the run
- `logs/web.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/go-tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162649Z_gateway_4b7baed`
