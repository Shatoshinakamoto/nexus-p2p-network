# 2026-12-16_055603Z_node-dns-opt_28ef77b — node-dns-opt

- **Date (UTC) / duration:** 2026-12-16T05:56:03Z / 6.4 s
- **Requested by / task or thread:** PRC-F-05 closure
- **Commit / branch / PR:** 28ef77b46fc2338c91774e44f30f736deafd5dbc (plus uncommitted changes) / not recorded
- **Area / components under test:** node-dns-opt (other test)
- **Machine:** cloud container

## What was tested and why

scripts/test_node_dns_opt.py renders peer-node/volunteer compose layouts and asserts dns_opt bounds

## How it was run

python -I -m unittest discover -s scripts -p test_node_dns_opt.py -v (docker compose config rendering)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

5 tests OK (6.1s). direct-gateway layouts render timeout:2,attempts:1 with !override; relay layouts keep timeout:1,attempts:2.

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 6.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `28ef77b46fc2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-16_055603Z_node-dns-opt_28ef77b`
