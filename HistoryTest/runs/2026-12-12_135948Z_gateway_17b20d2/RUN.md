# 2026-12-12_135948Z_gateway_17b20d2 — PRC-B-01a failover node sessions: race run of replica-scaling tests

- **Date (UTC) / duration:** 2026-12-12T13:59:48Z / 40.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 17b20d2eb85c58fef0b1868610bc994e37c2f5d4 / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

GATEWAY_NODE_SESSIONS=failover (option C step 2): session takeover from sealed Redis records, home-less relayed chat jobs surviving the holder's crash (stream and non-stream), forged queued commands, cross-peer events, tampered session records, stale-holder detection, silent holder dropping taken sessions, numbered event copies dropped; plus the earlier shared-session, relay and upload tests

## How it was run

two gateway replicas on one miniredis, a switchable proxy as load balancer, Go race detector

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 1 (tests); exit code 0; duration 40.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race -v -count=1 ./internal/gateway -run 'NodeFailover|NodeEventSeq|NodeSessionsFailover|SharedNodeSessions|ReplicaRelay|ConfigSchema'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135948Z_gateway_17b20d2`
