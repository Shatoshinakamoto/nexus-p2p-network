# `nbs_swarm_work_e2e.sh`: `p2pbench swarm-work` against a real runtime and a real model (NBS-36)

`scripts/real/nbs_swarm_work_e2e.sh` starts a real `nexus-runtime` with `share_bench` on and checks
[providers taking jobs from the peer network](../features/benchmark-swarm-work.md). Jobs and rival claims are signed
by the real `nexus-bench`, so the Go code is checked against the Rust rule and not against itself:

1. a job for the real model file is claimed by a rival that the Rust rule ranks ahead of us: `swarm-work` witnesses
   it, signs no claim and runs nothing;
2. a second job is claimed by a rival ranked behind us: `swarm-work` claims, wins, answers real GSM8K questions and
   publishes the signed result;
3. `nexus-bench` verifies the witnesses, the claim and the result, orders both jobs by the witnesses and names the
   same winners;
4. another pass runs nothing and the scratch folder is empty;
5. a job for another model is skipped;
6. a job in two shards goes through three providers with their own keys. The first one runs both shards and turns every
   answer around before it signs. The second one checks both and disagrees, the third one decides against the first.
   Then `nexus-bench` names the same runs that count, the same score and the same two strikes, `swarm-work` of the first
   provider stops with an error, and an equal job is answered by this score instead of being run.

Between the first and the second job the script waits for the next second: a witness states whole seconds, jobs seen in
the same second are ordered by their content id, and one pass takes one job.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_RUNTIME_BIN` | yes | built `nexus-runtime` of nexus-engine (one that knows part records, NBS-36) |
| `NBS_ENGINE` | yes | nexus-engine checkout with built `target/debug/nexus-bench` and `nexus-share` |
| `NBS_PACK` | yes | verified gsm8k pack folder |
| `NBS_MODEL_FILE`, `NBS_MODEL` | yes | the GGUF file and its tag |
| `NBS_ENDPOINT` | yes | `http://127.0.0.1:port` of a server that has this model loaded (for example `nexus-runtime serve`) |
| `NBS_LIMIT` | no | questions per run, default 4 (the job in two shards has twice as many) |
| `P2PBENCH_BIN` | no | built `p2pbench`; otherwise it is built into the temporary folder (needs `go`) |

Privileges: an ordinary user; the script stops when run as root, because `p2pbench` refuses root (CWE-250).
Network: loopback only. Keys and the token are random, live in an owner-only temporary folder that is removed on
exit, and are never printed (CWE-532). The runtime gets its own `HOME` and settings file. No flags. Exit code 0:
pass; otherwise the last line names what failed. About five minutes on CPU with the 0.5B model. `nexus-bench` must be one that
knows `queue parts` (nexus-engine from 2026-12-26).

The script stops the runtime it started when it ends, also after a failure (CWE-404). Until 2026-12-22 it did not:
it remembered the process id of a subshell, so each run left one runtime running. To find runtimes left by older
runs, `pgrep -af "nexus-runtime serve"` shows them with a `--models-dir` under the temporary folder; stop those by
their process id. The model server behind `NBS_ENDPOINT` is yours and is never stopped by the script.

```bash
NEXUS_RUNTIME_BIN=/path/to/nexus-engine/target/debug/nexus-runtime NBS_ENGINE=/path/to/nexus-engine \
NBS_PACK=/data/packs/gsm8k NBS_MODEL_FILE=/models/qwen2.5-0.5b-instruct-q4_k_m.gguf \
NBS_MODEL=qwen2.5-0.5b-instruct-q4_k_m NBS_ENDPOINT=http://127.0.0.1:11520 \
  bash scripts/real/nbs_swarm_work_e2e.sh
```

Test evidence: with shards, checks and strikes [225406Z](../../HistoryTest/runs/2026-12-26_225406Z_bench_fdd7d95/RUN.md); the first version
[2026-12-22_112642Z_bench_34acd94](../../HistoryTest/runs/2026-12-22_112642Z_bench_34acd94/RUN.md);
after the restore on main (`9797caee6`):
[2026-12-22_121724Z_bench_9797cae](../../HistoryTest/runs/2026-12-22_121724Z_bench_9797cae/RUN.md) (pass);
after the fix that stops the runtime:
[2026-12-22_133134Z_bench_db2b6cc](../../HistoryTest/runs/2026-12-22_133134Z_bench_db2b6cc/RUN.md) (pass; the list of
`nexus-runtime serve` processes is the same before and after the check);
with the wait between the two jobs and the stricter `nexus-bench` of NBS-56: nexus-engine
`HistoryTest/runs/2026-12-22_153000Z_bench_da3b86c` (pass).
