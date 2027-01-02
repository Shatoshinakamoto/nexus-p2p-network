# `nbs_swarm_offer_e2e.sh`: from a listed model to one score, without a server that hands out the work (NBS-35, NBS-36)

`scripts/real/nbs_swarm_offer_e2e.sh` follows one model through the real programs: the gateway with its
[community hub](../features/community-hub.md) and [benchmark queue](../features/benchmark-queue.md), the
[relay](../features/benchmark-swarm-relay.md) to a real `nexus-runtime`, two peers with
[`p2pbench swarm-work`](../features/benchmark-swarm-work.md), the standard runner with a real model, and `nexus-bench`
(Rust) as the judge of what the Go programs wrote:

1. **Listing.** `nexus-share` packs and signs the model file as a catalog package, and a user lists it in the hub. The five
   automatic Quick jobs belong to this user: they see them, withdraw four, and get none to run on their own machine.
2. **Offer.** Nobody at the gateway takes the GSM8K job, so after a minute the gateway offers it to the peer network. A
   peer leaves it out while its runtime does not know the package. Then the runtime gets the gateway's hub, the peer's next
   pass makes it look there, and the pass after that recognizes the peer's own model file in the package and runs the job.
3. **Check.** The gateway was restarted meanwhile. A second peer checks the run, the gateway takes it over as verified, and
   the network still holds only one record of the job.
4. **Two shards, two kinds of providers.** The gateway's own provider (`p2pbench once`) runs the first shard of a second job
   and says so in the network; at the same time the peer runs only the second shard. Both programs share one scratch folder,
   and neither touches the other's workspace. The gateway ends up with both shards; another pass finds nothing to do, and the
   scratch folder is empty.
5. **One score.** `nexus-bench` accepts every record. Question by question the check has the same answers as the first run,
   the two shards together are the first run again, nobody has a strike, and the package has one score. What the owners
   download from the gateway are the same bytes that are in the network.

| Variable | Required | Meaning |
|---|---|---|
| `GATEWAY_BIN` | yes | built gateway (`cd P2P-AI-Gateways/Go && go build -trimpath -o OUT ./cmd/gateway`) |
| `P2PBENCH_BIN` | yes | built `p2pbench` (`cd P2P-AI-Nodes/Go && go build -trimpath -o OUT ./cmd/p2pbench`) |
| `NEXUS_RUNTIME_BIN` | yes | built `nexus-runtime` of nexus-engine (one that knows part records, NBS-36) |
| `NBS_ENGINE` | yes | nexus-engine checkout with built `target/debug/nexus-bench` and `target/debug/nexus-share` |
| `NBS_PACK` | yes | verified gsm8k pack folder |
| `NBS_MODEL_FILE`, `NBS_MODEL` | yes | the GGUF file and its tag |
| `NBS_ENDPOINT` | yes | `http://127.0.0.1:port` of a server that has this model loaded (for example `nexus-runtime serve`) |
| `NBS_LIMIT` | no | questions per job, an odd number, default 5 |

Privileges: an ordinary user; the script stops when run as root, because `p2pbench` refuses root (CWE-250).
Network: loopback only; the source address in the package (`example.org`) is never opened. Disk: about twice the size of
the model file in `$TMPDIR` while the package is made. Keys and tokens are random, live in an owner-only temporary folder
that is removed on exit, and are never printed (CWE-532). The runtime gets its own `HOME` and settings file, and the
servers that the script started are stopped when it ends (CWE-404). The model server behind `NBS_ENDPOINT` is yours and is
never stopped.

No flags. Exit code 0: pass; otherwise the last lines name what failed and show the ends of the logs, also of what the
runner printed. About 4.5 minutes on a CPU with the 0.5B model; a minute of that is the wait before the first offer.

```bash
GATEWAY_BIN=/tmp/gateway P2PBENCH_BIN=/tmp/p2pbench NEXUS_RUNTIME_BIN=/path/to/nexus-engine/target/release/nexus-runtime \
NBS_ENGINE=/path/to/nexus-engine NBS_PACK=/data/packs/gsm8k NBS_MODEL_FILE=/models/qwen2.5-0.5b-instruct-q4_k_m.gguf \
NBS_MODEL=qwen2.5-0.5b-instruct-q4_k_m NBS_ENDPOINT=http://127.0.0.1:11520 \
  bash scripts/real/nbs_swarm_offer_e2e.sh
```

What it does not show: two computers on different networks (everything runs on one machine, with one runtime), Windows and
macOS, and packages with other formats than GGUF.

Test evidence: [225409Z](../../HistoryTest/runs/2026-12-26_225409Z_bench_fdd7d95/RUN.md).
