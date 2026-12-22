# `nbs_own_score_e2e.sh`: own-model scoring and minimum-score routing for real (NBS-45, NBS-46, NBS-52)

`scripts/real/nbs_own_score_e2e.sh` starts a real gateway and two real nodes that serve the same real model, and checks:

1. before any score, a request with a minimum score is refused (`no_card: 2`);
2. [`p2pbench own`](p2pbench.md#own-nbs-46) asks the model real GSM8K questions, signs the result, and the node shows it
   without a restart;
3. a floor the model meets is answered by the scored node every time (the node's own job counters prove it), a floor
   above its score is refused, and a request without a floor works;
4. the [host score source](../features/host-score-sources.md) that the owner named got the signed card and result;
   `p2pbench hosts pull` brings both back byte for byte, and `nexus-bench host check` lets them pass a floor below the
   score and refuses one above it;
5. a user's job during another scoring run stops that run; no file and no process is left.

**One helper.** `nexus-runtime serve` lists models with an empty digest, and a node can only route a model that has one.
A small loopback relay in the script fills in the SHA-256 of the real model file and passes everything else through.
Providers don't need it: Ollama reports digests, and the runtime's supported way is the node's
[native lane](../features/nexus-native-lane.md).

| Variable | Required | Meaning |
|---|---|---|
| `NBS_ENGINE` | yes | nexus-engine checkout with `target/debug/nexus-bench` built |
| `NBS_PACK` | yes | verified GSM8K question pack |
| `NBS_MODEL_FILE`, `NBS_MODEL` | yes | the GGUF file and its tag |
| `NBS_ENDPOINT` | yes | `http://127.0.0.1:PORT` of a server that has the model |
| `GATEWAY_BIN`, `P2PNODE_BIN`, `P2PBENCH_BIN` | yes | built programs |
| `NBS_LIMIT` | no (6) | questions per run. With too few questions the model may answer all of them, and then no floor lies above its score; the script stops with a sentence that says so |
| `NBS_WAIT` | no (60) | half-seconds to wait for both nodes |
| `NBS_HOST_SOURCE` | no (a stand-in on loopback that checks nothing) | address of a real server that keeps host scores |

Privileges: an ordinary user (it fails as root, because `p2pbench` refuses root). Network: loopback only. Keys and tokens are random,
live in an owner-only temporary folder and are deleted on exit. Exit code 0: pass; anything else: the last check failed
and the logs follow. It takes about 2.5 minutes on 4 CPU cores.

```bash
NBS_ENGINE=~/nexus-engine NBS_PACK=~/packs/gsm8k NBS_MODEL_FILE=~/m/qwen.gguf NBS_MODEL=qwen \
NBS_ENDPOINT=http://127.0.0.1:11520 GATEWAY_BIN=./gw P2PNODE_BIN=./p2pnode P2PBENCH_BIN=./p2pbench \
  scripts/real/nbs_own_score_e2e.sh
```
