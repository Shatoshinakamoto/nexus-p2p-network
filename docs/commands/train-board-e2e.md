# `train_board_e2e.sh`: the training board with the real programs and a real model (DST-10b, LTS-6, LTS-8)

`scripts/real/train_board_e2e.sh` starts a real gateway with `GATEWAY_TRAIN_BOARD=on` and moves one LoRA job over it, with
[`p2pai train`](p2pai-train.md) and the built programs of nexus-engine. Feature:
[training board](../features/training-board.md). It checks:

1. without the switch there is no board;
2. two providers sign offers; another account cannot post one of them;
3. both claim an open job, the requester's program chooses one, and the credits of the price cap are held;
4. plain training data is refused; the sealed data reaches the chosen provider only (not the other provider, a stranger or an
   admin key), and no row is readable in the board's folder;
5. the provider trains; the gateway is restarted; the requester fetches the adapter, measures it on rows of its own and
   accepts it; the price goes to the provider as pending credit, the rest goes back, nothing is made;
6. before any data is sent, both providers also claim a second job with the same data keys, and the requester finds those keys
   and can seal its data (`TRAIN_VIA=commands` only); the job is then taken back, or trained as well at the end (`TRAIN_SECOND=1`);
7. the provider's own switch takes its offer from the board;
8. the public distillation ledger goes over the board to a third machine, which verifies it;
9. no row and no key appears in any output or in the gateway's log.

With `TRAIN_VIA=desktop` the requester works the way NEXUS Desktop does: a runtime server signs the order, shows the offers,
releases the data only after a confirmed yes and checks the adapter, all through `/v1/nexus/training/orders`, and
`p2pai train carry` moves the files. All checks above stay the same. In addition: no answer without the management token, no data
leaves before the yes, the accepted adapter is stored but not switched on, and removing the finished job in the window leaves
its records on the board.

| Variable | Required | Meaning |
|---|---|---|
| `GATEWAY_BIN`, `P2PAI_BIN` | yes | built programs of this repository |
| `NEXUS_BIN_DIR` | yes | folder with built `nexus-runtime`, `nexus-distil` and `nexus-share` of nexus-engine |
| `TRAIN_MODEL` | yes | a GGUF base model with an open licence (the script names `apache-2.0`) |
| `TRAIN_DATA`, `TRAIN_HELDOUT` | yes | rows to train on and rows of the requester's own, JSON lines with `prompt` and `completion`; for example from nexus-engine's `scripts/real/dst_rows_gsm8k.py` |
| `TRAIN_ROWS`, `TRAIN_ROWS_HELD`, `TRAIN_ROWS_CHECK` | no (160, 24, 24) | rows sent, how many of them the provider holds out, rows the requester measures on |
| `TRAIN_STEPS`, `TRAIN_LR_NANO` | no (40, 200000) | length and learning rate (billionths). With too few steps the loss does not fall enough, the adapter is not accepted, and the script stops there |
| `TRAIN_VIA` | no (`commands`) | `commands` or `desktop`, see above |
| `TRAIN_SKIP` | no | `1` stops before the training: steps 1 to 4 and 6 in about a minute with little memory. The last line says so; it proves nothing about the rest |
| `TRAIN_SECOND` | no | `1` keeps the second job and carries it through as well: the same provider, chosen again for its accepted work, gets the data under the same data key, trains, is accepted and paid. About twice the time. Only with `TRAIN_VIA=commands` |
| `TRAIN_OUT` | no | a folder that receives the signed records of the run |

Privileges: an ordinary user. Network: loopback only. Keys are random, live in an owner-only temporary folder and are deleted at
the end, also after a failure (CWE-459). The script stops only the gateway and the runtime
server it started. That server gets its own settings folders, so your settings are neither read nor changed. Exit code 0: pass; otherwise the last
lines name the check that failed.

```bash
GATEWAY_BIN=./gateway P2PAI_BIN=./p2pai NEXUS_BIN_DIR=~/nexus-engine/target/release \
TRAIN_MODEL=~/m/qwen2.5-0.5b-instruct-q4_k_m.gguf TRAIN_DATA=~/rows/train.jsonl TRAIN_HELDOUT=~/rows/heldout.jsonl \
  scripts/real/train_board_e2e.sh
```

| Problem | Fix |
|---|---|
| `the gateway did not start` or a printed log | The gateway refused a setting; the log says which |
| `... has fewer than N rows` | Give more rows or lower the numbers |
| it stops at the training with another state than `kept` | More steps or rows; the state names the reason |

Dependencies: bash and Python 3 (standard library).
