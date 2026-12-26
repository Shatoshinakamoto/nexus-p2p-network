# `p2pai train`

> Feature: [training-board](../features/training-board.md). Other commands and the global flags: [`p2pai`](p2pai.md).
> Security: CWE-22, CWE-59, CWE-345, CWE-200, CWE-459, NIST AC-4, CM-7.

Uses the training board of a gateway: posts and fetches signed records, sends sealed data, and carries files for a machine that
trains for others and for the jobs of NEXUS Desktop. It signs, decrypts and judges nothing: the programs of nexus-engine do that, on the same folders. Runs as
an ordinary user; needs an API key of a gateway with `GATEWAY_TRAIN_BOARD=on`.

```text
p2pai [global flags] train SUBCOMMAND ...
```

| Subcommand | What it does |
|---|---|
| `status` | Board id, your account id, limits, your open jobs, claims and held credits. The two ids go into the provider file of nexus-engine |
| `demand` | Which kinds of tasks this gateway checks most and how often each tier passes (JSON). `demand_file` of `distil-auto` in nexus-engine reads it |
| `list [--kind K] [--job CID] [--signer HEX]` | Summaries in order of arrival. `K`: `offer`, `job`, `claim`, `result`, `verdict`, `repeat` (two machines did the same training: do they agree), `plan`, `lesson` (what a distillation did), `check`, `effect` (benchmarks without and with an adapter). With the global `--json` all fields |
| `post FILE...` | Posts signed records byte for byte and prints their ids. Posting again is harmless |
| `get CID -o FILE` | The exact bytes of one record, into a new file |
| `withdraw CID` | Takes back your offer, a ledger record, or a job or claim whose data was not sent. Held credits come back |
| `fetch JOB --out DIR` | Everything about a job for its requester: one folder per claim with `claim.json`, `data-key.json` and the benchmark proof, and after the training `result.json`, `adapter.nxu`, `adapter.nxr`. Prints the folders. Files that are there stay, so call it again later |
| `send CLAIM PACKAGE` | Sends the sealed data of `nexus-distil release` for the chosen claim |
| `push --ledger DIR` | Posts the plans, results, checks and effects of your distillation ledger that the board does not have. LoRA records in the same folder are left alone |
| `pull --out DIR` | Fetches those of everybody, for `nexus-distil import` |
| `provide --inbox DIR --outbox DIR [--every DUR] [--once]` | Works for the board together with `nexus-runtime lora-provider`, see [below](#provide) |
| `carry --folder DIR [--every DUR] [--once]` | Carries the jobs that you made in NEXUS Desktop, see [below](#carry) |

| Flag | Default | Allowed | Security effect |
|---|---|---|---|
| `--every` | `30s` | at least `5s` | Pace of `provide` and `carry`; a failed round is not repeated faster (CWE-400) |
| `--once` | off | | One round, then exit; for a timer or a test |
| `--out`, `-o` | required | | New files only, readable by you only (0600); an existing file is never replaced (CWE-59) |

Environment, exit codes and the API key: as for [`p2pai`](p2pai.md#environment-variables). Downloads are limited to 1 GiB per
file and by the global `--timeout` (5 minutes unless set; raise it on a slow line).

**Do not fetch an adapter you will not judge.** Once you have fetched it, the provider is paid after seven days of silence.
`carry` fetches every adapter of your jobs, so answer them in NEXUS Desktop.

## `provide`

Run it beside `nexus-runtime lora-provider --every-minutes 1` with the same `inbox` and `outbox`. One round:

1. Posts `outbox/offer.json` when it is new, and withdraws it when the provider program removed it (switched off).
2. Puts open jobs that fit the offer (model, price) into the inbox, at most 256 at a time, and removes those that are gone.
3. Posts claims with the data key and the benchmark proof.
4. Fetches the sealed data when the requester chose this machine.
5. Posts the result, then sends adapter and receipt.
6. Removes the job's folder from the outbox when the verdict is there, or when a claim ran out without data.

It works only while there is an offer, so the switch in the provider file (`"level": "off"`) also stops new work here. What it
brought is noted in `outbox/board-state.json`; it removes nothing else. Delete that file only while the program is stopped: jobs
it brought then stay in the inbox until you remove them.

## `carry`

NEXUS Desktop (Model Workshop › Train LoRA › *Machines I trust* or *The network*) signs jobs and seals data, but opens no
connection for it. This command moves the files between its exchange folder, which the card shows, and the board. One round:

1. Posts every signed job in `out/<job>.json`.
2. Fetches claims, results and adapters into `in/<job>/<claim>/`.
3. Sends `out/<job>.nxl` to the claim named in `out/<job>.claim`, once. Both files exist only after you pressed *Send the data*.
4. Posts `out/<job>.verdict.json` after your check. That ends the job here.
5. Withdraws a job from the board when you removed it in the desktop before its data was sent. Held credits come back.

It decides nothing: which machine gets the data is chosen and confirmed in the desktop, and this command refuses a package
that is not sealed, a claim that the board does not show for the job, and a job file whose name is not its content id. At
most 200 jobs. What it did is noted in `carry-state.json` in the same folder; without that file it posts and sends again,
which the board answers without harm. A job that the board refused for good is not posted again.

## Examples

**Provider**, a machine that trains for others:

```bash
export P2P_AI_URL=https://gateway.example P2P_AI_KEY_FILE=~/.p2pai/key
p2pai train status                                        # shows board and account
#   put both into the "board" section of provider.json, then in two terminals:
nexus-runtime lora-provider --config provider.json --every-minutes 1
p2pai train provide --inbox inbox --outbox outbox
```

**Requester**:

```bash
nexus-distil job job-spec.json --ledger ledger --key-dir keys          # prints job_cid
p2pai train post ledger/<job_cid>.json
p2pai train fetch <job_cid> --out offers                               # again after a while, until providers claimed
nexus-distil claims ledger/<job_cid>.json offers/* --ledger ledger --key-dir keys
nexus-distil release ledger/<job_cid>.json offers/* --data train.jsonl --out data.nxl \
  --ledger ledger --key-dir keys --release-yes                         # prints the chosen claim
p2pai train send <claim_cid> data.nxl
p2pai train fetch <job_cid> --out offers                               # again until result.json is there
nexus-runtime lora-accept --job ledger/<job_cid>.json --from offers/<claim_cid> --model base.gguf \
  --data train.jsonl --heldout my-own-rows.jsonl --ledger ledger --key-dir keys --out accepted.nxu
p2pai train post ledger/<verdict_cid>.json                             # the provider is paid, or not
```

**Requester with NEXUS Desktop**, everything else in the window:

```bash
p2pai train carry --folder ~/.config/nexus/lora-orders/exchange        # Windows: %APPDATA%\nexus\lora-orders\exchange
```

**The same training on a second machine**, to find a provider that cheats:

```bash
nexus-distil repeat --help                                             # draws whether, and signs the second job
p2pai train post ledger/<second_job_cid>.json                          # then as above, with another provider
nexus-runtime lora-compare --help                                      # measures the distance and signs it
p2pai train post ledger/<replay_cid>.json                              # both providers and the job's readers see it
```

**Shared ledger**:

```bash
p2pai train push --ledger ledger
p2pai train pull --out others && nexus-distil import others/*.json --ledger ledger
```

## Troubleshooting

| Message | Fix |
|---|---|
| `the offer is for another board or account; set "board": ...` | Copy the shown section into the provider file |
| `this is not a sealed package` | `send` takes the output of `nexus-distil release`, never the training file |
| `does not match its SHA-256` | The gateway sent other bytes than the signed record names. Do not use the file; try again |
| `adapter.nxu is missing in the outbox` | Somebody removed it before it was sent. The job cannot be finished |
| `board-state.json ... holds a bad entry` | The file was edited. Move it away and look at the inbox by hand |
| `... has no folder "out"` | `--folder` is the exchange folder shown in NEXUS Desktop, not the folder above or below it. It exists after the first job |
| `the chosen claim is not on this board` | The files of that machine came another way, or its claim ran out before the data was sent. Look at the job in NEXUS Desktop again |
| `carry-state.json ... bad entry` | The file was edited. Move it away; the next round makes a new one |
| Codes of the gateway | [Feature page](../features/training-board.md#7-troubleshooting) |

The commands were tried with the real programs of nexus-engine by
[`scripts/real/train_board_e2e.sh`](train-board-e2e.md).
