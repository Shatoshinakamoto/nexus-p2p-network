# Benchmark provider in the desktop app (NBS-40, NBS-42)

Status: **built 2026-12-26** (owner request 2026-12-22 07:24Z; nexus-engine plan section 8.8). Code:
`P2P-AI-Desktop/core/src/bench_kit.rs` (rules), `app/src-tauri/src/bench_cmds.rs` (commands),
`app/src/components/BenchProvider.tsx` (the card). Kit: [`bench_kit.py`](../commands/bench-kit.md). Settings:
[desktop-benchmark-provider](../configuration/desktop-benchmark-provider.md).

## 1. Overview

A developer asks a gateway how good a public Hugging Face model is
([developer API](benchmark-queue.md#developer-api-for-hugging-face-models-nbs-39)). Somebody's computer has to run that model
through the test questions. With this feature anybody can offer a computer for it from the desktop app: no nexus-engine to
build, no Python packages, no test sets to find. The card **Benchmark provider** on the Network page has a gateway address, an
API key and a Start button.

The programs and the test questions come as one folder, the **benchmark kit**. An installer can carry it; an app without a kit
says so and is otherwise the same.

## 2. How it works

```mermaid
flowchart LR
  P[person presses Start] --> C{every file of the kit unchanged?}
  C -->|no| E[the app says which file]
  C -->|yes| B[p2pbench]
  B <-->|jobs, signed scores| G[gateway]
  B -->|public model, pinned| H[huggingface.co]
  B --> R[runner: nexus-runtime + questions on the processor] --> S[nexus-bench signs] --> B
  B --> D[model deleted]
```

1. The app looks for a kit in the setup folder (`bench-kit`), then among its own installed files.
2. At each start it compares every file with the kit's `SHA256SUMS`. That takes about a second.
3. At the first start `nexus-bench` makes this computer's signing keys (Ed25519 and ML-DSA-65). The card shows the public one.
4. The app starts [`p2pbench run`](../commands/p2pbench.md) with a fixed list of options. It asks the gateway for jobs that fit
   the free memory and the free disk space above the floor.
5. For a job it [fetches the model](benchmark-hf-provider.md) straight from huggingface.co by commit and SHA-256.
   [The runner](../commands/p2pbench-nexus-hf-runner.md) serves it with `nexus-runtime`, asks the questions of the kit's test
   pack, and `nexus-bench` signs the result. `p2pbench` sends it to the gateway and deletes the model.
6. **Stop**, closing the app, or a crash of the app closes a pipe to `p2pbench`. It then ends the runner and the model server,
   deletes the model and gives an unfinished job back, so that another provider can take it.

The other files of the setup are not touched, and no container is needed.

## 3. How it is secure

| Threat | Control |
|---|---|
| It runs without the person's consent | Off until Start is pressed; after closing the app it has to be started again (NIST AC-3) |
| A changed, damaged or mixed-up program | Every file is checked before each start against an exact list; missing, extra and oddly named files and links stop it (NIST SI-7, CWE-494, CWE-59) |
| Another program is started instead | Absolute paths inside the kit. On Linux Python comes from `/usr/bin` or `/usr/local/bin` only, never from a search in `PATH` (CWE-426) |
| Values from the page become commands | The page sends an address, a number, a folder and a key; Rust checks each and builds a fixed argument list without a shell (CWE-20, CWE-78, CWE-88) |
| The API key leaks | Owner-only file, given to `p2pbench` by path; never returned to the page, in no log, argument or environment variable (CWE-214, CWE-522, CWE-532). It is sent over https only, or to this computer (CWE-319), never along with a redirect, and only to the gateway that it was saved for: another address needs its own key |
| A false gateway | TLS is always checked. A gateway's own CA is trusted for that gateway alone (CWE-295) |
| Secrets of the app's environment reach the programs | They get a short list of variables: the search path, proxy and certificate settings, and the kit's two (CWE-526) |
| The screen freezes | No option for a graphics card exists here, and nothing in the kit is started with one (owner's display rule) |
| The disk fills up | A free-space floor of 20 GB, at least 5 GB; jobs that would go below it are not taken (CWE-400) |
| Programs keep running, models stay behind | One pipe ties them to the app, also after a crash; on Windows a job object ends all of them together (CWE-404, CWE-459) |
| The computer becomes slow | Everything runs at low priority |
| Text from strangers in the log | Masked, cut to 200 lines and shown as text (CWE-79, CWE-400, CWE-532) |

What a provider must trust: the model file is data from a stranger that `nexus-runtime` reads. Only `.safetensors` and `.gguf`
files and small text files are fetched, never code. The runner is not in a sandbox.

These controls follow the named standards. That does not make the app certified for any of them; this needs an assessment.

## 4. How to use it

1. Install an app that carries the kit, or put a kit into the setup folder as `bench-kit`
   ([how to build one](../commands/bench-kit.md)).
2. Open **Network** and find **Benchmark provider**.
3. Enter the gateway's address. With a gateway in this setup it is filled in already. The gateway needs `GATEWAY_BENCH=on` and
   `GATEWAY_BENCH_HF=on` ([benchmark queue](benchmark-queue.md)).
4. Paste an API key of that gateway. For your own gateway press **Make a key on my gateway** instead.
5. Set how much disk space must stay free and, if you like, another folder for the models.
6. Press **Start**. The log says "connected; the gateway has no work for this computer now" or names the job.
7. Press **Stop** when you want it to end. An unfinished job goes to somebody else.

On Linux the app also needs Python 3.11 or newer from the system. The Windows kit has its own.

## 5. Dependencies

No new package in the app. The kit's programs, their versions and the last check for known vulnerabilities are in
[bench-kit](../commands/bench-kit.md#dependencies).

## 6. Limitations and known risks

- **Not yet run in the packaged Windows app.** It is on the list of checks for the owner's PC. Kits exist for x86_64 Linux and
  Windows; on a Mac the card says that the programs are missing.
- **The digests are not a signature.** Whoever can change files in the app's folder or the setup folder can change the list
  too, as they could change the app itself. The installer's signature is what shows where a kit comes from.
- A kit in the setup folder is used before the installer's. After an update of the app, delete or replace your own.
- Only Hugging Face jobs. Jobs for models of the community catalog are declined and go to other providers.
- Only gateways with a normal address. A gateway that can be reached through relays only is refused with a message.
- Scoring your own models ([`p2pbench own`](../commands/p2pbench.md#own-nbs-46)) and jobs without a gateway
  ([`swarm-work`](benchmark-swarm-work.md)) are not in the app yet.
- Python on Linux gets security fixes from the system, the kit's Python on Windows only with a new kit.

## 7. Troubleshooting

| Message | What to do |
|---|---|
| This version of the app comes without the benchmark programs | Use an installer with the kit, or build one |
| … is not the file that belongs to the benchmark programs | The kit is damaged or was changed. Install the app again, or copy the kit again |
| … is not marked as a program (chmod +x) | The kit was copied in a way that lost this mark. Copy it with `cp -a` or unpack it with `tar` |
| nexus-bench could not make the signing keys: … `GLIBC_2.39' not found | The kit was built on a newer Linux than this one. Use a kit from an older system |
| the benchmark programs need Python 3.11 or newer in /usr/bin or /usr/local/bin | Install it with the system's package manager |
| the gateway does not know this API key | Ask its operator for a new key |
| the saved key belongs to another gateway; enter a key of this one | The address was changed. Enter the new gateway's key, or go back to the old address |
| this gateway has no benchmark queue (GATEWAY_BENCH=on) | Its operator has to switch the queue on |
| connected; the gateway has no work for this computer now | Nothing is wrong. Jobs that need more memory or disk than this computer has free are not offered |

## 8. Test evidence

- Core, shell and window tests: [225402Z](../../HistoryTest/runs/2026-12-26_225402Z_desktop_83854f9/RUN.md).

Real run on Linux through the app's own code ([nbs-bench-kit-e2e](../commands/nbs-bench-kit-e2e.md)): [225412Z](../../HistoryTest/runs/2026-12-26_225412Z_bench_83854f9/RUN.md): scored, stopped and killed in mid-job with nothing left, a changed kit refused.
