# `nbs_bench_kit_e2e.sh`: the desktop app's benchmark provider with real programs (NBS-40, NBS-42)

`scripts/real/nbs_bench_kit_e2e.sh` checks [the benchmark provider](../features/benchmark-desktop-kit.md) without a window. It
uses the app's own code through `P2P-AI-Desktop/core/examples/bench_provider.rs`, a real gateway with TLS and its own CA, and a
real model from huggingface.co.

1. Builds a [kit](bench-kit.md) from real programs, with a test pack of 8 GSM8K questions.
2. The app makes itself a key on the gateway, checks the kit, makes its signing keys and starts the provider.
3. A developer asks for a score. The provider fetches the model, runs the questions and sends the result. The record must be
   valid with both signatures, and signed with the key that the app shows. The model must be gone.
4. A second job is stopped while the model server runs. Every program must have ended and no file may be left.
5. The same job again, and this time the app is killed (`SIGKILL`). The same must be true, without anybody's help.
6. The provider starts once more and must get that job again: the gateway did not count it as taken.
7. One byte of the kit is changed. The provider must not start, and the message must name the file.

| Variable | Required | Meaning |
|---|---|---|
| `NBS_ENGINE` | yes | nexus-engine checkout with release builds of `nexus-runtime` and `nexus-bench` |
| `NBS_PACK` | yes | a verified GSM8K pack folder |
| `GATEWAY_BIN` | yes | a built gateway |
| `NBS_HF_REPO`, `NBS_HF_FILE` | no | the model; default `HuggingFaceTB/SmolLM2-135M-Instruct` |
| `NBS_PROVIDER_USER` | only as root | unprivileged user for the app and the provider (`p2pbench` refuses root) |
| `HTTPS_PROXY`, `SSL_CERT_FILE` | no | used for the downloads when they are set |

There are no options. **Privileges:** an ordinary user. **Network:** huggingface.co and its download servers, without a token;
the gateway listens on 127.0.0.1. **Needs:** Go, Cargo, Python 3.11+, OpenSSL, curl, about 1 GB of disk. It takes about
A few minutes after the programs are built.

Everything is in an owner-only temporary folder that is removed at the end, also after a failure. Keys are random and made for
the run; none is printed. The script stops only programs that it started. Exit code 0: pass; otherwise the last line names what
failed.

```bash
NBS_ENGINE=../nexus-engine NBS_PACK=~/bench/packs/gsm8k GATEWAY_BIN=/tmp/gateway bash scripts/real/nbs_bench_kit_e2e.sh
# another model, one file of its repo
NBS_HF_REPO=Qwen/Qwen2.5-0.5B-Instruct-GGUF NBS_HF_FILE=qwen2.5-0.5b-instruct-q2_k.gguf \
  NBS_ENGINE=../nexus-engine NBS_PACK=~/bench/packs/gsm8k GATEWAY_BIN=/tmp/gateway bash scripts/real/nbs_bench_kit_e2e.sh
```

Test evidence: [225412Z](../../HistoryTest/runs/2026-12-26_225412Z_bench_83854f9/RUN.md). The provider needs free disk of its 5 GB floor plus the model ([225414Z](../../HistoryTest/runs/2026-12-26_225414Z_bench_fdd7d95/RUN.md)).
