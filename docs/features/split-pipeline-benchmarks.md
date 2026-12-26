# Split inference: what quantization, data type, compression, chunk size and the cache cost

Measured 2026-12-26 with [`p2p_stage_bench`](../commands/p2p-stage-bench.md).
[Run with all rows](../../HistoryTest/runs/2026-12-26_135344Z_stage-bench_bec0678/RUN.md).

## 1. Setup

Qwen2.5-0.5B-Instruct (24 layers, hidden size 896), split after layer 12, 128 prompt tokens and 16 new tokens, 4 CPU
threads, head and tail in one process. **The links are emulated**: a wrapper waits for the transfer time and half a round
trip before each send. There is no packet loss and no other traffic. Links: loopback; `lan-1g` 940 Mbit/s and 0.3 ms;
`wifi` 200 Mbit/s and 4 ms; `wan-50m` 50 Mbit/s and 40 ms. The model is small and both stages share one CPU, so read the
rows against each other and not as the speed of a real pair of machines.

## 2. Results

**Activation codec** (q8_0; all codecs gave the same 16 tokens):

| Codec | Bytes sent | Against f32 | Decode ms per token: loopback, LAN, WiFi, WAN |
|---|---|---|---|
| none (f32) | 512,704 | | 27, 36, 31, 69 |
| lz4 | 512,704 | 0 % | 26, 31, 30, 68 |
| zstd | 476,646 | -7 % | 27, 31, 34, 69 |
| adaptive | 512,505 | 0 % | 27, 34, 34, 68 |
| f16 | 256,464 | -50 % | 32, 31, 34, 66 |

Differences of a few milliseconds are noise. One token is only 3.6 KB, so the round trip decides, not the bytes. For the
prompt (459 KB) the halving saves about 37 ms on the WAN link by calculation, which is less than the noise of the
measured prefill (390 to 780 ms).

**Prompt chunk size** (prefill of 128 tokens, ms):

| Tokens per frame | loopback | WAN |
|---|---|---|
| 8 | 758 | 1,726 |
| 32 | 537 | 964 |
| 128 | 517 | 784 |

**Key-value cache** at context 128: 26 ms per token with the cache and 523 ms without (q8_0); 30 and 800 ms (q4_k_m). The
cache of all layers takes 3.7 MB.

**Weight quantization:** 670 MB for q8_0 and 485 MB for q4_k_m. On this CPU q4_k_m was not faster.

## 3. What follows

* Leave the codec on `none` in a local network. Use `f16` on slow links and with large models; it is slightly lossy.
* Compressing activations with lz4 does nothing and zstd gains 7 %. `adaptive` finds that out by itself.
* Send the prompt in large chunks. That is the default.
* The round trip matters most. Put neighbouring stages close to each other, and use as few stages as the model allows.
* Quantize the weights to save memory; the choice does not change the traffic between stages.

## 4. Limits

One small model, one CPU, emulated links, one run per row. Real machines, GPUs and larger models are open checks.
