#!/usr/bin/env python3
"""Capacity model: the arithmetic behind Brainstormed.md and docs/brainstorm/ (no network, no models).

Purpose: the brainstorm (Brainstormed.md, docs/brainstorm/*.md) makes claims about memory, token rate, batching,
pipeline balance, tier ladders, redundancy and cluster sizes. Every number there comes from this script, so a
reader can re-run it, change an input and see the effect. It is a *model*, not a measurement: CLAUDE.md and
docs/latency-roadmap.md say "measure before optimizing", so each result is an upper bound or an expectation that a
real run (scripts/cpu_bench.py, the auto-benchmark proposed in docs/brainstorm/02-auto-benchmark-and-recommendation.md)
must confirm before code depends on it.

Commands (all print plain text or Markdown; nothing is written unless --out is given):
  kv          KV-cache bytes per token from architecture numbers, versus the gateway's rule of thumb (scheduler.go)
  decode      bandwidth roofline: upper-bound decode tokens/s per device, model and weight format, and batching
  fit         how many copies / slots / models fit in a memory budget for each weight format
  recommend   the universal recommendation score (docs/brainstorm/02) over a catalog for one machine
  ladder      expected cost and latency of tier-ladder routing strategies (docs/brainstorm/08)
  pipeline    assembly-line balance of a 2-stage split (the PC's Qwen2.5-32B 46:18 run) and GPipe bubbles
  vote        error rate of k-of-n redundant execution on untrusted nodes (repetition-code analogy)
  erlang      Erlang-C cluster sizing: nodes needed for a target waiting probability
  strassen    multiplication counts: naive vs Strassen vs AlphaTensor-style, and why decode (GEMV) gains nothing
  golden      benchmark probes needed: grid search vs golden-section (Fibonacci) search
  speculative expected tokens per target pass and speed-up of draft/target speculative decoding, same node vs WAN
  stream      per-job streaming ceiling of the node's event posts: fixed 8-token batches per round trip vs adaptive
  kvfmt       KV-cache size and slots per copy for f16, q8_0, q4_0 and rotated 3.5 / 2.5-bit KV (TurboQuant-style)
  tensor      parameters of a dense matrix vs low-rank vs tensor-train / MPO factorisation (quantum-inspired)
  prefix      prefill seconds a prefix-affinity route saves per agent step (re-reading the shared prompt)
  yoyo        ladder strategies as Markov chains: climb vs yo-yo (AIMD) vs best start, with correlated tasks and per-attempt overhead
  agent       one agent step split into prefill and decode: prefix cache vs speculative decoding (Amdahl), Pass 9
  migrate     link speed at which shipping a KV cache beats recomputing it (prefill/decode disaggregation), SSM state
  queue       waiting time with variable job sizes (Pollaczek-Khinchine / Kingman) and short-job-first lanes (Cobham)
  sketch      memory of Bloom filters, Count-Min sketches and HyperLogLog for gateway-side prefix and load summaries
  energy      joules per token from weight traffic (Horowitz 45 nm figures) vs the Landauer bound, batch 1 vs batched
  hedge       regret of multiplicative-weights (Hedge) engine choice per node: how fast it matches the best engine
  report      all of the above as one Markdown page (docs/brainstorm/calculations.md is generated with it)

Inputs / trust boundaries: command-line numbers only (operator, trusted but validated: every numeric argument is
range-checked, CWE-20, CWE-190 not reachable because Python integers do not overflow and floats are bounded).
Outputs: stdout, or the --out file for `report` (written with a plain open(); the path is the operator's).
Security: read-only computation; no network, no subprocess, no eval, no file reads (NIST SI-10, CM-7; SSDF PW.4
standard library only).
Exit codes: 0 ok, 2 bad arguments.
Run: python3 -I scripts/capacity_model.py report --out docs/brainstorm/calculations.md
"""
from __future__ import annotations

import argparse
import math
import sys
from dataclasses import dataclass

GiB = 1024 ** 3
GB = 1e9


# ---------------------------------------------------------------------------------------------------------------
# Reference data. Architecture numbers are the published config.json values of each model family (checked against
# the model cards; Ollama's /api/show model_info reports the same keys: block_count, attention.head_count_kv,
# attention.key_length). Device numbers are spec-sheet memory bandwidths (approximate, peak, not sustained).
# ---------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Arch:
    name: str
    params_b: float          # total parameters, billions
    active_b: float          # parameters read per token (MoE: active experts only), billions
    layers: int              # transformer blocks
    attn_layers: int         # blocks that keep a KV cache (hybrid Mamba/attention models keep fewer)
    kv_heads: int            # grouped-query KV heads
    head_dim: int
    quality: float           # rough 0..100 capability index for the recommendation demo (NOT a benchmark claim)


ARCHS = {
    "llama3.2:1b": Arch("llama3.2:1b", 1.24, 1.24, 16, 16, 8, 64, 30),
    "llama3.2:3b": Arch("llama3.2:3b", 3.21, 3.21, 28, 28, 8, 128, 42),
    "qwen2.5:7b": Arch("qwen2.5:7b", 7.62, 7.62, 28, 28, 4, 128, 58),
    "llama3.1:8b": Arch("llama3.1:8b", 8.03, 8.03, 32, 32, 8, 128, 55),
    "qwen2.5:14b": Arch("qwen2.5:14b", 14.7, 14.7, 48, 48, 8, 128, 66),
    "qwen3:30b-a3b": Arch("qwen3:30b-a3b", 30.5, 3.3, 48, 48, 4, 128, 70),
    "qwen2.5:32b": Arch("qwen2.5:32b", 32.5, 32.5, 64, 64, 8, 128, 72),
    "llama3.1:70b": Arch("llama3.1:70b", 70.6, 70.6, 80, 80, 8, 128, 76),
    # A hypothetical 8B hybrid with one attention block in eight (Jamba-style 1:7 ratio) to show the KV effect of
    # the ternary + Mamba direction NEXUS takes (crates/nexus-runtime/src/arch.rs supports Jamba-style hybrids).
    "hybrid-8b-1:7": Arch("hybrid-8b-1:7", 8.0, 8.0, 32, 4, 8, 128, 52),
}

# Bits per weight of each weight format, including block scales. GGUF numbers are llama.cpp's own block layouts:
# Q8_0 = 34 bytes / 32 weights = 8.5; Q4_0 = 18/32 = 4.5; Q4_K_M is a mix, about 4.85 on 7B-70B models
# (qwen2.5:7b 4.7 GB and llama3.1:70b 42.5 GB in Ollama match it); TQ2_0 = 2.0625, TQ1_0 = 1.6875 (ternary).
# "ternary-2bit" is NEXUS's 4-weights-per-byte packing (nexus-ternary-kernels) plus one f32 scale per row of 4096;
# "ternary-base3" is 5 trits per byte (3^5 = 243 <= 256), 1.6 bits, the packing proposed in docs/brainstorm/01.
BPW = {
    "f16": 16.0,
    "q8_0": 8.5,
    "q4_k_m": 4.85,
    "q4_0": 4.5,
    "tq2_0": 2.0625,
    "ternary-2bit": 2.0 + 32 / 4096,
    "tq1_0": 1.6875,
    "ternary-base3": 8 / 5 + 32 / 4096,
}

# Peak memory bandwidth, GB/s (spec sheets). The two AMD cards are the maintainer's PC (MASTER-TODO, C++ M1 runs).
DEVICES = {
    "ddr4-3200-2ch": 51.2,
    "ddr5-5600-2ch": 89.6,
    "rx580-8gb": 256.0,
    "rtx3060-12gb": 360.0,
    "rtx4060ti-16gb": 288.0,
    "apple-m2-max": 400.0,
    "rx7900xt-20gb": 800.0,
    "rtx3090-24gb": 936.0,
    "rtx4090-24gb": 1008.0,
}

# Dense FP16 matrix throughput, TFLOPS (spec sheets, conservative: tensor/WMMA rate with FP32 accumulate where the
# vendor lists one; CPUs a rough AVX2/AVX-512 figure). Used only as the compute ceiling of batched decode.
TFLOPS = {
    "ddr4-3200-2ch": 1.0,
    "ddr5-5600-2ch": 1.5,
    "rx580-8gb": 6.2,
    "rtx3060-12gb": 25.0,
    "rtx4060ti-16gb": 22.0,
    "apple-m2-max": 13.6,
    "rx7900xt-20gb": 51.6,
    "rtx3090-24gb": 71.0,
    "rtx4090-24gb": 165.0,
}


def check_range(name: str, value: float, lo: float, hi: float) -> float:
    """Return value when lo <= value <= hi, else raise ValueError (CWE-20: reject, do not clamp silently)."""
    if not (lo <= value <= hi) or math.isnan(value):
        raise ValueError(f"{name} must be between {lo} and {hi}, got {value}")
    return value


# ---------------------------------------------------------------------------------------------------------------
# 1. KV cache
# ---------------------------------------------------------------------------------------------------------------
def kv_bytes_per_token(a: Arch, kv_bits: float = 16.0) -> float:
    """Bytes of K and V written per token: 2 (K and V) x attention layers x KV heads x head dim x bytes/value."""
    return 2 * a.attn_layers * a.kv_heads * a.head_dim * kv_bits / 8


def weights_gb(a: Arch, fmt: str) -> float:
    """Resident weight bytes in GB (1e9) for format fmt."""
    return a.params_b * 1e9 * BPW[fmt] / 8 / GB


def gateway_vram_estimate(a: Arch) -> float:
    """The gateway's ModelVRAMGB rule (core.go): round(params_B * 0.6 + 1, 1)."""
    return round(a.params_b * 0.6 + 1, 1)


def gateway_kv_extra_gb(a: Arch, ctx: int, ratio: float = 0.025, default_ctx: int = 4096) -> float:
    """The gateway's KVExtraGB rule (scheduler.go): ratio x need x (ctx - DefaultCtx) / 1000."""
    if ctx <= default_ctx:
        return 0.0
    return ratio * gateway_vram_estimate(a) * (ctx - default_ctx) / 1000


def kv_table(ctx: int = 32768) -> str:
    rows = ["| Model | KV per token (f16) | KV at %d ctx, f16 | same, q8_0 | gateway rule (extra over 4096) | rule / real |" % ctx,
            "|---|---:|---:|---:|---:|---:|"]
    for a in ARCHS.values():
        per = kv_bytes_per_token(a)
        real = per * ctx / GB
        real_extra = per * (ctx - 4096) / GB
        rule = gateway_kv_extra_gb(a, ctx)
        rows.append(f"| {a.name} | {per / 1024:.0f} KiB | {real:.2f} GB | {real / 2 * 1.0625:.2f} GB | "
                    f"{rule:.2f} GB | {rule / real_extra:.2f}x |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 2. Decode roofline and batching
# ---------------------------------------------------------------------------------------------------------------
def decode_tps_upper(a: Arch, fmt: str, bw_gbs: float, ctx: int = 0, batch: int = 1, kv_bits: float = 16.0,
                     tflops: float = 0.0) -> float:
    """Upper-bound aggregate decode tokens/s when memory bandwidth is the limit.

    One decode step reads every active weight once (shared by the whole batch) plus each sequence's own KV cache.
    tokens/s = batch / ((active_weight_bytes + batch * ctx * kv_bytes_per_token) / bandwidth).
    Real engines reach roughly 50-80 % of this; the auto-benchmark measures the factor (eta) per machine.
    """
    w = a.active_b * 1e9 * BPW[fmt] / 8
    kv = batch * ctx * kv_bytes_per_token(a, kv_bits)
    mem_bound = batch / ((w + kv) / (bw_gbs * GB))
    if tflops > 0:  # compute ceiling: 2 FLOPs per active weight per token
        return min(mem_bound, tflops * 1e12 / (2 * a.active_b * 1e9))
    return mem_bound


def decode_table(models=("llama3.2:3b", "qwen2.5:7b", "qwen3:30b-a3b", "qwen2.5:32b"), fmt="q4_k_m") -> str:
    devs = ["ddr5-5600-2ch", "rtx3060-12gb", "rx7900xt-20gb", "rtx4090-24gb"]
    rows = ["| Model (%s) | " % fmt + " | ".join(devs) + " |", "|---|" + "---:|" * len(devs)]
    for m in models:
        a = ARCHS[m]
        rows.append(f"| {m} | " + " | ".join(f"{decode_tps_upper(a, fmt, DEVICES[d], ctx=2048):.0f}" for d in devs) + " |")
    return "\n".join(rows)


def batching_table(model="qwen2.5:7b", fmt="q4_k_m", dev="rtx3060-12gb", ctx=4096) -> str:
    a, bw = ARCHS[model], DEVICES[dev]
    rows = [f"| Parallel slots on one loaded copy ({model} {fmt}, {dev}, {ctx} ctx each, KV q8_0) | aggregate tok/s | per stream | extra memory (KV) |",
            "|---:|---:|---:|---:|"]
    for b in (1, 2, 4, 8, 16, 32):
        t = decode_tps_upper(a, fmt, bw, ctx=ctx, batch=b, kv_bits=8.5, tflops=TFLOPS[dev])
        mem = b * ctx * kv_bytes_per_token(a, 8.5) / GB
        rows.append(f"| {b} | {t:.0f} | {t / b:.0f} | {mem:.2f} GB |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 3. Fit: how much fits in memory
# ---------------------------------------------------------------------------------------------------------------
def fit_table(budget_gb: float = 24 * 0.9, model="llama3.1:8b", ctx=8192) -> str:
    a = ARCHS[model]
    kv = ctx * kv_bytes_per_token(a, 8.5) / GB
    rows = [f"| Format ({model}) | bits/weight | weights | copies that fit in {budget_gb:.1f} GB (+1 slot of {ctx} ctx q8_0 KV each) | slots on ONE copy |",
            "|---|---:|---:|---:|---:|"]
    for fmt in ("f16", "q8_0", "q4_k_m", "tq2_0", "ternary-2bit", "tq1_0", "ternary-base3"):
        w = weights_gb(a, fmt)
        copies = int(budget_gb // (w + kv)) if w + kv > 0 else 0
        slots = int(max(0.0, budget_gb - w) // kv)
        rows.append(f"| {fmt} | {BPW[fmt]:.3f} | {w:.2f} GB | {copies} | {slots} |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 4. Universal recommendation score
# ---------------------------------------------------------------------------------------------------------------
QUANT_PENALTY = {"f16": 0.0, "q8_0": 0.005, "q4_k_m": 0.03, "q4_0": 0.05, "tq2_0": 0.25, "ternary-2bit": 0.25,
                 "tq1_0": 0.25, "ternary-base3": 0.25}
# Post-training ternarization loses far more than native ternary training (BitNet b1.58 2B4T report): the 0.25
# penalty applies to PTQ'd models; a natively trained ternary model would carry its own measured quality instead.


def recommend(mem_gb: float, bw_gbs: float, ctx: int = 8192, target_tps: float = 15.0, alpha: float = 0.5,
              eta: float = 0.65, slots: int = 1, formats=("q8_0", "q4_k_m", "q4_0")) -> list[tuple]:
    """Score every (model, format) that fits; return rows sorted best first.

    fit:      weights + slots * ctx * KV(q8_0) + 0.5 GB runtime overhead <= mem_gb
    speed:    T = eta * roofline(ctx/2 average fill)          (eta measured by the 20-second probe, docs/brainstorm/02)
    quality:  Q = quality_index * (1 - quant_penalty)
    utility:  U = Q * min(1, T / target_tps) ** alpha           (alpha 0.5: speed matters, with diminishing returns)
    """
    check_range("mem_gb", mem_gb, 0.5, 4096)
    check_range("bw_gbs", bw_gbs, 1, 20000)
    out = []
    for a in ARCHS.values():
        if a.name.startswith("hybrid"):
            continue
        for fmt in formats:
            need = weights_gb(a, fmt) + slots * ctx * kv_bytes_per_token(a, 8.5) / GB + 0.5
            if need > mem_gb:
                continue
            t = eta * decode_tps_upper(a, fmt, bw_gbs, ctx=ctx // 2, batch=1, kv_bits=8.5)
            q = a.quality * (1 - QUANT_PENALTY[fmt])
            u = q * min(1.0, t / target_tps) ** alpha
            out.append((round(u, 1), a.name, fmt, round(need, 1), round(t, 1), round(q, 1)))
    out.sort(key=lambda r: (-r[0], r[1], r[2]))
    return out


def recommend_table(machines=None) -> str:
    machines = machines or [("CPU laptop, 16 GB DDR5 (half usable)", 8.0, 89.6),
                            ("RTX 3060 12 GB", 12 * 0.9, 360.0),
                            ("RX 7900 XT 20 GB", 20 * 0.9, 800.0),
                            ("RTX 4090 24 GB", 24 * 0.9, 1008.0),
                            ("Mac 64 GB unified (M2 Max)", 48.0, 400.0)]
    rows = ["| Machine | usable GB | #1 pick (format) | U | est. tok/s | #2 pick | today's setup.sh profile |",
            "|---|---:|---|---:|---:|---|---|"]
    today = {"CPU laptop, 16 GB DDR5 (half usable)": "cpu: qwen2.5-coder:7b",
             "RTX 3060 12 GB": "gpu-small: qwen2.5-coder:7b", "RX 7900 XT 20 GB": "gpu-large: qwen2.5-coder:7b",
             "RTX 4090 24 GB": "gpu-large: qwen2.5-coder:7b", "Mac 64 GB unified (M2 Max)": "unified-64: qwen3-coder:30b"}
    for label, mem, bw in machines:
        r = recommend(mem, bw)
        a = r[0] if r else ("-", "-", "-", "-", "-", "-")
        b = r[1] if len(r) > 1 else ("-", "-", "-", "-", "-", "-")
        rows.append(f"| {label} | {mem:.1f} | {a[1]} ({a[2]}) | {a[0]} | {a[4]} | {b[1]} ({b[2]}) | {today.get(label, '')} |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 5. Tier ladder
# ---------------------------------------------------------------------------------------------------------------
def ladder(costs, p_solve, lat, strategy: str, start: int = 0) -> tuple[float, float, float]:
    """Expected (cost, latency, success) of one request.

    climb:      try tier start, start+1, ... until solved (verifier says yes) or the top tier fails.
    apex:       go straight to the top tier.
    tiered:     today's ROUTING_MODE=tiered: every lower tier writes notes (cost counted, ~1/8 of an answer),
                then the top tier answers once.
    Independence between tiers is assumed (optimistic for climb; real correlations are measured by the ladder log).
    """
    n = len(costs)
    if strategy == "apex":
        return costs[-1], lat[-1], p_solve[-1]
    if strategy == "tiered":
        c = sum(x / 8 for x in costs[:-1]) + costs[-1]
        return c, sum(x / 4 for x in lat[:-1]) + lat[-1], p_solve[-1]
    if strategy == "climb":
        c = l_ = 0.0
        reach = 1.0
        for i in range(start, n):
            c += reach * costs[i]
            l_ += reach * lat[i]
            reach *= 1 - p_solve[i]
        return c, l_, 1 - reach
    raise ValueError("unknown strategy " + strategy)


def ladder_table() -> str:
    costs = [1, 4, 16, 64]           # relative GPU-seconds of one answer per tier (1B..3B, 7B..14B, 32B, 70B+/apex)
    p = [0.45, 0.60, 0.75, 0.90]     # chance the verifier accepts that tier's answer (illustrative)
    lat = [1.0, 2.5, 6.0, 15.0]      # seconds per answer
    rows = ["| Strategy | expected cost (tier-0 answers) | expected latency (s) | P(solved) |", "|---|---:|---:|---:|"]
    for s, start in (("apex", 0), ("tiered", 0), ("climb", 0), ("climb", 1)):
        c, l_, ps = ladder(costs, p, lat, s, start)
        name = s if s != "climb" else f"climb from tier {start}"
        rows.append(f"| {name} | {c:.2f} | {l_:.2f} | {ps:.3f} |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 6. Assembly line: pipeline balance
# ---------------------------------------------------------------------------------------------------------------
def pipeline_split(model_gb: float, layers: int, bw_a: float, bw_b: float, split_a: int) -> tuple[float, float, float, float]:
    """Per-token times of stage A and B (ms) for a dense model cut at split_a layers, single stream and pipelined."""
    ta = model_gb * split_a / layers / bw_a * 1000
    tb = model_gb * (layers - split_a) / layers / bw_b * 1000
    return ta, tb, 1000 / (ta + tb), 1000 / max(ta, tb)


def pipeline_table() -> str:
    a = ARCHS["qwen2.5:32b"]
    gb = weights_gb(a, "q4_k_m")
    rows = [f"| Split (RX 7900 XT : RX 580), Qwen2.5-32B Q4_K_M {gb:.1f} GB | stage A ms | stage B ms | 1 stream tok/s (upper) | pipelined tok/s, many streams (upper) | GB on A |",
            "|---|---:|---:|---:|---:|---:|"]
    best = min(range(1, a.layers), key=lambda s: max(pipeline_split(gb, a.layers, 800, 256, s)[:2]))
    for s in sorted({46, best, 52, 56}):
        ta, tb, one, many = pipeline_split(gb, a.layers, 800, 256, s)
        tag = " (today)" if s == 46 else (" (balanced)" if s == best else "")
        rows.append(f"| {s}:{a.layers - s}{tag} | {ta:.1f} | {tb:.1f} | {one:.1f} | {many:.1f} | {gb * s / a.layers:.1f} |")
    return "\n".join(rows)


def gpipe_bubble(stages: int, microbatches: int) -> float:
    """Idle fraction of a GPipe-style schedule: (p - 1) / (m + p - 1)."""
    return (stages - 1) / (microbatches + stages - 1)


# ---------------------------------------------------------------------------------------------------------------
# 7. Redundant execution (repetition code)
# ---------------------------------------------------------------------------------------------------------------
def k_of_n_error(p: float, n: int, k: int) -> float:
    """P(at least k of n independent nodes are wrong in the same way) -- upper bound on a wrong majority."""
    check_range("p", p, 0, 1)
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def vote_table() -> str:
    rows = ["| per-node bad-answer rate p | 1 node | 2-of-3 vote | 3-of-5 vote | cost multiplier 3 / 5 |", "|---:|---:|---:|---:|---|"]
    for p in (0.01, 0.05, 0.10):
        rows.append(f"| {p} | {p:.4f} | {k_of_n_error(p, 3, 2):.5f} | {k_of_n_error(p, 5, 3):.6f} | 3x / 5x |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 8. Erlang C cluster sizing
# ---------------------------------------------------------------------------------------------------------------
def erlang_c(servers: int, load: float) -> float:
    """Probability that a request waits (M/M/c), load = arrival rate x mean service time (Erlangs)."""
    if load >= servers:
        return 1.0
    s = sum(load ** i / math.factorial(i) for i in range(servers))
    top = load ** servers / math.factorial(servers) * servers / (servers - load)
    return top / (s + top)


def servers_needed(load: float, max_wait_p: float) -> int:
    c = max(1, math.ceil(load))
    while erlang_c(c, load) > max_wait_p:
        c += 1
    return c


def erlang_table() -> str:
    rows = ["| requests/min | mean answer s | load (Erlangs) | slots for P(wait) <= 20 % | <= 5 % | nodes at 2 slots each (5 %) |", "|---:|---:|---:|---:|---:|---:|"]
    for rpm, svc in ((10, 12), (30, 12), (60, 20), (120, 20)):
        load = rpm / 60 * svc
        n20, n5 = servers_needed(load, 0.2), servers_needed(load, 0.05)
        rows.append(f"| {rpm} | {svc} | {load:.1f} | {n20} | {n5} | {math.ceil(n5 / 2)} |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 9. Strassen / AlphaTensor
# ---------------------------------------------------------------------------------------------------------------
def strassen_mults(n: int, cutoff: int = 1) -> int:
    """Scalar multiplications of Strassen recursion on n x n (n a power of two) down to cutoff, naive below."""
    if n <= cutoff:
        return n ** 3
    return 7 * strassen_mults(n // 2, cutoff)


def strassen_table() -> str:
    rows = ["| n (square GEMM) | naive n^3 | Strassen to 64 then naive | saving | GEMV (decode, n x n times vector) |", "|---:|---:|---:|---:|---|"]
    for n in (256, 1024, 4096):
        naive, s = n ** 3, strassen_mults(n, 64)
        rows.append(f"| {n} | {naive:,} | {s:,} | {1 - s / naive:.1%} | {n * n:,} multiplies; already O(n^2) = reading the matrix once, no saving possible |")
    rows.append("| 4x4 over GF(2) | 64 | 49 (Strassen twice) | AlphaTensor: 47 | finite-field only; not applicable to fp16/int8 inference |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 10. Golden-section (Fibonacci) search for benchmark tuning
# ---------------------------------------------------------------------------------------------------------------
PHI = (1 + 5 ** 0.5) / 2


def golden_probes(span: float, tol: float) -> int:
    """Evaluations golden-section search needs to shrink a unimodal interval from span to tol."""
    if tol >= span:
        return 1
    return math.ceil(math.log(tol / span) / math.log(1 / PHI)) + 1


def golden_table() -> str:
    rows = ["| knob | range | resolution | grid probes | golden-section probes | at ~25 s per probe |", "|---|---|---:|---:|---:|---|"]
    for knob, lo, hi, res in (("num_parallel", 1, 16, 1), ("num_ctx (k tokens)", 2, 128, 2), ("num_batch", 32, 2048, 32), ("split layer", 1, 63, 1)):
        grid = int((hi - lo) / res) + 1
        g = golden_probes(hi - lo, res)
        rows.append(f"| {knob} | {lo}..{hi} | {res} | {grid} | {g} | {grid * 25 / 60:.0f} min vs {g * 25 / 60:.1f} min |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 11. Speculative decoding on one node (draft model beside the target)
# ---------------------------------------------------------------------------------------------------------------
def spec_tokens(alpha: float, k: int) -> float:
    """Expected tokens per target pass with k drafted tokens and per-token acceptance alpha (Leviathan et al. 2023):
    (1 - alpha^(k+1)) / (1 - alpha)."""
    check_range("alpha", alpha, 0, 0.999999)
    return (1 - alpha ** (k + 1)) / (1 - alpha)


def spec_speedup(alpha: float, k: int, c: float) -> float:
    """Speed-up versus plain decoding when one draft step costs c target steps: E / (k*c + 1)."""
    return spec_tokens(alpha, k) / (k * c + 1)


# ---------------------------------------------------------------------------------------------------------------
# 12. D6 eta probe (Auto benchmark): measured / roofline ratio and prediction error
# ---------------------------------------------------------------------------------------------------------------
def eta_factor(measured_tps: float, roofline_tps: float) -> float:
    """Return eta = measured / roofline, the machine's real efficiency factor (brainstorm 02, D6).

    Both inputs are operator-supplied numbers. Ranges are validated so a zero roofline
    cannot divide by zero and a negative measured rate cannot invert the ratio (CWE-20).
    """
    check_range("measured_tps", measured_tps, 0.0, 1e7)
    check_range("roofline_tps", roofline_tps, 1e-9, 1e9)
    return measured_tps / roofline_tps


def eta_error_pct(predicted_tps: float, measured_tps: float) -> float:
    """Signed prediction error in percent: (predicted - measured) / measured * 100.

    Used by the D6 probe acceptance check (brainstorm 02 section 9): predicted vs measured
    decode within +/-20 % for three other models. A zero measured rate is refused (CWE-20).
    """
    check_range("predicted_tps", predicted_tps, 0.0, 1e7)
    check_range("measured_tps", measured_tps, 1e-9, 1e9)
    return (predicted_tps - measured_tps) / measured_tps * 100.0


def probe_budget_ok(decode_tokens: int, prefill_tokens: int, measured_decode_tps: float,
                    measured_prefill_tps: float, budget_s: float = 60.0) -> bool:
    """True when the probe fits within budget_s seconds (D6 guardrail: probe <= 60 s).

    A missing rate (0) fails closed: an unmeasured probe cannot claim to be within
    budget (CWE-20 / fail-closed default).
    """
    check_range("decode_tokens", decode_tokens, 0, 10 ** 9)
    check_range("prefill_tokens", prefill_tokens, 0, 10 ** 9)
    check_range("budget_s", budget_s, 1.0, 3600.0)
    if measured_decode_tps <= 0 or measured_prefill_tps <= 0:
        return False
    t = decode_tokens / measured_decode_tps + prefill_tokens / measured_prefill_tps
    return t <= budget_s


def eta_table(model="qwen2.5:7b", fmt="q4_k_m", bw_gbs=360.0, ctx=2048, measured_decode_tps=0.0,
              measured_prefill_tps=0.0, measured_other_decode_tps=0.0, other_model="qwen2.5:14b") -> str:
    """Report the D6 eta probe: roofline, eta, a second model's prediction and the budget check."""
    a = ARCHS[model]
    roof = decode_tps_upper(a, fmt, bw_gbs, ctx=ctx)
    rows = ["# D6 eta probe", "",
            f"Model {model} {fmt} on {bw_gbs:.1f} GB/s at ctx {ctx}.", "",
            "| quantity | value |", "|---|---:|",
            f"| roofline decode upper bound | {roof:.2f} tok/s |"]
    if measured_decode_tps > 0:
        eta = eta_factor(measured_decode_tps, roof)
        rows.append(f"| measured decode | {measured_decode_tps:.2f} tok/s |")
        rows.append(f"| eta = measured / roofline | {eta:.4f} |")
        if measured_prefill_tps > 0:
            rows.append(f"| measured prefill | {measured_prefill_tps:.2f} tok/s |")
            ok = probe_budget_ok(256, 2048, measured_decode_tps, measured_prefill_tps, 60.0)
            rows.append(f"| 256-decode + 2k-prefill probe within 60 s | {'yes' if ok else 'no'} |")
        b = ARCHS.get(other_model)
        if b is not None:
            roof_b = decode_tps_upper(b, fmt, bw_gbs, ctx=ctx)
            pred_b = eta * roof_b
            rows.append(f"| predicted {other_model} decode (eta x roofline) | {pred_b:.2f} tok/s |")
            if measured_other_decode_tps > 0:
                err = eta_error_pct(pred_b, measured_other_decode_tps)
                rows.append(f"| measured {other_model} decode | {measured_other_decode_tps:.2f} tok/s |")
                rows.append(f"| prediction error | {err:+.1f} % |")
                rows.append(f"| within +/-20 % acceptance | {'yes' if abs(err) <= 20.0 else 'no'} |")
    else:
        rows.append("| measured decode | (not supplied; pass --measured) |")
    rows += ["",
             "Note: eta is a machine/engine factor measured by a short probe (brainstorm 02, D6).",
             "The 20 % acceptance and 60 s budget are D6 guardrails; confirm on real hardware (PRC-G-07)."]
    return "\n".join(rows)


def spec_table() -> str:
    rows = ["| acceptance alpha | k drafted | tokens per target pass | speed-up, draft cost 0.05 | draft cost 0.15 | same, but each target pass crosses a 40 ms WAN hop at 15 ms/token |",
            "|---:|---:|---:|---:|---:|---:|"]
    for alpha, k in ((0.6, 4), (0.7, 4), (0.8, 5), (0.9, 6)):
        e = spec_tokens(alpha, k)
        wan = e * 15 / (k * 15 * 0.05 + 15 + 40)  # tokens per ms with the hop, relative to 1 token per 15 ms
        rows.append(f"| {alpha} | {k} | {e:.2f} | {spec_speedup(alpha, k, 0.05):.2f}x | {spec_speedup(alpha, k, 0.15):.2f}x | {wan:.2f}x |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------------------------------------------

# ---------------------------------------------------------------------------------------------------------------
# 13. Streaming ceiling of the node -> gateway event path (audit finding, docs/brainstorm/09)
# ---------------------------------------------------------------------------------------------------------------
def stream_ceiling(decode_tps: float, rtt_s: float, batch: int = 8) -> float:
    """Per-job tokens/s the gateway can receive when events are posted synchronously, one at a time.

    executor.go flushes at most `batch` tokens per event and node.go postEvent waits for each POST to finish before
    the stream callback reads on, so one batch takes max(batch / decode, rtt): rate = min(decode, batch / rtt).
    """
    check_range("decode_tps", decode_tps, 0.01, 1e6)
    check_range("rtt_s", rtt_s, 1e-5, 10)
    if batch < 1:
        raise ValueError("batch must be at least 1")
    return min(decode_tps, batch / rtt_s)


def stream_table() -> str:
    devs = [("ddr5-5600-2ch", "CPU DDR5"), ("rtx3060-12gb", "RTX 3060"), ("rx7900xt-20gb", "RX 7900 XT"),
            ("rtx4090-24gb", "RTX 4090")]
    a = ARCHS["qwen2.5:7b"]
    dec = [decode_tps_upper(a, "q4_k_m", DEVICES[d], ctx=2048) for d, _ in devs]
    rows = ["| Round trip node -> gateway | " + " | ".join(f"{n} ({t:.0f} tok/s)" for (_, n), t in zip(devs, dec)) +
            " | adaptive batching (any device) |",
            "|---:|" + "---:|" * (len(devs) + 1)]
    for rtt_ms in (1, 20, 50, 100, 150, 250):
        cells = [f"{stream_ceiling(t, rtt_ms / 1000):.0f}" for t in dec]
        rows.append(f"| {rtt_ms} ms | " + " | ".join(cells) + " | full decode rate |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 14. KV-cache formats, including rotation-based ~3.5 / 2.5-bit KV (docs/brainstorm/10)
# ---------------------------------------------------------------------------------------------------------------
KV_FORMATS = (("f16", 16.0), ("q8_0", 8.5), ("q4_0", 4.5), ("rotated 3.5-bit", 3.5), ("rotated 2.5-bit", 2.5))


def kv_slots(a: Arch, weight_fmt: str, budget_gb: float, ctx: int, kv_bits: float) -> int:
    """Context slots of ctx tokens that fit next to one copy of the weights in budget_gb."""
    free = budget_gb - weights_gb(a, weight_fmt)
    per = ctx * kv_bytes_per_token(a, kv_bits) / GB
    return int(max(0.0, free) // per) if per > 0 else 0


def kvfmt_table(model="llama3.1:8b", weight_fmt="q4_k_m", budget_gb=24 * 0.9, ctx=32768) -> str:
    a = ARCHS[model]
    rows = [f"| KV format ({model}, {ctx} ctx) | bits/value | KV per slot | slots of {ctx} on one {weight_fmt} copy in "
            f"{budget_gb:.1f} GB | vs f16 |",
            "|---|---:|---:|---:|---:|"]
    base = kv_slots(a, weight_fmt, budget_gb, ctx, 16.0)
    for name, bits in KV_FORMATS:
        gb = ctx * kv_bytes_per_token(a, bits) / GB
        n = kv_slots(a, weight_fmt, budget_gb, ctx, bits)
        rows.append(f"| {name} | {bits:g} | {gb:.2f} GB | {n} | {n / base:.1f}x |" if base else
                    f"| {name} | {bits:g} | {gb:.2f} GB | {n} | - |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 15. Tensor-train / matrix product operator parameter counts (quantum-inspired compression, docs/brainstorm/10)
# ---------------------------------------------------------------------------------------------------------------
def tt_params(d: int, cores: int, bond: int) -> int:
    """Parameters of a d x d matrix written as a tensor train (MPO) of `cores` cores with bond dimension `bond`.

    The row and column index are each split into `cores` factors of n = d ** (1/cores); core i holds
    r_(i-1) * n * n * r_i numbers with r_0 = r_cores = 1 and every inner rank = bond (ranks are capped by what the
    unfolding allows, min(n^(2i), n^(2(cores-i))), as an exact SVD would).
    """
    if cores < 2:
        raise ValueError("cores must be at least 2")
    n = round(d ** (1 / cores))
    if n ** cores != d:
        raise ValueError("d must be a perfect power of cores")
    ranks = [1] + [min(bond, (n * n) ** i, (n * n) ** (cores - i)) for i in range(1, cores)] + [1]
    return sum(ranks[i] * n * n * ranks[i + 1] for i in range(cores))


def tensor_table(d=4096, cores=4) -> str:
    dense = d * d
    rows = [f"| Bond dimension chi | low-rank (2 x d x chi) | tensor train, {cores} cores | TT vs dense {d}x{d} |",
            "|---:|---:|---:|---:|"]
    for chi in (16, 64, 128, 256, 512):
        lr = 2 * d * chi
        tt = tt_params(d, cores, chi)
        rows.append(f"| {chi} | {lr:,} ({dense / lr:.0f}x smaller) | {tt:,} | {dense / tt:.1f}x smaller |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 16. Prefix-affinity routing: prefill avoided per agent step (docs/brainstorm/09, 10)
# ---------------------------------------------------------------------------------------------------------------
def prefill_tps(a: Arch, dev: str, efficiency: float = 0.4) -> float:
    """Compute-bound prefill tokens/s: 2 FLOPs per active weight per token at `efficiency` of the FP16 peak."""
    check_range("efficiency", efficiency, 0.01, 1.0)
    return TFLOPS[dev] * 1e12 * efficiency / (2 * a.active_b * 1e9)


def prefix_table(model="qwen2.5:7b") -> str:
    a = ARCHS[model]
    devs = ["ddr5-5600-2ch", "rtx3060-12gb", "rx7900xt-20gb", "rtx4090-24gb"]
    rows = [f"| Shared prefix re-read ({model}) | " + " | ".join(f"{d} ({prefill_tps(a, d):.0f} tok/s)" for d in devs) + " |",
            "|---:|" + "---:|" * len(devs)]
    for pre in (2048, 8192, 32768):
        rows.append(f"| {pre} tokens | " + " | ".join(f"{pre / prefill_tps(a, d):.1f} s" for d in devs) + " |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 17. Ladder strategies as Markov chains: climb vs yo-yo vs best start (Pass 7, docs/brainstorm/12)
# ---------------------------------------------------------------------------------------------------------------
LADDER_COSTS = (1, 4, 16, 64)               # same relative costs as section 6 (edge, mid, apex, distributed)
P_EASY = (0.90, 0.95, 0.97, 0.99)           # verifier acceptance per rung on an easy task (illustrative)
P_HARD = (0.05, 0.15, 0.50, 0.90)           # ... on a hard task (illustrative)


def climb_cost(p, start: int = 0, overhead: float = 0.0, costs=LADDER_COSTS) -> float:
    """E[cost] of climbing from `start`: sum_i (c_i + overhead) * prod_{j<i} (1 - p_j)."""
    c, reach = 0.0, 1.0
    for i in range(start, len(costs)):
        c += reach * (costs[i] + overhead)
        reach *= 1 - p[i]
    return c


def yoyo_cost(rho: float, down: int, up: int = 1, overhead: float = 0.0, w_easy: float = 0.5,
              p_easy=P_EASY, p_hard=P_HARD, costs=LADDER_COSTS) -> float:
    """Stationary E[cost per task] of the yo-yo ladder (brainstorm 08 ladder_updown) on a task stream whose difficulty
    is a two-state Markov chain: it stays the same with probability rho, else is redrawn (easy with w_easy).
    Each task climbs from its start rung. `down` first-try successes in a row move the next start one rung down; a
    first-try failure moves it `up` rungs up and resets the streak. Solved exactly by (lazy) power iteration."""
    check_range("rho", rho, 0, 1)
    check_range("down", down, 1, 10)
    n = len(costs)
    states = [(d, r, k) for d in (0, 1) for r in range(n) for k in range(down)]
    ix = {s: i for i, s in enumerate(states)}
    pi = [0.0] * len(states)
    pi[0] = 1.0
    for _ in range(20000):
        q = [0.0] * len(states)
        for (d, r, k), w in zip(states, pi):
            if w == 0:
                continue
            p = (p_easy if d == 0 else p_hard)[r]
            moves = [((max(0, r - 1), 0) if k + 1 >= down else (r, k + 1), p), ((min(n - 1, r + up), 0), 1 - p)]
            for (r2, k2), pw in moves:
                for d2 in (0, 1):
                    pd = rho * (d2 == d) + (1 - rho) * (w_easy if d2 == 0 else 1 - w_easy)
                    q[ix[(d2, r2, k2)]] += w * pw * pd
        diff = sum(abs(a - b) for a, b in zip(q, pi))
        pi = [(a + b) / 2 for a, b in zip(q, pi)]     # lazy chain: same stationary law, no periodicity
        if diff < 1e-12:
            break
    return sum(w * climb_cost(p_easy if d == 0 else p_hard, r, overhead, costs) for (d, r, _), w in zip(states, pi))


def best_start_cost(overhead: float = 0.0, w_easy: float = 0.5, p_easy=P_EASY, p_hard=P_HARD, costs=LADDER_COSTS,
                    know_class: bool = True) -> float:
    """E[cost] with the start rung chosen to minimise expected climbing cost. know_class=True: per task class (easy or
    hard, e.g. from a classifier or the per-class posterior); False: one start rung for the mixed stream."""
    n = len(costs)
    if know_class:
        return (w_easy * min(climb_cost(p_easy, r, overhead, costs) for r in range(n))
                + (1 - w_easy) * min(climb_cost(p_hard, r, overhead, costs) for r in range(n)))
    return min(w_easy * climb_cost(p_easy, r, overhead, costs) + (1 - w_easy) * climb_cost(p_hard, r, overhead, costs)
               for r in range(n))


def classifier_start_cost(accuracy: float, overhead: float = 0.0, p_easy=P_EASY, p_hard=P_HARD,
                          costs=LADDER_COSTS) -> float:
    """E[cost] when an imperfect classifier labels each task easy or hard (50/50 stream, symmetric `accuracy`) and the
    start rung is the best one for the label's posterior mix. accuracy 1 = best start per class; 0.5 = no information
    (equals the best single start)."""
    check_range("accuracy", accuracy, 0.5, 1.0)
    n = len(costs)

    def best(w_e: float) -> float:
        return min(w_e * climb_cost(p_easy, r, overhead, costs) + (1 - w_e) * climb_cost(p_hard, r, overhead, costs)
                   for r in range(n))
    return 0.5 * best(accuracy) + 0.5 * best(1 - accuracy)


def classifier_table() -> str:
    accs = (1.0, 0.9, 0.8, 0.7, 0.5)
    rows = ["| Per-attempt overhead | " + " | ".join(f"accuracy {a:.0%}" for a in accs) + " | best yo-yo (rho 0.99) |",
            "|---:|" + "---:|" * (len(accs) + 1)]
    for v in (0, 8, 32):
        yo = min(yoyo_cost(0.99, d, overhead=v) for d in (1, 2, 3, 5))
        rows.append(f"| {v} | " + " | ".join(f"{classifier_start_cost(a, v):.1f}" for a in accs) + f" | {yo:.1f} |")
    return "\n".join(rows)


def yoyo_table() -> str:
    rows = ["| Per-attempt overhead | climb from edge | best single start | best start per task class | "
            "yo-yo down=1, rho 0 / 0.9 / 0.99 | yo-yo down=3, rho 0 / 0.9 / 0.99 |",
            "|---:|---:|---:|---:|---:|---:|"]
    for v in (0, 8, 32):
        climb = 0.5 * climb_cost(P_EASY, 0, v) + 0.5 * climb_cost(P_HARD, 0, v)
        y1 = " / ".join(f"{yoyo_cost(r, 1, overhead=v):.1f}" for r in (0.0, 0.9, 0.99))
        y3 = " / ".join(f"{yoyo_cost(r, 3, overhead=v):.1f}" for r in (0.0, 0.9, 0.99))
        rows.append(f"| {v} | {climb:.1f} | {best_start_cost(v, know_class=False):.1f} | {best_start_cost(v):.1f} | {y1} | {y3} |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 18. Agent step: prefill vs decode, prefix cache vs speculative decoding (Pass 9, docs/brainstorm/13 §2)
# ---------------------------------------------------------------------------------------------------------------
def amdahl(prefill_s: float, decode_s: float, prefill_spec_s: float, decode_speedup: float) -> float:
    """End-to-end speed-up when only decode gets `decode_speedup` times faster and prefill becomes prefill_spec_s.

    (P + D) / (P' + D / s). Checked against the 29 configurations of the Nov 2026 TDS study (within 0.011).
    """
    check_range("decode_speedup", decode_speedup, 0.05, 100)
    for name, v in (("prefill_s", prefill_s), ("decode_s", decode_s), ("prefill_spec_s", prefill_spec_s)):
        check_range(name, v, 0.0, 1e6)
    return (prefill_s + decode_s) / (prefill_spec_s + decode_s / decode_speedup)


def agent_step_s(prompt: int, answer: int, prefill_rate: float, decode_rate: float, cached: float = 0.0,
                 draft: bool = False, decode_speedup: float = 1.75, draft_prefill: float = 1.12) -> float:
    """Seconds for one agent step: uncached prompt tokens at prefill_rate plus answer tokens at decode_rate.

    cached is the share of prompt tokens served from the KV cache (prefix cache). With draft, prefill costs
    draft_prefill x as much (the draft reads the prompt too) and decode is decode_speedup x faster.
    """
    check_range("cached", cached, 0.0, 1.0)
    check_range("prefill_rate", prefill_rate, 1e-3, 1e7)
    check_range("decode_rate", decode_rate, 1e-3, 1e7)
    p = prompt * (1 - cached) / prefill_rate
    d = answer / decode_rate
    if draft:
        return p * draft_prefill + d / decode_speedup
    return p + d


AGENT_PROMPT, AGENT_ANSWER, AGENT_CACHED = 4085, 48, 0.978   # TDS W5 means: 4,085-token prompt, 48-token answer,
                                                              # 97.8 % of prompt tokens reused after step 1


def agent_table(model="qwen2.5:7b", fmt="q4_k_m") -> str:
    a = ARCHS[model]
    rows = ["| Device (qwen2.5:7b Q4_K_M) | uncached step | prefill share | + draft | prefix cache | cache + draft |"
            " cache gain | draft gain once cached |",
            "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for dev in ("ddr5-5600-2ch", "rtx3060-12gb", "rx7900xt-20gb", "rtx4090-24gb"):
        pr, dr = prefill_tps(a, dev), decode_tps_upper(a, fmt, DEVICES[dev], ctx=AGENT_PROMPT)
        base = agent_step_s(AGENT_PROMPT, AGENT_ANSWER, pr, dr)
        share = (AGENT_PROMPT / pr) / base
        spec = agent_step_s(AGENT_PROMPT, AGENT_ANSWER, pr, dr, draft=True)
        cache = agent_step_s(AGENT_PROMPT, AGENT_ANSWER, pr, dr, cached=AGENT_CACHED)
        both = agent_step_s(AGENT_PROMPT, AGENT_ANSWER, pr, dr, cached=AGENT_CACHED, draft=True)
        rows.append(f"| {dev} | {base:.2f} s | {share:.0%} | {spec:.2f} s ({base / spec:.2f}x) | {cache:.2f} s |"
                    f" {both:.2f} s | {base / cache:.1f}x | {cache / both:.2f}x |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 19. Ship the KV cache or recompute it? Prefill/decode disaggregation over real links (docs/brainstorm/13 §3)
# ---------------------------------------------------------------------------------------------------------------
def kv_breakeven_gbps(a: Arch, dev: str, kv_bits: float = 16.0) -> float:
    """Link speed (Gbit/s) above which sending a prompt's KV cache is faster than recomputing it on `dev`.

    Sending costs kv_bytes_per_token / link per token; recomputing costs 1 / prefill_rate per token, so the
    break-even link is kv_bytes_per_token x prefill_rate (bytes/s), independent of the prompt length.
    """
    return kv_bytes_per_token(a, kv_bits) * prefill_tps(a, dev) * 8 / 1e9


def ssm_state_bytes(layers: int, d_inner: int, d_state: int, d_conv: int, bytes_per: float = 4.0) -> float:
    """Recurrent state of a Mamba model: per layer d_inner x d_state (SSM) + d_inner x (d_conv - 1) (conv), any length."""
    return layers * (d_inner * d_state + d_inner * (d_conv - 1)) * bytes_per


# state-spaces/mamba-2.8b-hf config.json: n_layer 64, hidden 2560, expand 2 (d_inner 5120), state_size 16, conv 4.
MAMBA_28B_STATE = ssm_state_bytes(64, 5120, 16, 4)
LINKS_MBPS = {"home uplink 20 Mbit/s": 20, "fibre 100 Mbit/s": 100, "LAN 1 GbE": 1000, "LAN 10 GbE": 10000}


def migrate_table(prompt: int = 4096) -> str:
    rows = [f"| Model, device | KV per token | prefill rate | break-even link | recompute {prompt} tok | "
            + " | ".join(LINKS_MBPS) + " |",
            "|---|---:|---:|---:|---:|" + "---:|" * len(LINKS_MBPS)]
    for model, dev in (("qwen2.5:7b", "rtx3060-12gb"), ("llama3.1:8b", "rtx3060-12gb"), ("llama3.1:8b", "rtx4090-24gb"),
                       ("qwen2.5:32b", "rx7900xt-20gb"), ("hybrid-8b-1:7", "rtx3060-12gb")):
        a = ARCHS[model]
        kv, pr = kv_bytes_per_token(a), prefill_tps(a, dev)
        send = [f"{prompt * kv * 8 / (mbps * 1e6):.1f} s" for mbps in LINKS_MBPS.values()]
        rows.append(f"| {model}, {dev} | {kv / 1024:.0f} KiB | {pr:.0f} tok/s | {kv_breakeven_gbps(a, dev):.2f} Gbit/s |"
                    f" {prompt / pr:.1f} s | " + " | ".join(send) + " |")
    send = [f"{MAMBA_28B_STATE * 8 / (mbps * 1e6):.1f} s" for mbps in LINKS_MBPS.values()]
    rows.append(f"| mamba-2.8b state (fp32, any length) | {MAMBA_28B_STATE / 2**20:.1f} MiB total | - | - | - | "
                + " | ".join(send) + " |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 20. Queueing with variable job sizes: Pollaczek-Khinchine, Kingman and short-job-first lanes (Cobham)
# ---------------------------------------------------------------------------------------------------------------
def kingman_wait(rho: float, ca2: float, cs2: float, mean_s: float) -> float:
    """Kingman's G/G/1 approximation of the mean queueing delay: rho/(1-rho) x (ca2+cs2)/2 x E[S]. Exact for M/G/1."""
    check_range("rho", rho, 0.0, 0.999)
    return rho / (1 - rho) * (ca2 + cs2) / 2 * mean_s


def cobham_waits(lam: float, classes) -> list:
    """Mean queueing delay per class for an M/G/1 non-preemptive priority queue (class 0 first).

    classes: (share, mean_s, second_moment_s2). W0 = lam E[S^2] / 2; W_k = W0 / ((1 - sigma_{k-1})(1 - sigma_k)).
    """
    w0 = lam * sum(sh * m2 for sh, _, m2 in classes) / 2
    out, sigma = [], 0.0
    for sh, mean, _ in classes:
        prev, sigma = sigma, sigma + lam * sh * mean
        if sigma >= 1:
            raise ValueError("load must stay below 1")
        out.append(w0 / ((1 - prev) * (1 - sigma)))
    return out


QUEUE_MIX = ((0.9, 1.0, 1.0), (0.1, 31.0, 961.0))   # 90 % short answers (1 s), 10 % long (31 s): E[S] = 4 s


def queue_table() -> str:
    rows = ["| load rho | deterministic sizes (cs2 0) | exponential sizes (cs2 1) | mixed 90/10 sizes (cs2 5.06) |",
            "|---:|---:|---:|---:|"]
    es = sum(sh * m for sh, m, _ in QUEUE_MIX)
    cs2 = sum(sh * m2 for sh, _, m2 in QUEUE_MIX) / es ** 2 - 1
    for rho in (0.5, 0.7, 0.8, 0.9):
        rows.append(f"| {rho} | " + " | ".join(f"{kingman_wait(rho, 1.0, c, es):.1f} s" for c in (0.0, 1.0, cs2)) + " |")
    rows += ["", "| load rho | one FIFO lane (everyone) | short lane first: short jobs | long jobs | mean over all jobs |",
             "|---:|---:|---:|---:|---:|"]
    for rho in (0.5, 0.8, 0.9):
        lam = rho / es
        fifo = kingman_wait(rho, 1.0, cs2, es)
        ws, wl = cobham_waits(lam, QUEUE_MIX)
        rows.append(f"| {rho} | {fifo:.1f} s | {ws:.1f} s | {wl:.1f} s | {0.9 * ws + 0.1 * wl:.1f} s |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 21. Sketches: fixed-memory summaries a gateway or node can keep or advertise (docs/brainstorm/13 §6)
# ---------------------------------------------------------------------------------------------------------------
def bloom_bits(n: int, p: float) -> tuple[int, int]:
    """Optimal Bloom filter size m (bits) and hash count k for n items at false-positive rate p."""
    check_range("p", p, 1e-9, 0.5)
    m = math.ceil(-n * math.log(p) / math.log(2) ** 2)
    return m, max(1, round(m / n * math.log(2)))


def countmin_dims(eps: float, delta: float) -> tuple[int, int]:
    """Count-Min width e/eps and depth ln(1/delta): over-count <= eps x total with probability 1 - delta."""
    check_range("eps", eps, 1e-7, 0.5)
    check_range("delta", delta, 1e-9, 0.5)
    return math.ceil(math.e / eps), math.ceil(math.log(1 / delta))


def hll_error(registers: int) -> float:
    """HyperLogLog relative standard error 1.04 / sqrt(m)."""
    return 1.04 / math.sqrt(registers)


def sketch_table() -> str:
    rows = ["| Sketch | Use in P2P-AI | Parameters | Memory |", "|---|---|---|---:|"]
    for n, p in ((256, 0.01), (1024, 0.01), (1024, 0.001)):
        m, k = bloom_bits(n, p)
        rows.append(f"| Bloom filter | node advertises the prefixes in its KV cache | n {n}, false positive {p:.1%}, "
                    f"k {k} | {m / 8 / 1024:.2f} KiB |")
    for eps, delta in ((0.001, 0.01), (0.0001, 0.001)):
        w, d = countmin_dims(eps, delta)
        rows.append(f"| Count-Min | gateway counts hot prefixes / heavy clients | eps {eps}, delta {delta}: {w} x {d} "
                    f"| {w * d * 4 / 1024:.0f} KiB |")
    for b in (10, 12, 14):
        rows.append(f"| HyperLogLog | distinct clients or prompts per model per hour | m 2^{b}, error {hll_error(2 ** b):.2%} "
                    f"| {2 ** b * 6 / 8 / 1024:.2f} KiB |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 22. Energy per token: weight traffic vs the Landauer bound (Horowitz ISSCC 2014, 45 nm figures)
# ---------------------------------------------------------------------------------------------------------------
DRAM_PJ_PER_BIT = 640 / 32      # Horowitz 2014 (45 nm): 32-bit DRAM read 640 pJ; modern GDDR/HBM is several x lower
LANDAUER_J_PER_BIT = 1.380649e-23 * 300 * math.log(2)   # k T ln 2 at 300 K


def weight_joules_per_token(a: Arch, fmt: str, batch: int = 1, pj_per_bit: float = DRAM_PJ_PER_BIT) -> float:
    """Joules spent reading the active weights from DRAM per generated token (shared by the batch)."""
    check_range("batch", batch, 1, 4096)
    return a.active_b * 1e9 * BPW[fmt] * pj_per_bit * 1e-12 / batch


def energy_table(fmt="q4_k_m") -> str:
    rows = ["| Model (Q4_K_M) | weight bits per token | DRAM read energy, batch 1 | batch 8 | batch 32 | Landauer floor "
            "for the same bits |", "|---|---:|---:|---:|---:|---:|"]
    for model in ("llama3.2:3b", "qwen2.5:7b", "qwen3:30b-a3b", "qwen2.5:32b"):
        a = ARCHS[model]
        bits = a.active_b * 1e9 * BPW[fmt]
        rows.append(f"| {model} | {bits:.2e} | {weight_joules_per_token(a, fmt):.2f} J | "
                    f"{weight_joules_per_token(a, fmt, 8):.3f} J | {weight_joules_per_token(a, fmt, 32):.3f} J | "
                    f"{bits * LANDAUER_J_PER_BIT:.1e} J |")
    return "\n".join(rows)


# ---------------------------------------------------------------------------------------------------------------
# 23. Hedge (multiplicative weights): choosing NEXUS or Ollama per node from measured losses
# ---------------------------------------------------------------------------------------------------------------
def hedge_regret(rounds: int, experts: int) -> float:
    """Hedge's worst-case regret bound sqrt(T ln N / 2) for losses in [0, 1] with eta = sqrt(8 ln N / T)."""
    check_range("rounds", rounds, 1, 1e12)
    check_range("experts", experts, 2, 1e6)
    return math.sqrt(rounds * math.log(experts) / 2)


def hedge_table() -> str:
    rows = ["| jobs seen T | 2 engines (NEXUS, Ollama): regret bound | per job | 4 options (engine x draft on/off) | per job |",
            "|---:|---:|---:|---:|---:|"]
    for t in (100, 1000, 10000, 100000):
        r2, r4 = hedge_regret(t, 2), hedge_regret(t, 4)
        rows.append(f"| {t:,} | {r2:.1f} | {r2 / t:.2%} | {r4:.1f} | {r4 / t:.2%} |")
    return "\n".join(rows)


def report() -> str:
    parts = [
        "# Capacity calculations for the P2P-AI brainstorm",
        "",
        "<!-- Generated by `python3 -I scripts/capacity_model.py report --out docs/brainstorm/calculations.md`.",
        "     Do not edit by hand: change the script and run it again. Purpose: the numbers Brainstormed.md cites.",
        "     Trust boundaries: none (offline arithmetic). -->",
        "",
        "Every table here is **arithmetic from published architecture numbers and spec-sheet bandwidths**, not a",
        "measurement. Treat each figure as an upper bound or an expectation for the auto-benchmark to confirm",
        "(docs/brainstorm/02-auto-benchmark-and-recommendation.md). Script: [`scripts/capacity_model.py`](../../scripts/capacity_model.py),",
        "command page [`docs/commands/capacity-model.md`](../commands/capacity-model.md).",
        "",
        "## 1. KV cache per token versus the gateway's rule of thumb",
        "",
        "Gateway rule (`scheduler.go` `KVExtraGB`): `0.025 x ModelVRAMGB x (ctx - 4096) / 1000`. Real KV:",
        "`2 x attention_layers x kv_heads x head_dim x bytes`. The ratio column shows how far the rule is off per model;",
        "a value above 1 wastes memory (fewer slots), below 1 risks running out.",
        "",
        kv_table(),
        "",
        "## 2. Decode roofline (upper bound tok/s, 2k context, batch 1)",
        "",
        "`tok/s <= bandwidth / (active weight bytes + KV bytes read)`. MoE reads only active experts, which is why",
        "qwen3:30b-a3b decodes like a 3B model while needing the memory of a 30B one.",
        "",
        decode_table(),
        "",
        "## 3. Parallel prompts on ONE loaded copy (continuous batching)",
        "",
        "Weights are read once per step for the whole batch, so aggregate throughput grows almost linearly until the",
        "KV reads or compute catch up (compute ceiling: 2 FLOPs per active weight per token at the spec-sheet FP16",
        "rate). This is \"parallel prompting without loading the model twice\"; `setup.sh` profiles fix it at 2 today.",
        "",
        batching_table(),
        "",
        "## 4. What fits: weight formats",
        "",
        fit_table(),
        "",
        "## 5. Universal recommendation (score U, see docs/brainstorm/02)",
        "",
        "`U = Q x min(1, T / 15 tok/s)^0.5`, fit-checked with one 8k slot of q8_0 KV and 0.5 GB overhead, eta = 0.65.",
        "Quality indices are placeholders for the demo; the real table comes from the parity/eval runs.",
        "",
        recommend_table(),
        "",
        "## 6. Tier-ladder routing (illustrative probabilities)",
        "",
        ladder_table(),
        "",
        "## 7. Assembly-line balance of the PC's 2-GPU split",
        "",
        "A single stream visits both stages in turn (time adds up); many streams in flight run at the pace of the",
        "slowest stage (takt time). Balancing for throughput is Ford's line balancing; memory on A must still fit",
        "(20 GB minus KV and overhead).",
        "",
        pipeline_table(),
        "",
        "GPipe bubble `(p-1)/(m+p-1)`: 2 stages with 1 microbatch idle %.0f %%, 4 microbatches %.0f %%, 8 microbatches %.0f %%."
        % (gpipe_bubble(2, 1) * 100, gpipe_bubble(2, 4) * 100, gpipe_bubble(2, 8) * 100),
        "",
        "## 8. Redundant execution on untrusted nodes (repetition code)",
        "",
        vote_table(),
        "",
        "## 9. Cluster sizing (Erlang C, M/M/c)",
        "",
        erlang_table(),
        "",
        "## 10. Strassen and AlphaTensor versus LLM decode",
        "",
        strassen_table(),
        "",
        "## 11. Benchmark probes: grid versus golden-section search",
        "",
        golden_table(),
        "",
        "## 12. Speculative decoding: same node versus across the WAN",
        "",
        "Drafting on a small co-resident model pays off; putting the draft and the target on different volunteers",
        "adds a network round trip to every verify step and loses most of the gain (CLAUDE.md: no WAN tensor",
        "parallelism claims without measurement; this table is why the brainstorm keeps speculation inside one node).",
        "",
        spec_table(),
        "",
        "## 13. Streaming ceiling of the node's event posts (audit finding)",
        "",
        "`executor.go` sends at most 8 tokens per `token` event and `node.go` `postEvent` waits for each HTTPS POST",
        "before the stream callback continues, so a job can stream at most `min(decode, 8 / round trip)` tok/s to the",
        "gateway. Adaptive batching (send everything pending while one post is in flight) removes the cap. Decode",
        "rates are qwen2.5:7b Q4_K_M upper bounds from section 2.",
        "",
        stream_table(),
        "",
        "## 14. KV-cache formats, including rotation-based ~3.5 / 2.5-bit KV",
        "",
        "f16, q8_0 and q4_0 are what Ollama's `OLLAMA_KV_CACHE_TYPE` offers. The rotated rows model a TurboQuant-style",
        "cache (random rotation, per-coordinate scalar quantizer, 1-bit residual sketch; Zandieh et al., arXiv",
        "2504.19874), which reports quality neutrality at 3.5 bits per channel; it is not in Ollama.",
        "",
        kvfmt_table(),
        "",
        "## 15. Tensor-train (MPO) factorisation versus a dense 4096 x 4096 matrix",
        "",
        "Counts only. How much quality survives depends on how fast the singular values fall and needs a healing",
        "fine-tune (CompactifAI, arXiv 2401.14109, reports 70 % fewer parameters on LlaMA-2 7B with a 2-3 % accuracy",
        "drop). Not every layer tolerates it; the converter must measure per layer.",
        "",
        tensor_table(),
        "",
        "## 16. Prefix-affinity routing: prefill a node avoids by keeping a conversation's prefix",
        "",
        "Compute-bound prefill at 40 % of the FP16 peak. An agent loop resends its whole history every step; when the",
        "next step lands on a node that already holds the prefix in its KV cache, these seconds are skipped.",
        "",
        prefix_table(),
        "",
        "## 17. Ladder strategies as Markov chains: climb, yo-yo and best start",
        "",
        "Half the tasks are easy (acceptance 0.90 / 0.95 / 0.97 / 0.99 from edge to distributed), half hard",
        "(0.05 / 0.15 / 0.50 / 0.90); costs 1 / 4 / 16 / 64 as in section 6. rho is the chance the next task has the same",
        "difficulty (runs of similar tasks). The overhead is a fixed cost every attempt pays on top of the answer:",
        "re-reading a long prompt (section 16) or running the tests. Exact stationary values, no simulation.",
        "",
        yoyo_table(),
        "",
        "Reading: with little overhead, climbing from the cheapest rung wins and the yo-yo's hysteresis (down only after",
        "`down` straight successes) traps it on expensive rungs. The yo-yo beats climbing only when each attempt carries a",
        "large overhead and tasks come in runs (rho near 1); choosing the start rung per task class beats both.",
        "",
        "**How good must the task classifier be?** Same stream; each task is labelled easy or hard with the given",
        "accuracy, and the start rung is the best one for the label's posterior mix. 50 % accuracy is no information (the",
        "best single start). The last column is the best yo-yo setting (down 1, 2, 3 or 5) on long runs of similar tasks.",
        "",
        classifier_table(),
        "",
        "## 18. One agent step: prefix cache versus speculative decoding (Amdahl)",
        "",
        "An agent step re-sends its whole context and gets a short answer (TDS, Nov 2026, BFCL replay: 4,085 prompt",
        "tokens, 48 answer tokens; 97.8 % of the prompt reused from the KV cache after the first step). Speculation",
        "speeds only decode (here 1.75x, prefill 1.12x longer because the draft reads the prompt too), so the end-to-end",
        "gain is `(P + D) / (P' + D / s)`. Prefill at 40 % of FP16 peak (section 16), decode at the bandwidth bound",
        "(section 2). The study's own check: tool call `amdahl(0.31, 0.72, 0.32, 1.75)` = "
        f"{amdahl(0.31, 0.72, 0.32, 1.75):.2f} (measured 1.41); agent step `amdahl(3.33, 0.97, 3.71, 1.16)` = "
        f"{amdahl(3.33, 0.97, 3.71, 1.16):.2f} (measured 0.94).",
        "",
        agent_table(),
        "",
        "Reading: without a prefix cache a draft model makes agent steps slower on every device; the cache is the",
        "5-22x lever, and only once it is in place does a draft add a further 1.2-1.6x. Prefix affinity (D34) comes first.",
        "",
        "## 19. Ship the KV cache or recompute it? (prefill/decode disaggregation)",
        "",
        "DistServe and Splitwise split prefill and decode onto different GPUs and move the KV cache over NVLink or",
        "InfiniBand. Between volunteers the KV must cross a real link. Sending wins only when the link is faster than",
        "`kv_bytes_per_token x prefill_rate`, a bound that does not depend on the prompt length. Seconds to send a",
        "4096-token KV cache per link, against recomputing it:",
        "",
        migrate_table(),
        "",
        "Reading: for full-attention models on home links (20-100 Mbit/s) recomputing is 3-200x faster than shipping",
        "KV, so prefill/decode disaggregation is a LAN feature (one owner's machines, gateway-local clusters). Only a",
        "hybrid with few attention layers gets near break-even on fibre. A recurrent (Mamba-style) model's state has a",
        "fixed size, so moving a long session between nodes costs the same at 1k or 1M tokens.",
        "",
        "## 20. Waiting time with variable job sizes: one FIFO versus a short-job lane",
        "",
        "Mean queueing delay of one node slot with Poisson arrivals and E[S] = 4 s (Pollaczek-Khinchine, which Kingman's",
        "formula reproduces for M/G/1). Answer length varies far more than prompt length, so cs2 is large. Second table:",
        "the same 90 % short (1 s) / 10 % long (31 s) mix with the short lane served first (Cobham's M/G/1 priority",
        "formula, non-preemptive). The gateway can predict the lane from `num_predict`, prompt tokens and the task class.",
        "",
        queue_table(),
        "",
        "## 21. Sketches: fixed-memory summaries for prefix affinity and load",
        "",
        sketch_table(),
        "",
        "## 22. Energy per token: moving weights versus the Landauer bound",
        "",
        "Horowitz (ISSCC 2014, 45 nm): 32-bit integer add 0.1 pJ, FP32 multiply 3.7 pJ, 32-bit DRAM read 640 pJ",
        "(20 pJ/bit). Modern GDDR/HBM is several times cheaper per bit, but the ratio holds: reading the weights",
        "dominates decode energy, and batching divides it by the batch size exactly as it divides bandwidth. Landauer's",
        "`k T ln 2` (2.87e-21 J at 300 K) per erased bit is the thermodynamic floor for the same bits.",
        "",
        energy_table(),
        "",
        "## 23. Hedge: learning the better engine per node",
        "",
        "Multiplicative weights over N options with losses in [0, 1] (for example normalised seconds per token)",
        "guarantees regret at most `sqrt(T ln N / 2)` against the best fixed option in hindsight, with no model of the",
        "node. Per-job regret falls as 1/sqrt(T):",
        "",
        hedge_table(),
        "",
    ]
    return "\n".join(parts)


COMMANDS = {
    "kv": lambda a: kv_table(a.ctx),
    "decode": lambda a: decode_table(fmt=a.fmt) + "\n\n" + batching_table(fmt=a.fmt),
    "fit": lambda a: fit_table(a.budget, ctx=a.ctx),
    "recommend": lambda a: "\n".join(str(r) for r in recommend(a.mem, a.bw, ctx=a.ctx)[:10]),
    "ladder": lambda a: ladder_table(),
    "pipeline": lambda a: pipeline_table(),
    "vote": lambda a: vote_table(),
    "erlang": lambda a: erlang_table(),
    "strassen": lambda a: strassen_table(),
    "golden": lambda a: golden_table(),
    "speculative": lambda a: spec_table(),
    "stream": lambda a: stream_table(),
    "kvfmt": lambda a: kvfmt_table(budget_gb=a.budget, ctx=a.ctx),
    "tensor": lambda a: tensor_table(),
    "prefix": lambda a: prefix_table(),
    "yoyo": lambda a: yoyo_table() + "\n\n" + classifier_table(),
    "agent": lambda a: agent_table(),
    "migrate": lambda a: migrate_table(),
    "queue": lambda a: queue_table(),
    "sketch": lambda a: sketch_table(),
    "energy": lambda a: energy_table(),
    "hedge": lambda a: hedge_table(),
    "eta": lambda a: eta_table(a.model, a.fmt, a.bw, a.ctx, a.measured, a.measured_prefill,
                               a.measured_other, a.other_model),
    "report": lambda a: report(),
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=sorted(COMMANDS))
    ap.add_argument("--ctx", type=int, default=32768, help="context tokens (512..1048576)")
    ap.add_argument("--fmt", default="q4_k_m", choices=sorted(BPW))
    ap.add_argument("--budget", type=float, default=21.6, help="memory budget GB for fit (0.5..4096)")
    ap.add_argument("--mem", type=float, default=10.8, help="usable memory GB for recommend (0.5..4096)")
    ap.add_argument("--bw", type=float, default=360.0, help="memory bandwidth GB/s for recommend (1..20000)")
    ap.add_argument("--model", default="qwen2.5:7b", choices=sorted(ARCHS), help="model for the eta probe")
    ap.add_argument("--measured", type=float, default=0.0, help="measured decode tok/s for the eta probe (0 = not supplied)")
    ap.add_argument("--measured-prefill", type=float, default=0.0, dest="measured_prefill",
                    help="measured prefill tok/s for the eta probe budget check")
    ap.add_argument("--measured-other", type=float, default=0.0, dest="measured_other",
                    help="measured decode tok/s for --other-model (to compute prediction error)")
    ap.add_argument("--other-model", default="qwen2.5:14b", dest="other_model", choices=sorted(ARCHS),
                    help="second model to predict from eta")
    ap.add_argument("--out", help="write the output to this file instead of stdout")
    try:
        a = ap.parse_args(argv)
        check_range("ctx", a.ctx, 512, 1 << 20)
        check_range("budget", a.budget, 0.5, 4096)
        # SECURITY (CWE-20): validate every operator-supplied measurement.
        for name, val, lo in (("measured", a.measured, 0.0), ("measured-prefill", a.measured_prefill, 0.0),
                              ("measured-other", a.measured_other, 0.0)):
            check_range(name, val, lo, 1e7)
        text = COMMANDS[a.command](a)
    except ValueError as e:
        print(f"capacity_model: {e}", file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text if text.endswith("\n") else text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
