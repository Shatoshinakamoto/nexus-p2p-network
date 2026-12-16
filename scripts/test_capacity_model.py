"""Unit tests for scripts/capacity_model.py (the brainstorm's arithmetic).

Purpose: pin the formulas the brainstorm cites to hand-checked values, so a change to the script that would quietly
change a number in Brainstormed.md or docs/brainstorm/calculations.md fails here first. Also checks that bad
arguments are refused (CWE-20) and that the generated page is up to date.

Security: offline; no network, no subprocess. Dependencies: Python standard library (unittest).
Run: python3 -I -m unittest discover -s scripts -p test_capacity_model.py   (from the repository root)
"""
import io
import math
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capacity_model as cm  # noqa: E402  (imported after the path is set)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class KVTests(unittest.TestCase):
    def test_llama31_8b_kv_is_128_kib_per_token(self):
        # 2 x 32 layers x 8 KV heads x 128 dims x 2 bytes = 131072 bytes (published Llama 3.1 8B config)
        self.assertEqual(cm.kv_bytes_per_token(cm.ARCHS["llama3.1:8b"]), 131072)

    def test_qwen25_7b_kv_is_56_kib_per_token(self):
        self.assertEqual(cm.kv_bytes_per_token(cm.ARCHS["qwen2.5:7b"]), 57344)

    def test_hybrid_keeps_one_eighth_of_the_kv(self):
        full = cm.kv_bytes_per_token(cm.ARCHS["llama3.1:8b"])
        self.assertEqual(cm.kv_bytes_per_token(cm.ARCHS["hybrid-8b-1:7"]), full / 8)

    def test_gateway_rules_match_core_and_scheduler(self):
        a = cm.ARCHS["llama3.1:8b"]
        self.assertEqual(cm.gateway_vram_estimate(a), 5.8)          # round(8.03*0.6+1, 1)
        self.assertAlmostEqual(cm.gateway_kv_extra_gb(a, 32768), 0.025 * 5.8 * 28.672, places=6)
        self.assertEqual(cm.gateway_kv_extra_gb(a, 4096), 0.0)


class RooflineTests(unittest.TestCase):
    def test_decode_upper_bound_is_bandwidth_over_bytes(self):
        a = cm.ARCHS["qwen2.5:7b"]
        expect = 360e9 / (7.62e9 * 4.85 / 8)
        self.assertAlmostEqual(cm.decode_tps_upper(a, "q4_k_m", 360.0), expect, places=6)

    def test_moe_reads_only_active_experts(self):
        moe, dense = cm.ARCHS["qwen3:30b-a3b"], cm.ARCHS["qwen2.5:32b"]
        self.assertGreater(cm.decode_tps_upper(moe, "q4_k_m", 800) / cm.decode_tps_upper(dense, "q4_k_m", 800), 9)

    def test_batching_raises_aggregate_and_lowers_per_stream(self):
        a = cm.ARCHS["qwen2.5:7b"]
        one = cm.decode_tps_upper(a, "q4_k_m", 360, ctx=4096, batch=1, kv_bits=8.5)
        eight = cm.decode_tps_upper(a, "q4_k_m", 360, ctx=4096, batch=8, kv_bits=8.5)
        self.assertGreater(eight, 6 * one)
        self.assertLess(eight / 8, one)

    def test_compute_ceiling_caps_large_batches(self):
        a = cm.ARCHS["qwen2.5:7b"]
        capped = cm.decode_tps_upper(a, "q4_k_m", 10000, batch=512, tflops=1.0)
        self.assertAlmostEqual(capped, 1e12 / (2 * 7.62e9), places=6)


class FormatTests(unittest.TestCase):
    def test_base3_packing_is_smaller_than_2bit(self):
        self.assertLess(cm.BPW["ternary-base3"], cm.BPW["ternary-2bit"])
        self.assertLessEqual(3 ** 5, 256)  # five trits fit one byte

    def test_q4km_size_matches_ollama_listing(self):
        # Ollama lists qwen2.5:7b at 4.7 GB and llama3.1:70b at about 42.5 GB
        self.assertAlmostEqual(cm.weights_gb(cm.ARCHS["qwen2.5:7b"], "q4_k_m"), 4.7, delta=0.15)
        self.assertAlmostEqual(cm.weights_gb(cm.ARCHS["llama3.1:70b"], "q4_k_m"), 42.5, delta=1.0)


class RecommendTests(unittest.TestCase):
    def test_everything_recommended_fits(self):
        for row in cm.recommend(10.8, 360.0):
            self.assertLessEqual(row[3], 10.8)

    def test_more_memory_never_lowers_the_best_score(self):
        small, big = cm.recommend(8.0, 360.0), cm.recommend(21.6, 360.0)
        self.assertGreaterEqual(big[0][0], small[0][0])

    def test_bad_input_is_refused(self):
        with self.assertRaises(ValueError):
            cm.recommend(-1, 360)
        with self.assertRaises(ValueError):
            cm.recommend(8, float("nan"))


class LadderPipelineVoteTests(unittest.TestCase):
    def test_climb_expected_cost(self):
        c, _, p = cm.ladder([1, 4, 16, 64], [0.45, 0.6, 0.75, 0.9], [1, 2.5, 6, 15], "climb")
        self.assertAlmostEqual(c, 1 + 0.55 * 4 + 0.55 * 0.4 * 16 + 0.55 * 0.4 * 0.25 * 64, places=9)
        self.assertAlmostEqual(p, 1 - 0.55 * 0.4 * 0.25 * 0.1, places=9)

    def test_unknown_strategy_is_refused(self):
        with self.assertRaises(ValueError):
            cm.ladder([1], [0.5], [1], "teleport")

    def test_balanced_split_beats_today_for_throughput(self):
        gb = cm.weights_gb(cm.ARCHS["qwen2.5:32b"], "q4_k_m")
        today = cm.pipeline_split(gb, 64, 800, 256, 46)[3]
        balanced = cm.pipeline_split(gb, 64, 800, 256, 49)[3]
        self.assertGreater(balanced, today * 1.1)

    def test_gpipe_bubble(self):
        self.assertAlmostEqual(cm.gpipe_bubble(2, 1), 0.5)
        self.assertAlmostEqual(cm.gpipe_bubble(4, 12), 3 / 15)

    def test_two_of_three_vote(self):
        self.assertAlmostEqual(cm.k_of_n_error(0.05, 3, 2), 3 * 0.05 ** 2 - 2 * 0.05 ** 3, places=12)


class QueueStrassenGoldenTests(unittest.TestCase):
    def test_erlang_c_single_server_equals_load(self):
        self.assertAlmostEqual(cm.erlang_c(1, 0.5), 0.5, places=12)  # M/M/1: P(wait) = rho

    def test_servers_needed_is_minimal(self):
        c = cm.servers_needed(6.0, 0.05)
        self.assertLessEqual(cm.erlang_c(c, 6.0), 0.05)
        self.assertGreater(cm.erlang_c(c - 1, 6.0), 0.05)

    def test_strassen_counts(self):
        self.assertEqual(cm.strassen_mults(2), 7)
        self.assertEqual(cm.strassen_mults(4), 49)
        self.assertEqual(cm.strassen_mults(128, 64), 7 * 64 ** 3)

    def test_golden_section_probe_count(self):
        n = cm.golden_probes(15, 1)
        self.assertLessEqual(15 * (1 / cm.PHI) ** (n - 1), 1 + 1e-9)
        self.assertGreater(15 * (1 / cm.PHI) ** (n - 2), 1)


class SpeculativeTests(unittest.TestCase):
    def test_expected_tokens(self):
        self.assertAlmostEqual(cm.spec_tokens(0.7, 4), (1 - 0.7 ** 5) / 0.3, places=12)
        self.assertAlmostEqual(cm.spec_tokens(0.0, 4), 1.0)

    def test_draft_cost_reduces_speedup(self):
        self.assertGreater(cm.spec_speedup(0.8, 5, 0.05), cm.spec_speedup(0.8, 5, 0.15))

    def test_alpha_one_is_refused(self):
        with self.assertRaises(ValueError):
            cm.spec_tokens(1.0, 4)


class Pass6Tests(unittest.TestCase):
    """Sections 13-16 (Pass 6): streaming ceiling, KV formats, tensor trains, prefix affinity."""

    def test_stream_ceiling_is_batch_over_rtt(self):
        self.assertAlmostEqual(cm.stream_ceiling(169, 0.1), 80.0)
        self.assertAlmostEqual(cm.stream_ceiling(19, 0.1), 19.0)   # slow decode is not capped
        self.assertAlmostEqual(cm.stream_ceiling(213, 0.05, batch=16), 213.0)

    def test_stream_ceiling_refuses_bad_input(self):
        with self.assertRaises(ValueError):
            cm.stream_ceiling(100, 0.0)
        with self.assertRaises(ValueError):
            cm.stream_ceiling(100, 0.05, batch=0)

    def test_fewer_kv_bits_never_give_fewer_slots(self):
        a = cm.ARCHS["llama3.1:8b"]
        slots = [cm.kv_slots(a, "q4_k_m", 21.6, 32768, bits) for _, bits in cm.KV_FORMATS]
        self.assertEqual(slots, sorted(slots))
        self.assertEqual(slots[0], 3)

    def test_tt_params_hand_checked(self):
        # d = 4096 = 8^4, n*n = 64: 64*chi + 64*chi^2 + 64*chi^2 + 64*chi
        self.assertEqual(cm.tt_params(4096, 4, 64), 64 * 64 + 2 * 64 * 64 * 64 + 64 * 64)
        # a full-rank two-core train (rank capped at n*n) stores twice the dense matrix: no saving without truncation
        self.assertEqual(cm.tt_params(4096, 2, 10 ** 6), 4096 * 4096 * 2)
        with self.assertRaises(ValueError):
            cm.tt_params(4096, 5, 8)

    def test_prefill_is_compute_bound(self):
        a = cm.ARCHS["qwen2.5:7b"]
        self.assertAlmostEqual(cm.prefill_tps(a, "rtx3060-12gb"), 25e12 * 0.4 / (2 * 7.62e9))
        self.assertGreater(cm.prefill_tps(a, "rtx4090-24gb"), cm.prefill_tps(a, "rtx3060-12gb"))


class Pass7Tests(unittest.TestCase):
    """Section 17 (Pass 7): ladder strategies as Markov chains."""

    def test_climb_cost_matches_section_6(self):
        self.assertAlmostEqual(cm.climb_cost((0.45, 0.60, 0.75, 0.90)), 10.24, places=6)
        self.assertAlmostEqual(cm.climb_cost((0.45, 0.60, 0.75, 0.90), start=1), 16.8, places=6)

    def test_overhead_adds_to_every_attempt(self):
        # p = 1 on the first rung: exactly one attempt, so the cost is c_0 + overhead.
        self.assertAlmostEqual(cm.climb_cost((1, 1, 1, 1), overhead=5), 6.0)

    def test_yoyo_never_beats_per_class_best_start(self):
        for v in (0, 8, 32):
            best = cm.best_start_cost(v)
            for rho in (0.0, 0.9, 0.99):
                for down in (1, 3):
                    self.assertGreaterEqual(cm.yoyo_cost(rho, down, overhead=v) + 1e-9, best)

    def test_yoyo_loses_to_climbing_without_overhead(self):
        climb = 0.5 * cm.climb_cost(cm.P_EASY) + 0.5 * cm.climb_cost(cm.P_HARD)
        self.assertGreater(cm.yoyo_cost(0.0, 3), climb)
        self.assertGreater(cm.yoyo_cost(0.99, 3), climb)

    def test_yoyo_wins_over_climbing_with_big_overhead_and_runs(self):
        climb = 0.5 * cm.climb_cost(cm.P_EASY, 0, 32) + 0.5 * cm.climb_cost(cm.P_HARD, 0, 32)
        self.assertLess(cm.yoyo_cost(0.99, 3, overhead=32), climb)

    def test_classifier_endpoints_and_monotone(self):
        for v in (0, 8, 32):
            self.assertAlmostEqual(cm.classifier_start_cost(1.0, v), cm.best_start_cost(v))
            self.assertAlmostEqual(cm.classifier_start_cost(0.5, v), cm.best_start_cost(v, know_class=False))
            costs = [cm.classifier_start_cost(a, v) for a in (1.0, 0.9, 0.8, 0.7, 0.5)]
            for lo, hi in zip(costs, costs[1:]):
                self.assertLessEqual(lo, hi + 1e-9)
        with self.assertRaises(ValueError):
            cm.classifier_start_cost(0.4)

    def test_last_task_class_beats_yoyo_on_runs(self):
        # Knowing the previous task's class is a classifier with accuracy rho + (1 - rho) / 2 (brainstorm 18 section 4).
        for rho in (0.9, 0.99):
            for v in (8, 32):
                best_yoyo = min(cm.yoyo_cost(rho, d, overhead=v) for d in (1, 2, 3, 5))
                self.assertLess(cm.classifier_start_cost(rho + (1 - rho) / 2, v), best_yoyo)

    def test_yoyo_refuses_bad_input(self):
        with self.assertRaises(ValueError):
            cm.yoyo_cost(1.5, 3)
        with self.assertRaises(ValueError):
            cm.yoyo_cost(0.5, 0)


class Pass9Tests(unittest.TestCase):
    def test_amdahl_reproduces_the_tds_measurements(self):
        # Tool call 1.41x and agent step 0.94x measured; the study reports its Amdahl fit within 0.011.
        self.assertAlmostEqual(cm.amdahl(0.31, 0.72, 0.32, 1.75), 1.41, delta=0.011)
        self.assertAlmostEqual(cm.amdahl(3.33, 0.97, 3.71, 1.16), 0.94, delta=0.011)

    def test_draft_without_cache_slows_agent_steps_and_helps_once_cached(self):
        a = cm.ARCHS["qwen2.5:7b"]
        for dev in ("rtx3060-12gb", "rx7900xt-20gb"):
            pr, dr = cm.prefill_tps(a, dev), cm.decode_tps_upper(a, "q4_k_m", cm.DEVICES[dev], ctx=cm.AGENT_PROMPT)
            args = (cm.AGENT_PROMPT, cm.AGENT_ANSWER, pr, dr)
            self.assertGreater(cm.agent_step_s(*args, draft=True), cm.agent_step_s(*args))
            cached = cm.agent_step_s(*args, cached=cm.AGENT_CACHED)
            self.assertLess(cm.agent_step_s(*args, cached=cm.AGENT_CACHED, draft=True), cached)
            self.assertGreater(cm.agent_step_s(*args) / cached, 4)

    def test_kv_breakeven_is_bytes_times_prefill_rate(self):
        a = cm.ARCHS["llama3.1:8b"]
        self.assertEqual(cm.kv_bytes_per_token(a), 131072)   # 2 x 32 x 8 x 128 x 2 bytes
        want = 131072 * cm.prefill_tps(a, "rtx3060-12gb") * 8 / 1e9
        self.assertAlmostEqual(cm.kv_breakeven_gbps(a, "rtx3060-12gb"), want)
        self.assertGreater(want, 0.1)   # far above a 20-100 Mbit/s home uplink

    def test_mamba_state_is_fixed_size(self):
        self.assertEqual(cm.MAMBA_28B_STATE, 64 * (5120 * 16 + 5120 * 3) * 4)

    def test_queueing_formulas(self):
        self.assertAlmostEqual(cm.kingman_wait(0.8, 1, 1, 4), 16.0)     # M/M/1: rho/(1-rho) E[S]
        self.assertEqual(cm.kingman_wait(0.5, 1, 0, 2), 1.0)            # M/D/1 is half of M/M/1
        lam = 0.8 / 4
        ws, wl = cm.cobham_waits(lam, cm.QUEUE_MIX)
        fifo = cm.kingman_wait(0.8, 1, sum(sh * m2 for sh, _, m2 in cm.QUEUE_MIX) / 16 - 1, 4)
        self.assertAlmostEqual(fifo, lam * 97 / (2 * 0.2))              # Pollaczek-Khinchine directly
        self.assertLess(ws, fifo / 3)
        self.assertGreater(wl, fifo)
        # Kleinrock's conservation law: the load-weighted wait is the same for any non-preemptive order.
        self.assertAlmostEqual(0.9 * 1.0 * ws + 0.1 * 31.0 * wl, 4.0 * fifo, places=6)
        with self.assertRaises(ValueError):
            cm.cobham_waits(0.3, cm.QUEUE_MIX)

    def test_sketch_sizes(self):
        m, k = cm.bloom_bits(1000, 0.01)
        self.assertEqual((m, k), (9586, 7))
        self.assertEqual(cm.countmin_dims(0.001, 0.01), (2719, 5))
        self.assertAlmostEqual(cm.hll_error(4096), 0.01625)

    def test_energy_scales_with_batch_and_dwarfs_landauer(self):
        a = cm.ARCHS["qwen2.5:7b"]
        e1, e8 = cm.weight_joules_per_token(a, "q4_k_m"), cm.weight_joules_per_token(a, "q4_k_m", 8)
        self.assertAlmostEqual(e1 / e8, 8)
        self.assertGreater(e1 / (a.active_b * 1e9 * cm.BPW["q4_k_m"] * cm.LANDAUER_J_PER_BIT), 1e9)

    def test_hedge_regret(self):
        self.assertAlmostEqual(cm.hedge_regret(1000, 2), math.sqrt(500 * math.log(2)))
        with self.assertRaises(ValueError):
            cm.hedge_regret(10, 1)


class EtaProbeTests(unittest.TestCase):
    """Section 12 (D6 eta probe, brainstorm 02): eta, prediction error, probe budget guardrails."""

    def test_eta_is_measured_over_roofline(self):
        a = cm.ARCHS["qwen2.5:7b"]
        roof = cm.decode_tps_upper(a, "q4_k_m", 360.0, ctx=2048)
        self.assertAlmostEqual(cm.eta_factor(25.5, roof), 25.5 / roof, places=9)

    def test_eta_refuses_zero_roofline_and_negative_measured(self):
        with self.assertRaises(ValueError):
            cm.eta_factor(10.0, 0.0)
        with self.assertRaises(ValueError):
            cm.eta_factor(-1.0, 100.0)

    def test_eta_error_is_signed_percent(self):
        self.assertAlmostEqual(cm.eta_error_pct(120.0, 100.0), 20.0, places=9)
        self.assertAlmostEqual(cm.eta_error_pct(80.0, 100.0), -20.0, places=9)

    def test_eta_error_refuses_zero_measured(self):
        with self.assertRaises(ValueError):
            cm.eta_error_pct(1.0, 0.0)

    def test_probe_budget_fits_and_over_budget_fails_closed(self):
        # 256 decode at 30 tok/s (~8.5 s) + 2048 prefill at 1000 tok/s (~2 s) is far inside 60 s.
        self.assertTrue(cm.probe_budget_ok(256, 2048, 30.0, 1000.0, 60.0))
        # A 10x slower prefill makes the probe miss the D6 60 s guardrail.
        self.assertFalse(cm.probe_budget_ok(256, 2048, 30.0, 5.0, 60.0))

    def test_probe_budget_fails_closed_without_rates(self):
        self.assertFalse(cm.probe_budget_ok(256, 2048, 0.0, 1000.0))
        self.assertFalse(cm.probe_budget_ok(256, 2048, 30.0, 0.0))

    def test_eta_table_reports_roofline_and_eta(self):
        text = cm.eta_table("qwen2.5:7b", "q4_k_m", 360.0, 2048, 25.5, 1200.0, 30.0, "qwen2.5:14b")
        self.assertIn("| eta = measured / roofline |", text)
        self.assertIn("| measured qwen2.5:14b decode | 30.00 tok/s |", text)
        self.assertIn("| 256-decode + 2k-prefill probe within 60 s | yes |", text)

    def test_eta_table_without_measured_says_not_supplied(self):
        text = cm.eta_table("qwen2.5:7b", "q4_k_m", 360.0, 2048)
        self.assertIn("not supplied", text)
        self.assertNotIn("| eta = measured / roofline |", text)

    def test_eta_cli_accepts_measured_and_refuses_bad_input(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        buf, err = io.StringIO(), io.StringIO()
        # SECURITY: capturing stdout/stderr keeps test output deterministic and avoids leaking
        # operator-supplied sample numbers into logs (CWE-532 hygiene in test harness).
        with redirect_stdout(buf), redirect_stderr(err):
            self.assertEqual(cm.main(["eta", "--measured", "25.5", "--measured-prefill", "1200",
                                     "--measured-other", "30.0"]), 0)
            # An out-of-range measurement is refused by main() with exit 2.
            self.assertEqual(cm.main(["eta", "--measured", "-1"]), 2)
            self.assertEqual(cm.main(["eta", "--measured-prefill", "1e9"]), 2)
        self.assertIn("eta = measured / roofline", buf.getvalue())

    def test_eta_cli_rejects_unknown_model(self):
        # argparse exits with SystemExit(2) for a value not in its choices (does not return 2).
        with self.assertRaises(SystemExit):
            cm.main(["eta", "--model", "not-a-model"])


class CliTests(unittest.TestCase):
    def test_bad_ctx_exits_2(self):
        self.assertEqual(cm.main(["kv", "--ctx", "10"]), 2)

    def test_generated_page_is_current(self):
        page = os.path.join(ROOT, "docs", "brainstorm", "calculations.md")
        with open(page, encoding="utf-8") as f:
            text = cm.report()
            self.assertEqual(f.read(), text if text.endswith("\n") else text + "\n", "run: python3 -I scripts/capacity_model.py report --out "
                             "docs/brainstorm/calculations.md")


if __name__ == "__main__":
    unittest.main()
