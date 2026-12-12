// test_cluster_runtime.cpp -- PRC-D-02 (cluster plan path) and PRC-D-04 (prompt verifier on the ladder).
// Purpose: a plan built from plan_clusters is signed, authorized by the real worker authorize_plan() and tiles the
//   model; bad bindings fail closed. The ladder verifies every rung against the original prompt, blocks drift,
//   rejects mis-ordered tiers and stops on responder errors.
// Trust boundary: none (test-only); keys are generated per run with libsodium, never written to disk.
// Security: CWE-345, CWE-20, CWE-755, CWE-770.
#include <sodium.h>

#include <chrono>
#include <cstdio>

#include "p2pgpu/cluster_runtime.hpp"
#include "p2pgpu/ed25519_verifier.hpp"
#include "p2pgpu/stage_protocol.hpp"

using namespace p2pgpu;

static int g_fail = 0, g_pass = 0;
#define CHECK(c) do { if (c) ++g_pass; else { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

static ClusterCapacity cap(ClusterTier t, uint32_t vram) {
  ClusterCapacity c; c.tier = t; c.min_vram_gb = vram; c.max_vram_gb = vram; c.min_ram_gb = 8; c.max_peers = 2; return c;
}

static ClusterPlanRequest base_request() {
  ClusterPlanRequest r;
  r.input.layer_count = 24;
  r.input.weight_bytes_per_layer = 1ull << 30;
  r.input.kv_bytes_per_layer = 1ull << 28;
  r.input.runtime_overhead_bytes = 1ull << 28;
  r.input.clusters = {cap(ClusterTier::TIER_1_STANDARD, 16), cap(ClusterTier::TIER_2_AGGREGATOR, 48),
                      cap(ClusterTier::TIER_3_APEX_PREP, 80)};
  r.input.enable_apex_synthesis = false;
  r.model = {"test-model", std::string(64, 'b'), 24};
  r.gateway_id = "gateway-1";
  r.plan_id = 7; r.session_id = 99;
  r.now_s = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  r.ttl_s = 600;
  randombytes_buf(r.nonce.data(), r.nonce.size());
  return r;
}

static void test_plan_path() {
  auto gw = NodeIdentity::generate().value();
  Ed25519Verifier ver;
  ver.set_trusted_key("gateway-1", gw.public_key_hex());
  PlanSigner sign = [&](const std::vector<uint8_t>& m) { auto s = gw.sign(m); return std::vector<uint8_t>(s.begin(), s.end()); };

  auto req = base_request();
  // Find out which tiers the planner uses, then bind exactly those.
  auto probe = plan_clusters(req.input);
  CHECK(probe.ok());
  if (!probe.ok()) return;
  for (const auto& st : probe.value().stages)
    req.peers.push_back({st.tier, "peer-t" + std::to_string(static_cast<int>(st.tier)), 0});
  auto p = build_cluster_execution_plan(req, sign);
  CHECK(p.ok());
  if (!p.ok()) { std::printf("  plan error %s %s\n", to_string(p.error().code), p.error().detail.c_str()); return; }
  CHECK(p.value().stages.size() == probe.value().stages.size());
  CHECK(validate_structure(p.value()).ok());  // tiles [0, 24)

  // The real worker-side authorization accepts it for the peer on stage 0, and rejects other keys/models.
  WorkerPolicy pol;
  pol.local_peer_id = p.value().stages[0].peer_id; pol.local_device_count = 1;
  pol.allowed_digests = {req.model.digest}; pol.trusted_gateways = {"gateway-1"};
  PlanReplayCache cache;
  auto mine = authorize_plan(p.value(), pol, ver, cache, req.now_s);
  CHECK(mine.ok());
  if (mine.ok()) CHECK(mine.value().layer_begin == 0);
  PlanReplayCache cache2;
  auto wrong = pol; wrong.allowed_digests = {std::string(64, 'c')};
  CHECK(authorize_plan(p.value(), wrong, ver, cache2, req.now_s).error().code == ErrorCode::ModelNotAllowed);
  // A tampered stage assignment breaks the signature.
  auto tampered = p.value();
  tampered.stages[0].peer_id = "evil";
  PlanReplayCache cache3;
  auto pol_evil = pol; pol_evil.local_peer_id = "evil";
  CHECK(authorize_plan(tampered, pol_evil, ver, cache3, req.now_s).error().code == ErrorCode::BadSignature);

  // Fail-closed cases.
  { auto r = req; r.peers.pop_back(); CHECK(build_cluster_execution_plan(r, sign).error().code == ErrorCode::InvalidArgument); }
  { auto r = req; r.peers[0].peer_id = "bad id/../x"; CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { auto r = req; if (r.peers.size() > 1) { r.peers[1].peer_id = r.peers[0].peer_id; CHECK(!build_cluster_execution_plan(r, sign).ok()); } }
  { auto r = req; r.ttl_s = 0; CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { auto r = req; r.ttl_s = 3601; CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { auto r = req; r.session_id = 0; CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { auto r = req; r.model.layer_count = 23; CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { auto r = req; r.model.digest = "xyz"; CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { auto r = req; r.peers.push_back({ClusterTier::TIER_4_APEX, "peer-extra", 0}); CHECK(!build_cluster_execution_plan(r, sign).ok()); }
  { PlanSigner bad = [](const std::vector<uint8_t>&) { return std::vector<uint8_t>(10, 0); }; CHECK(!build_cluster_execution_plan(req, bad).ok()); }
  { CHECK(!build_cluster_execution_plan(req, PlanSigner{}).ok()); }
  { auto r = req; r.input.weight_bytes_per_layer = 1000ull << 30;  // cannot fit anywhere
    CHECK(build_cluster_execution_plan(r, sign).error().code == ErrorCode::InsufficientCapacity); }
}

static LadderRung rung(ClusterTier t, std::string answer, int* calls = nullptr, std::string* seen_lower = nullptr) {
  return {t, [=](const std::string&, const std::string& lower) -> Result<std::string> {
            if (calls) ++*calls;
            if (seen_lower) *seen_lower = lower;
            return answer;
          }};
}

static void test_ladder() {
  PromptVerifier v;
  const std::string prompt = "Explain distributed GPU pipeline inference across clusters";
  const std::string good1 = "Distributed GPU pipeline inference splits model layers across clusters";
  const std::string good2 = "Pipeline inference across GPU clusters passes activations between distributed stages";
  const std::string off = "Bananas ripen faster next to apples because of ethylene gas";

  // All rungs consistent: climbs to the top; each rung sees the previous accepted answer.
  { int c = 0; std::string lower;
    auto r = climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, good1, &c), rung(ClusterTier::TIER_2_AGGREGATOR, good2, &c, &lower)}, {}, v);
    CHECK(r.ok());
    if (r.ok()) {
      CHECK(r.value().rungs_run == 2 && c == 2);
      CHECK(!r.value().drift_blocked && !r.value().chain.any_drift);
      CHECK(r.value().response == good2 && r.value().answered_by == ClusterTier::TIER_2_AGGREGATOR);
      CHECK(r.value().chain.per_tier.size() == 2);
    }
    CHECK(lower == good1); }
  // Tier 2 drifts: blocked, tier 3 never called, tier 1's verified answer is returned.
  { int c3 = 0;
    auto r = climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, good1), rung(ClusterTier::TIER_2_AGGREGATOR, off),
                                   rung(ClusterTier::TIER_3_APEX_PREP, good2, &c3)}, {}, v);
    CHECK(r.ok());
    if (r.ok()) {
      CHECK(r.value().drift_blocked && r.value().chain.any_drift);
      CHECK(r.value().response == good1 && r.value().answered_by == ClusterTier::TIER_1_STANDARD);
      CHECK(r.value().rungs_run == 2 && c3 == 0);
      CHECK(r.value().chain.per_tier.size() == 2 && !r.value().chain.per_tier[1].consistent);
    } }
  // Advisory mode: drift recorded, all rungs run, final response returned.
  { LadderPolicy pol; pol.block_on_drift = false;
    auto r = climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, good1), rung(ClusterTier::TIER_2_AGGREGATOR, off)}, pol, v);
    CHECK(r.ok() && r.value().chain.any_drift && !r.value().drift_blocked && r.value().response == off && r.value().rungs_run == 2); }
  // First rung drifts under block: nothing verified to return.
  CHECK(climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, off)}, {}, v).error().code == ErrorCode::InvalidTransition);
  // Empty response is inconsistent.
  CHECK(!climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, "")}, {}, v).ok());
  // Input validation: order, duplicates, empty, too many, no responder, empty prompt, oversize response.
  CHECK(!climb_ladder(prompt, {rung(ClusterTier::TIER_2_AGGREGATOR, good1), rung(ClusterTier::TIER_1_STANDARD, good1)}, {}, v).ok());
  CHECK(!climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, good1), rung(ClusterTier::TIER_1_STANDARD, good1)}, {}, v).ok());
  CHECK(!climb_ladder(prompt, {}, {}, v).ok());
  CHECK(!climb_ladder(prompt, std::vector<LadderRung>(kMaxLadderRungs + 1, rung(ClusterTier::TIER_1_STANDARD, good1)), {}, v).ok());
  CHECK(!climb_ladder(prompt, {LadderRung{ClusterTier::TIER_1_STANDARD, nullptr}}, {}, v).ok());
  CHECK(!climb_ladder("", {rung(ClusterTier::TIER_1_STANDARD, good1)}, {}, v).ok());
  CHECK(climb_ladder(prompt, {rung(ClusterTier::TIER_1_STANDARD, std::string(kMaxLadderResponseBytes + 1, 'a'))}, {}, v).error().code == ErrorCode::PayloadTooLarge);
  // A responder error propagates (fail closed), later rungs do not run.
  { int c2 = 0;
    LadderRung failing{ClusterTier::TIER_1_STANDARD, [](const std::string&, const std::string&) -> Result<std::string> { return Err(ErrorCode::LatencyTooHigh, "x"); }};
    auto r = climb_ladder(prompt, {failing, rung(ClusterTier::TIER_2_AGGREGATOR, good1, &c2)}, {}, v);
    CHECK(!r.ok() && r.error().code == ErrorCode::LatencyTooHigh && c2 == 0); }
}

int main() {
  if (sodium_init() < 0) return 2;
  test_plan_path();
  test_ladder();
  std::printf("test_cluster_runtime: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
