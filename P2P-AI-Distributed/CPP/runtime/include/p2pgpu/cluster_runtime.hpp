// cluster_runtime.hpp -- runtime glue that puts cluster_planner and prompt_verifier on the real paths
//   (PRC-D-02 plan path, PRC-D-04 message ladder). Before this, only test_runtime called either of them.
// Purpose:
//   (1) build_cluster_execution_plan(): runs plan_clusters(), binds each placed tier to a concrete peer id,
//       validates the result and emits a SIGNED ExecutionPlan in the exact format the stage head and worker
//       already authorize (execution_plan.hpp, authorize_plan). A gateway or a coordinator calls this; the
//       workers still re-validate everything (ADR-006: the plan is advisory until a worker authorizes it).
//   (2) climb_ladder(): drives a prompt up the cluster tiers (1 -> 2 -> 3 -> 4/apex). After EVERY rung the
//       response is checked against the ORIGINAL prompt by PromptVerifier; a drifted response is not passed up.
// Trust boundary: peer bindings and model descriptor come from the gateway/operator; rung responders return
//   untrusted text (another cluster's output); the original prompt is user content (never logged).
// Security controls: CWE-20 (all inputs range- and charset-checked), CWE-345 (the plan is signed over its
//   canonical bytes; signature length checked), CWE-770 (stage, rung, prompt and response size caps),
//   CWE-755 (fail closed: a tier without a bound peer, a duplicate peer, a bad TTL or a drifted first rung is an
//   error, never a default), CWE-532 (prompts and responses never reach logs or error text),
//   NIST SP 800-53 SI-10, AC-3, SC-13. The keyword-overlap verifier is a coarse drift heuristic, NOT proof of
//   correctness: it limits how far a clearly off-topic tier response travels, nothing more.
// Dependencies: cluster_planner, prompt_verifier, execution_plan (C++20 standard library only).
#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cluster_planner.hpp"
#include "execution_plan.hpp"
#include "prompt_verifier.hpp"
#include "result.hpp"

namespace p2pgpu {

// ---- (1) plan path -----------------------------------------------------------------------------------------

// Concrete peer for one tier (plan_clusters only places tiers, "gateway binds concrete peers").
struct ClusterPeerBinding {
  ClusterTier tier = ClusterTier::TIER_1_STANDARD;
  std::string peer_id;        // [A-Za-z0-9._-]{1,128}
  uint32_t device_index = 0;  // device on that peer
};

struct ClusterPlanRequest {
  ClusterPlannerInput input;               // layer_count must equal model.layer_count
  std::vector<ClusterPeerBinding> peers;   // exactly one binding per tier the planner uses, peers distinct
  ModelDescriptor model;                   // digest = SHA-256 identity (ADR-005)
  std::string gateway_id;                  // signer id the workers trust
  uint64_t plan_id = 0;
  uint64_t session_id = 0;                 // must be non-zero
  int64_t now_s = 0;                       // issue time (unix seconds), supplied by the caller (testable clock)
  int64_t ttl_s = 600;                     // 1..3600 (the workers' default maximum is 3600)
  std::array<uint8_t, 16> nonce{};         // fresh random per plan (replay cache key)
};

// Signs canonical_bytes(plan) and returns the 64-byte Ed25519 signature (the private key stays with the caller).
using PlanSigner = std::function<std::vector<uint8_t>(const std::vector<uint8_t>& canonical)>;

// plan_clusters -> bind peers -> validate (validate_cluster_plan + validate_structure) -> sign.
// Errors: InvalidArgument (bad id/ttl/session/binding/signature size), InsufficientCapacity (from the planner),
// InvalidPlan (tiling), ResourceExhausted (more stages than kMaxStages).
// Security: a placed tier with no binding, two stages on one peer, or an unusable TTL is refused; the returned
// plan verifies under authorize_plan() with the signer's public key.
Result<ExecutionPlan> build_cluster_execution_plan(const ClusterPlanRequest& req, const PlanSigner& sign);

// ---- (2) message ladder ------------------------------------------------------------------------------------

constexpr size_t kMaxLadderRungs = 8;
constexpr size_t kMaxLadderPromptBytes = 1u << 20;
constexpr size_t kMaxLadderResponseBytes = 1u << 20;

// One rung: the tier that answers and how. `lower_response` is the last ACCEPTED response from the rung below
// (empty for the first rung). The callback is the transport to that cluster (or a local stand-in in tests).
struct LadderRung {
  ClusterTier tier = ClusterTier::TIER_1_STANDARD;
  std::function<Result<std::string>(const std::string& original_prompt, const std::string& lower_response)> respond;
};

struct LadderPolicy {
  // true (default, fail closed): a response that PromptVerifier calls inconsistent or hallucination-risky is not
  // passed up and climbing stops. false: advisory only, the drift is recorded but every rung still runs.
  bool block_on_drift = true;
};

struct LadderResult {
  std::string response;            // the last accepted response (highest tier that passed, or last tier if advisory)
  ClusterTier answered_by = ClusterTier::TIER_1_STANDARD;
  uint32_t rungs_run = 0;          // rungs whose responders were called
  bool drift_blocked = false;      // climbing stopped because a rung drifted (block_on_drift)
  PromptVerifier::ChainResult chain;  // per-rung verification, in climb order (includes the blocked rung)
};

// Runs the rungs in order, verifying each response against the ORIGINAL prompt before it climbs.
// Preconditions: 1..kMaxLadderRungs rungs with strictly ascending tiers and a callback each; prompt non-empty.
// Errors: InvalidArgument (bad rungs/prompt), PayloadTooLarge (response over cap), the responder's own error
// (fail closed), InvalidTransition ("no verified response") when the FIRST rung already drifted under block_on_drift.
// Security: prompt and responses are never logged or put in error text (CWE-532); sizes are capped (CWE-770).
Result<LadderResult> climb_ladder(const std::string& original_prompt, const std::vector<LadderRung>& rungs,
                                  const LadderPolicy& policy, const PromptVerifier& verifier);

}  // namespace p2pgpu
