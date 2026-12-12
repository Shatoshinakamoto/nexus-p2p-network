// cluster_runtime.cpp -- see cluster_runtime.hpp. Implements the cluster plan path (PRC-D-02) and the
// message ladder with per-rung prompt verification (PRC-D-04).
// Inputs: ClusterPlanRequest / ladder rungs (see header for trust levels). Outputs: signed ExecutionPlan or LadderResult.
// Security: CWE-20, CWE-345, CWE-770, CWE-755, CWE-532; NIST SI-10, AC-3. Dependencies: C++20 standard library.
#include "p2pgpu/cluster_runtime.hpp"

#include <set>

namespace p2pgpu {

namespace {
// SECURITY: same allow-list the stage binaries use for peer ids; no spaces, slashes or control characters
// (CWE-20, CWE-117), so an id can never forge a log line or a "gateway/plan/nonce" ledger key.
bool valid_peer_id(const std::string& id) {
  if (id.empty() || id.size() > kMaxIdLen) return false;
  for (unsigned char c : id) {
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
                    c == '_' || c == '-';
    if (!ok) return false;
  }
  return true;
}
}  // namespace

Result<ExecutionPlan> build_cluster_execution_plan(const ClusterPlanRequest& req, const PlanSigner& sign) {
  if (!sign) return Err(ErrorCode::InvalidArgument, "no plan signer");
  if (req.session_id == 0) return Err(ErrorCode::InvalidArgument, "session id must be non-zero");
  // SECURITY: bounded lifetime so a leaked plan stops being useful (CWE-613); matches WorkerPolicy default max.
  if (req.ttl_s < 1 || req.ttl_s > 3600) return Err(ErrorCode::InvalidArgument, "ttl_s must be 1..3600");
  if (req.now_s <= 0 || req.now_s > INT64_MAX - 3600) return Err(ErrorCode::InvalidArgument, "now_s");
  if (req.model.layer_count != req.input.layer_count)
    return Err(ErrorCode::InvalidArgument, "model layer_count differs from planner input");
  if (!is_hex_digest(req.model.digest)) return Err(ErrorCode::InvalidArgument, "model digest format");
  if (req.gateway_id.empty() || req.gateway_id.size() > kMaxIdLen)
    return Err(ErrorCode::InvalidArgument, "gateway id");

  // SECURITY: validate every binding up front; unknown/duplicate tiers or peers are errors, never ignored.
  std::set<std::string> peers_seen;
  std::set<uint8_t> tiers_seen;
  for (const auto& b : req.peers) {
    if (!valid_peer_id(b.peer_id)) return Err(ErrorCode::InvalidArgument, "peer id");
    if (!peers_seen.insert(b.peer_id).second) return Err(ErrorCode::InvalidArgument, "peer bound twice");
    if (!tiers_seen.insert(static_cast<uint8_t>(b.tier)).second) return Err(ErrorCode::InvalidArgument, "tier bound twice");
  }

  auto placed = plan_clusters(req.input);
  if (!placed.ok()) return placed.error();
  const ClusterPlan& cp = placed.value();
  if (auto s = validate_cluster_plan(cp, req.input.layer_count); !s.ok()) return s.error();
  if (cp.stages.size() > kMaxStages) return Err(ErrorCode::ResourceExhausted, "too many stages");

  ExecutionPlan plan;
  plan.plan_id = req.plan_id;
  plan.session_id = req.session_id;
  plan.model = req.model;
  plan.gateway_id = req.gateway_id;
  plan.issued_at_s = req.now_s;
  plan.expires_at_s = req.now_s + req.ttl_s;
  plan.nonce = req.nonce;
  for (const auto& st : cp.stages) {
    const ClusterPeerBinding* bound = nullptr;
    for (const auto& b : req.peers) if (b.tier == st.tier) { bound = &b; break; }
    // SECURITY: fail closed: a placed tier without a concrete peer is never defaulted (CWE-755).
    if (!bound) return Err(ErrorCode::InvalidArgument, "no peer bound for a tier the planner used");
    StageAssignment a;
    a.index = st.stage_index;
    a.peer_id = bound->peer_id;
    a.device_index = bound->device_index;
    a.layer_begin = st.layer_begin;
    a.layer_end = st.layer_end;
    plan.stages.push_back(std::move(a));
  }
  // Every binding must have been used: an unused one means the caller expected a different placement.
  if (peers_seen.size() != plan.stages.size()) return Err(ErrorCode::InvalidArgument, "binding for a tier that was not placed");
  if (auto s = validate_structure(plan); !s.ok()) return s.error();

  // SECURITY: sign the canonical bytes the workers verify (CWE-345); Ed25519 signatures are exactly 64 bytes.
  plan.signature = sign(canonical_bytes(plan));
  if (plan.signature.size() != 64) return Err(ErrorCode::InvalidArgument, "signer returned a bad signature size");
  return plan;
}

Result<LadderResult> climb_ladder(const std::string& original_prompt, const std::vector<LadderRung>& rungs,
                                  const LadderPolicy& policy, const PromptVerifier& verifier) {
  if (original_prompt.empty() || original_prompt.size() > kMaxLadderPromptBytes)
    return Err(ErrorCode::InvalidArgument, "prompt size");
  if (rungs.empty() || rungs.size() > kMaxLadderRungs) return Err(ErrorCode::InvalidArgument, "rung count");
  // SECURITY: strictly ascending tiers with a transport each, checked before anything is sent (CWE-20).
  for (size_t i = 0; i < rungs.size(); ++i) {
    if (!rungs[i].respond) return Err(ErrorCode::InvalidArgument, "rung without responder");
    if (i > 0 && static_cast<uint8_t>(rungs[i].tier) <= static_cast<uint8_t>(rungs[i - 1].tier))
      return Err(ErrorCode::InvalidArgument, "rungs must climb strictly upward");
  }

  LadderResult out;
  std::string accepted;
  bool have_accepted = false;
  for (const auto& rung : rungs) {
    auto r = rung.respond(original_prompt, accepted);
    if (!r.ok()) return r.error();  // fail closed: a failed tier never yields a partial answer
    ++out.rungs_run;
    if (r.value().size() > kMaxLadderResponseBytes) return Err(ErrorCode::PayloadTooLarge, "ladder response");
    // SECURITY: each response is checked against the ORIGINAL prompt, not against the rung below, so drift cannot
    // compound one tier at a time (the "working the message up the ladder" check).
    auto v = verifier.verify(original_prompt, r.value(), rung.tier);
    const bool drift = !v.consistent || v.hallucination_risk;
    out.chain.per_tier.push_back(v);
    if (drift) out.chain.any_drift = true;
    out.chain.final = v;
    if (drift && policy.block_on_drift) {
      out.drift_blocked = true;
      if (!have_accepted) return Err(ErrorCode::InvalidTransition, "no verified response");
      break;  // the drifted response is NOT passed up and NOT returned
    }
    accepted = std::move(r.value());
    have_accepted = true;
    out.answered_by = rung.tier;
  }
  out.response = std::move(accepted);
  return out;
}

}  // namespace p2pgpu
