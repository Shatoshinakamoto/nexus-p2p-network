// execution_plan.hpp -- ExecutionPlan, deterministic canonical bytes, worker-side authorization.
// Purpose: implements ADR-005/006: worker independently validates structure, signer, TTL,
//   signature, model digest allowlist, and its own device assignment before doing anything.
// Trust boundary: plans arrive from the gateway (control plane) and are NOT trusted until
//   authorize_plan() succeeds. Gateway compromise must not grant unrestricted worker privileges.
// Security: CWE-345 (data authenticity), CWE-294 (replay: nonce cache + expiry), CWE-20,
//   ASVS V4 (access control, deny by default), NIST AC-3, SC-13.
#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "bytes.hpp"
#include "result.hpp"
#include "signature.hpp"

namespace p2pgpu {

constexpr uint32_t kMaxLayers = 4096;
constexpr size_t kMaxStages = 64;
constexpr size_t kMaxIdLen = 128;

struct ModelDescriptor {
  std::string name;    // human-readable metadata ONLY (ADR-005)
  std::string digest;  // 64 lowercase hex chars (SHA-256) -- the integrity identifier
  uint32_t layer_count = 0;
};

struct StageAssignment {
  uint16_t index = 0;
  std::string peer_id;
  uint32_t device_index = 0;
  uint32_t layer_begin = 0;  // inclusive
  uint32_t layer_end = 0;    // exclusive
};

struct ExecutionPlan {
  uint64_t plan_id = 0;
  uint64_t session_id = 0;
  ModelDescriptor model;
  std::vector<StageAssignment> stages;
  std::string gateway_id;
  int64_t issued_at_s = 0;   // unix seconds
  int64_t expires_at_s = 0;  // unix seconds
  std::array<uint8_t, 16> nonce{};
  std::vector<uint8_t> signature;  // over canonical_bytes(); excluded from canonical form
};

// Deterministic, length-prefixed serialization of every signed field (no ambiguity, CWE-347).
inline std::vector<uint8_t> canonical_bytes(const ExecutionPlan& p) {
  std::vector<uint8_t> o;
  put_str(o, "P2PGPU-PLAN-V1");  // domain separation tag
  put_u64(o, p.plan_id);
  put_u64(o, p.session_id);
  put_str(o, p.model.name);
  put_str(o, p.model.digest);
  put_u32(o, p.model.layer_count);
  put_str(o, p.gateway_id);
  put_u64(o, static_cast<uint64_t>(p.issued_at_s));
  put_u64(o, static_cast<uint64_t>(p.expires_at_s));
  o.insert(o.end(), p.nonce.begin(), p.nonce.end());
  put_u32(o, static_cast<uint32_t>(p.stages.size()));
  for (const auto& s : p.stages) {
    put_u16(o, s.index);
    put_str(o, s.peer_id);
    put_u32(o, s.device_index);
    put_u32(o, s.layer_begin);
    put_u32(o, s.layer_end);
  }
  return o;
}

inline bool is_hex_digest(const std::string& d) {
  if (d.size() != 64) return false;
  for (char c : d) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}

// Structural validation: stages must tile [0, layer_count) contiguously with no gap/overlap.
inline Status validate_structure(const ExecutionPlan& p) {
  if (p.model.layer_count == 0 || p.model.layer_count > kMaxLayers) return Err(ErrorCode::InvalidPlan, "layer_count");
  if (!is_hex_digest(p.model.digest)) return Err(ErrorCode::InvalidPlan, "digest format");
  if (p.stages.empty() || p.stages.size() > kMaxStages) return Err(ErrorCode::InvalidPlan, "stage count");
  if (p.gateway_id.empty() || p.gateway_id.size() > kMaxIdLen) return Err(ErrorCode::InvalidPlan, "gateway_id");
  if (p.expires_at_s <= p.issued_at_s) return Err(ErrorCode::InvalidPlan, "validity window");
  uint32_t next = 0;
  for (size_t i = 0; i < p.stages.size(); ++i) {
    const auto& s = p.stages[i];
    if (s.index != i) return Err(ErrorCode::InvalidPlan, "stage index");
    if (s.peer_id.empty() || s.peer_id.size() > kMaxIdLen) return Err(ErrorCode::InvalidPlan, "peer_id");
    if (s.layer_begin != next || s.layer_end <= s.layer_begin) return Err(ErrorCode::InvalidPlan, "layer tiling");
    next = s.layer_end;
  }
  if (next != p.model.layer_count) return Err(ErrorCode::InvalidPlan, "layers not fully covered");
  return Ok();
}

struct WorkerPolicy {
  std::string local_peer_id;
  uint32_t local_device_count = 0;
  std::set<std::string> allowed_digests;    // model allowlist by digest, never by name
  std::set<std::string> trusted_gateways;   // gateway ids this worker accepts plans from
  int64_t max_plan_ttl_s = 3600;
  int64_t clock_skew_s = 30;
};

// Bounded replay cache keyed by (gateway, plan_id, nonce). Fails closed when full.
class PlanReplayCache {
 public:
  explicit PlanReplayCache(size_t cap = 4096) : cap_(cap) {}
  Status check_and_insert(const ExecutionPlan& p, int64_t now_s) {
    for (auto it = seen_.begin(); it != seen_.end();) {  // purge expired entries
      if (it->second <= now_s) it = seen_.erase(it); else ++it;
    }
    std::string key = p.gateway_id + "/" + std::to_string(p.plan_id) + "/";
    static const char* hex = "0123456789abcdef";
    for (uint8_t b : p.nonce) { key.push_back(hex[b >> 4]); key.push_back(hex[b & 15]); }
    if (seen_.count(key)) return Err(ErrorCode::PlanReplay);
    if (seen_.size() >= cap_) return Err(ErrorCode::ResourceExhausted, "replay cache full");  // CWE-770
    seen_[key] = p.expires_at_s;
    return Ok();
  }
 private:
  size_t cap_;
  std::map<std::string, int64_t> seen_;
};

// Full worker-side authorization. Returns this worker's stage assignment, or the first failure.
inline Result<StageAssignment> authorize_plan(const ExecutionPlan& plan, const WorkerPolicy& pol,
                                              const SignatureVerifier& verifier,
                                              PlanReplayCache& cache, int64_t now_s) {
  if (auto s = validate_structure(plan); !s.ok()) return s.error();
  // SECURITY: only configured gateways may issue plans (deny by default, NIST AC-3)
  if (!pol.trusted_gateways.count(plan.gateway_id)) return Err(ErrorCode::UntrustedSigner);
  // SECURITY: both timestamps come from the plan (attacker-influenced until the signature below verifies), so the
  // lifetime is computed with overflow detection: a span that does not fit in int64 is far over any TTL cap
  // (CWE-190; found by UBSan, PRC-F-39, signed overflow with an extreme expires_at_s).
  int64_t ttl = 0;
  if (__builtin_sub_overflow(plan.expires_at_s, plan.issued_at_s, &ttl) || ttl > pol.max_plan_ttl_s)
    return Err(ErrorCode::PlanTtlTooLong);
  if (plan.issued_at_s > now_s + pol.clock_skew_s) return Err(ErrorCode::InvalidPlan, "issued in future");
  if (now_s >= plan.expires_at_s) return Err(ErrorCode::PlanExpired);
  // SECURITY: authenticity of every field, incl. stage assignment (tampering, CWE-345)
  if (!verifier.verify(canonical_bytes(plan), plan.signature, plan.gateway_id)) return Err(ErrorCode::BadSignature);
  // SECURITY: models are authorized by cryptographic digest, never by name (ADR-005)
  if (!pol.allowed_digests.count(plan.model.digest)) return Err(ErrorCode::ModelNotAllowed);
  const StageAssignment* mine = nullptr;
  for (const auto& s : plan.stages) if (s.peer_id == pol.local_peer_id) { mine = &s; break; }
  if (!mine) return Err(ErrorCode::NotAssigned);
  if (mine->device_index >= pol.local_device_count) return Err(ErrorCode::DeviceInvalid);
  // Replay check last so rejected plans never consume cache slots.
  if (auto s = cache.check_and_insert(plan, now_s); !s.ok()) return s.error();
  return *mine;
}

}  // namespace p2pgpu
