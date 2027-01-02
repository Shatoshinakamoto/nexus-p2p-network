// protocol_contracts.hpp -- standalone C++20 wire/schema contracts for:
//   1. Version-range negotiation (anti-downgrade, strict disjoint rejection)
//   2. PeerIdentity + HELLO/CHALLENGE envelope validation (nonce freshness,
//      TTL/skew, domain-separated SHA-256 digest tag)
//   3. Token-streaming event schema & worker resource-policy schema (bounded
//      fields, finite floating-point checks, FLM-05 1 GiB RAM floor)
//   4. Control-channel gateway framing contract (length-prefixed header codec,
//      bounded frame cap, per-stream strict sequence monotonicity)
//
// Capability contract:
//   - needs: C++20 standard library + p2pgpu/bytes.hpp + p2pgpu/result.hpp
//            (zero external libraries: no OpenSSL, libsodium, Protobuf, gRPC).
//   - fails: explicit Result<T>/Status with ErrorCode (fail-closed, no throws).
//   - provide: ProtocolVersionRange, negotiate_protocol_version, PeerIdentity,
//              validate_peer_identity, HandshakeEnvelope, NonceFreshnessCache,
//              compute_handshake_digest_tag, validate_handshake_envelope,
//              TokenStreamEvent, validate_token_stream_event,
//              WorkerResourcePolicySchema, validate_worker_resource_policy,
//              GatewayControlFrameHeader, encode_gateway_control_header,
//              decode_gateway_control_header, encode_gateway_control_frame,
//              decode_gateway_control_frame, GatewayStreamSequenceTracker.
//
// Security notes:
//   - CWE-757: anti-downgrade floor enforced in version negotiation.
//   - CWE-294: nonce freshness cache & strict per-stream sequence monotonicity.
//   - CWE-347: domain-separated canonical framing & SHA-256 digest tags.
//     NOTE: the digest tag checks envelope integrity & domain binding only;
//     peer authentication in live links MUST use Ed25519 signatures + mTLS 1.3.
//   - CWE-20/CWE-130/CWE-190/CWE-770: bounds checked before allocation;
//     overflow-safe timestamp math; finite floats; bounded caches/maps.
//   - FLM-05 / CCR-1: worker resource policy enforces >= 1 GiB RAM floor and
//     >= 1 reserved foreground CPU core.
//   - Separate from control_plane.hpp (libsodium-backed) and framing.hpp
//     (data-plane "P2PG" magic); zero symbol collisions if included together.
#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <vector>

#include "bytes.hpp"
#include "result.hpp"

namespace p2pgpu {

// -----------------------------------------------------------------------------
// Minimal self-contained FIPS 180-4 SHA-256 (zero external dependencies)
// -----------------------------------------------------------------------------
namespace contract_detail {

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

inline std::array<uint8_t, 32> sha256_bytes(const uint8_t* data, size_t len) {
  static constexpr std::array<uint32_t, 64> k = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
      0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
      0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
      0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
      0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
      0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
      0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

  std::array<uint32_t, 8> h = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

  std::vector<uint8_t> msg;
  if (data != nullptr && len > 0) msg.assign(data, data + len);
  const uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ull;
  msg.push_back(0x80u);
  while ((msg.size() % 64u) != 56u) msg.push_back(0x00u);
  put_u64(msg, bit_len);

  std::array<uint32_t, 64> w{};
  for (size_t off = 0; off < msg.size(); off += 64u) {
    const uint8_t* blk = msg.data() + off;
    for (size_t i = 0; i < 16u; ++i) w[i] = get_u32(blk + i * 4u);
    for (size_t i = 16u; i < 64u; ++i) {
      const uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
      const uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
      w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (size_t i = 0; i < 64u; ++i) {
      const uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
      const uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = S0 + maj;
      hh = g; g = f; f = e; e = d + temp1;
      d = c; c = b; b = a; a = temp1 + temp2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }

  std::array<uint8_t, 32> out{};
  for (size_t i = 0; i < 8u; ++i) {
    out[i * 4u + 0u] = static_cast<uint8_t>(h[i] >> 24u);
    out[i * 4u + 1u] = static_cast<uint8_t>(h[i] >> 16u);
    out[i * 4u + 2u] = static_cast<uint8_t>(h[i] >> 8u);
    out[i * 4u + 3u] = static_cast<uint8_t>(h[i]);
  }
  return out;
}

inline bool ct_equal_32(const std::array<uint8_t, 32>& a, const std::array<uint8_t, 32>& b) {
  uint8_t diff = 0;
  for (size_t i = 0; i < 32u; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  return diff == 0;
}

inline bool all_zero_32(const std::array<uint8_t, 32>& a) {
  uint8_t acc = 0;
  for (uint8_t b : a) acc |= b;
  return acc == 0;
}

inline bool valid_ident_str(const std::string& s, size_t max_len, bool allow_colon = false) {
  if (s.empty() || s.size() > max_len) return false;
  for (unsigned char c : s) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
                    (allow_colon && c == ':');
    if (!ok) return false;
  }
  return true;
}

inline bool valid_stream_text(const std::string& s, size_t max_len) {
  if (s.size() > max_len) return false;
  for (unsigned char c : s) {
    if (c == 0x7fu) return false;
    if (c < 0x20u && c != '\t' && c != '\n' && c != '\r') return false;
  }
  return true;
}

inline void put_i64_be(std::vector<uint8_t>& o, int64_t v) {
  put_u64(o, static_cast<uint64_t>(v));
}

}  // namespace contract_detail

// -----------------------------------------------------------------------------
// 1. Version-range negotiation (anti-downgrade, disjoint rejection; CWE-757)
// -----------------------------------------------------------------------------
constexpr uint16_t kContractMinProtocolVersion = 1;
constexpr uint16_t kContractMaxProtocolVersion = 1000;

struct ProtocolVersionRange {
  uint16_t min_version = 1;
  uint16_t max_version = 1;
};

struct NegotiatedProtocolVersion {
  uint16_t selected = 0;
  uint16_t effective_floor = 0;
  uint16_t effective_ceiling = 0;
};

inline Status validate_version_range(ProtocolVersionRange r) {
  if (r.min_version < kContractMinProtocolVersion || r.max_version > kContractMaxProtocolVersion)
    return Err(ErrorCode::InvalidArgument, "version outside allowed bounds");
  if (r.min_version > r.max_version)
    return Err(ErrorCode::InvalidArgument, "inverted version range");
  return Ok();
}

// Selects the highest protocol version present in both ranges and >= required_floor.
// Refuses downgrade below either peer's minimum or required_floor (CWE-757), and
// returns UnsupportedVersion on disjoint ranges.
inline Result<NegotiatedProtocolVersion> negotiate_protocol_version(
    ProtocolVersionRange local,
    ProtocolVersionRange peer,
    uint16_t required_floor = kContractMinProtocolVersion) {
  if (auto s = validate_version_range(local); !s.ok()) return s.error();
  if (auto s = validate_version_range(peer); !s.ok()) return s.error();
  if (required_floor < kContractMinProtocolVersion || required_floor > kContractMaxProtocolVersion)
    return Err(ErrorCode::InvalidArgument, "required floor outside allowed bounds");

  const uint16_t floor = std::max(std::max(local.min_version, peer.min_version), required_floor);
  const uint16_t ceiling = std::min(local.max_version, peer.max_version);
  if (ceiling < floor) {
    if (local.max_version < peer.min_version || peer.max_version < local.min_version)
      return Err(ErrorCode::UnsupportedVersion, "disjoint protocol version ranges");
    return Err(ErrorCode::UnsupportedVersion, "protocol version below anti-downgrade floor");
  }
  return NegotiatedProtocolVersion{ceiling, floor, ceiling};
}

// -----------------------------------------------------------------------------
// 2. PeerIdentity + HELLO/CHALLENGE envelope validator (CWE-294 / CWE-347)
// -----------------------------------------------------------------------------
constexpr size_t kContractPeerIdMaxBytes = 64;
constexpr size_t kContractTrustDomainMaxBytes = 128;
constexpr size_t kContractSpiffeUriMaxBytes = 256;
constexpr int64_t kDefaultHandshakeMaxTtlS = 120;
constexpr int64_t kMaxHandshakeTtlS = 600;
constexpr int64_t kDefaultHandshakeMaxSkewS = 30;
constexpr int64_t kMaxHandshakeSkewS = 120;

// Allowed PeerIdentity capability flags (closed bitmask).
constexpr uint64_t kPeerCapData = 1ull << 0;
constexpr uint64_t kPeerCapControl = 1ull << 1;
constexpr uint64_t kPeerCapStream = 1ull << 2;
constexpr uint64_t kPeerCapCompression = 1ull << 3;
constexpr uint64_t kPeerCapKnownMask =
    kPeerCapData | kPeerCapControl | kPeerCapStream | kPeerCapCompression;

struct PeerIdentity {
  std::string peer_id;
  std::string spiffe_uri;  // expected: "spiffe://<trust_domain>/peer/<peer_id>"
  std::array<uint8_t, 32> public_key{};
  uint64_t capabilities_mask = kPeerCapData | kPeerCapControl;
};

inline Status validate_peer_identity(const PeerIdentity& id,
                                     const std::string& expected_trust_domain = {}) {
  if (!contract_detail::valid_ident_str(id.peer_id, kContractPeerIdMaxBytes, true))
    return Err(ErrorCode::InvalidArgument, "invalid peer_id");
  if (contract_detail::all_zero_32(id.public_key))
    return Err(ErrorCode::InvalidArgument, "empty peer public key");
  if ((id.capabilities_mask & ~kPeerCapKnownMask) != 0)
    return Err(ErrorCode::InvalidArgument, "unknown peer capability bit");
  if (!expected_trust_domain.empty()) {
    if (!contract_detail::valid_ident_str(expected_trust_domain, kContractTrustDomainMaxBytes, false))
      return Err(ErrorCode::InvalidArgument, "invalid trust domain");
    const std::string expected_uri = "spiffe://" + expected_trust_domain + "/peer/" + id.peer_id;
    if (id.spiffe_uri.size() > kContractSpiffeUriMaxBytes || id.spiffe_uri != expected_uri)
      return Err(ErrorCode::UntrustedSigner, "spiffe uri mismatch");
  } else if (!id.spiffe_uri.empty()) {
    if (id.spiffe_uri.size() > kContractSpiffeUriMaxBytes)
      return Err(ErrorCode::InvalidArgument, "spiffe uri too long");
    const std::string prefix = "spiffe://";
    const std::string suffix = "/peer/" + id.peer_id;
    if (id.spiffe_uri.rfind(prefix, 0) != 0)
      return Err(ErrorCode::InvalidArgument, "spiffe uri missing scheme");
    const size_t pos = id.spiffe_uri.find(suffix, prefix.size());
    if (pos == std::string::npos || pos + suffix.size() != id.spiffe_uri.size())
      return Err(ErrorCode::InvalidArgument, "spiffe uri peer mismatch");
    const std::string domain = id.spiffe_uri.substr(prefix.size(), pos - prefix.size());
    if (!contract_detail::valid_ident_str(domain, kContractTrustDomainMaxBytes, false))
      return Err(ErrorCode::InvalidArgument, "invalid spiffe trust domain");
  }
  return Ok();
}

enum class HandshakeMsgKind : uint8_t { Hello = 1, Challenge = 2 };

struct HelloChallengeConfig {
  int64_t max_ttl_s = kDefaultHandshakeMaxTtlS;
  int64_t max_clock_skew_s = kDefaultHandshakeMaxSkewS;
  uint16_t required_min_version = kContractMinProtocolVersion;
};

struct HandshakeEnvelope {
  HandshakeMsgKind kind = HandshakeMsgKind::Hello;
  PeerIdentity sender;
  ProtocolVersionRange versions;
  std::array<uint8_t, 32> client_nonce{};
  std::array<uint8_t, 32> server_nonce{};
  uint16_t selected_version = 0;  // 0 for Hello; negotiated version for Challenge
  int64_t issued_at_s = 0;
  int64_t expires_at_s = 0;
  std::array<uint8_t, 32> digest_tag{};  // domain-separated SHA-256 over canonical fields
};

inline std::vector<uint8_t> canonical_handshake_bytes(const HandshakeEnvelope& env) {
  std::vector<uint8_t> o;
  o.reserve(256);
  // Separate domain tags prevent cross-message confusion (CWE-347).
  const std::string tag = (env.kind == HandshakeMsgKind::Hello)
                              ? std::string("P2PGPU-ENV-") + "HELLO-V1"
                              : std::string("P2PGPU-ENV-") + "CHALLENGE-V1";
  o.insert(o.end(), tag.begin(), tag.end());
  put_u8(o, 0u);
  put_u8(o, static_cast<uint8_t>(env.kind));
  put_str(o, env.sender.peer_id);
  put_str(o, env.sender.spiffe_uri);
  o.insert(o.end(), env.sender.public_key.begin(), env.sender.public_key.end());
  put_u64(o, env.sender.capabilities_mask);
  put_u16(o, env.versions.min_version);
  put_u16(o, env.versions.max_version);
  o.insert(o.end(), env.client_nonce.begin(), env.client_nonce.end());
  o.insert(o.end(), env.server_nonce.begin(), env.server_nonce.end());
  put_u16(o, env.selected_version);
  contract_detail::put_i64_be(o, env.issued_at_s);
  contract_detail::put_i64_be(o, env.expires_at_s);
  return o;
}

inline std::array<uint8_t, 32> compute_handshake_digest_tag(const HandshakeEnvelope& env) {
  const auto bytes = canonical_handshake_bytes(env);
  return contract_detail::sha256_bytes(bytes.data(), bytes.size());
}

// Bounded nonce freshness cache (fail-closed when full of unexpired nonces).
class NonceFreshnessCache {
 public:
  static constexpr size_t kDefaultMaxEntries = 4096;
  explicit NonceFreshnessCache(size_t max_entries = kDefaultMaxEntries) : max_entries_(max_entries) {}

  Status check_and_record(HandshakeMsgKind kind,
                          const std::string& peer_id,
                          const std::array<uint8_t, 32>& nonce,
                          int64_t now_s,
                          int64_t expires_at_s) {
    if (max_entries_ == 0) return Err(ErrorCode::ResourceExhausted, "nonce cache disabled");
    // Drop expired entries before enforcing capacity (CWE-770).
    for (auto it = entries_.begin(); it != entries_.end();) {
      if (it->second < now_s) it = entries_.erase(it);
      else ++it;
    }
    const CacheKey key{static_cast<uint8_t>(kind), peer_id, nonce};
    if (entries_.find(key) != entries_.end())
      return Err(ErrorCode::PlanReplay, "duplicate handshake nonce");
    if (entries_.size() >= max_entries_)
      return Err(ErrorCode::ResourceExhausted, "nonce cache full");
    entries_.emplace(key, expires_at_s);
    return Ok();
  }

  size_t size() const { return entries_.size(); }

 private:
  struct CacheKey {
    uint8_t kind = 0;
    std::string peer_id;
    std::array<uint8_t, 32> nonce{};
    bool operator<(const CacheKey& o) const {
      if (kind != o.kind) return kind < o.kind;
      if (peer_id != o.peer_id) return peer_id < o.peer_id;
      return nonce < o.nonce;
    }
  };
  size_t max_entries_;
  std::map<CacheKey, int64_t> entries_;
};

inline Status validate_handshake_envelope(const HandshakeEnvelope& env,
                                          int64_t now_s,
                                          const HandshakeEnvelope* prior_hello = nullptr,
                                          NonceFreshnessCache* nonce_cache = nullptr,
                                          const HelloChallengeConfig& cfg = {},
                                          const std::string& expected_trust_domain = {}) {
  if (cfg.max_ttl_s <= 0 || cfg.max_ttl_s > kMaxHandshakeTtlS)
    return Err(ErrorCode::InvalidArgument, "invalid handshake max_ttl_s");
  if (cfg.max_clock_skew_s < 0 || cfg.max_clock_skew_s > kMaxHandshakeSkewS)
    return Err(ErrorCode::InvalidArgument, "invalid handshake max_clock_skew_s");
  if (cfg.required_min_version < kContractMinProtocolVersion ||
      cfg.required_min_version > kContractMaxProtocolVersion)
    return Err(ErrorCode::InvalidArgument, "invalid handshake required_min_version");

  if (env.kind != HandshakeMsgKind::Hello && env.kind != HandshakeMsgKind::Challenge)
    return Err(ErrorCode::UnknownMessageType, "unknown handshake message kind");

  if (auto s = validate_peer_identity(env.sender, expected_trust_domain); !s.ok()) return s;
  if (auto s = validate_version_range(env.versions); !s.ok()) return s;

  if (contract_detail::all_zero_32(env.client_nonce))
    return Err(ErrorCode::InvalidArgument, "client nonce must be non-zero");

  if (env.kind == HandshakeMsgKind::Hello) {
    if (!contract_detail::all_zero_32(env.server_nonce))
      return Err(ErrorCode::InvalidArgument, "hello must not carry server nonce");
    if (env.selected_version != 0)
      return Err(ErrorCode::InvalidArgument, "hello must not set selected_version");
    if (prior_hello != nullptr)
      return Err(ErrorCode::InvalidArgument, "hello cannot reference prior hello");
  } else {
    if (contract_detail::all_zero_32(env.server_nonce))
      return Err(ErrorCode::InvalidArgument, "challenge server nonce must be non-zero");
    if (contract_detail::ct_equal_32(env.client_nonce, env.server_nonce))
      return Err(ErrorCode::InvalidArgument, "server nonce must differ from client nonce");
    if (env.selected_version < env.versions.min_version ||
        env.selected_version > env.versions.max_version ||
        env.selected_version < cfg.required_min_version)
      return Err(ErrorCode::UnsupportedVersion, "challenge selected_version invalid or downgraded");
    if (prior_hello != nullptr) {
      if (prior_hello->kind != HandshakeMsgKind::Hello)
        return Err(ErrorCode::InvalidArgument, "prior envelope must be Hello");
      if (!contract_detail::ct_equal_32(prior_hello->client_nonce, env.client_nonce))
        return Err(ErrorCode::BadSignature, "challenge client nonce mismatch");
      const auto neg = negotiate_protocol_version(env.versions, prior_hello->versions, cfg.required_min_version);
      if (!neg.ok()) return neg.error();
      if (env.selected_version != neg.value().selected)
        return Err(ErrorCode::UnsupportedVersion, "challenge version does not match negotiation");
    }
  }

  // Overflow-safe TTL and clock-skew validation (CWE-190).
  if (env.issued_at_s <= 0 || env.expires_at_s <= env.issued_at_s)
    return Err(ErrorCode::InvalidPlan, "invalid handshake timestamps");
  if (env.issued_at_s > std::numeric_limits<int64_t>::max() - cfg.max_ttl_s ||
      env.expires_at_s - env.issued_at_s > cfg.max_ttl_s)
    return Err(ErrorCode::PlanTtlTooLong, "handshake ttl exceeds limit");
  if (now_s > std::numeric_limits<int64_t>::max() - cfg.max_clock_skew_s)
    return Err(ErrorCode::Overflow, "now_s overflow");
  if (env.issued_at_s > now_s + cfg.max_clock_skew_s)
    return Err(ErrorCode::InvalidPlan, "handshake issued in the future");
  if (env.expires_at_s < std::numeric_limits<int64_t>::min() + cfg.max_clock_skew_s ||
      now_s > env.expires_at_s + cfg.max_clock_skew_s)
    return Err(ErrorCode::PlanExpired, "handshake expired");

  // Verify domain-separated digest tag BEFORE recording nonce (prevents cache poisoning).
  const auto expected_tag = compute_handshake_digest_tag(env);
  if (!contract_detail::ct_equal_32(expected_tag, env.digest_tag))
    return Err(ErrorCode::BadSignature, "handshake digest tag mismatch");

  if (nonce_cache != nullptr) {
    const auto& fresh_nonce = (env.kind == HandshakeMsgKind::Hello)
                                  ? env.client_nonce
                                  : env.server_nonce;
    if (auto s = nonce_cache->check_and_record(
            env.kind, env.sender.peer_id, fresh_nonce, now_s, env.expires_at_s);
        !s.ok()) {
      return s;
    }
  }
  return Ok();
}

// -----------------------------------------------------------------------------
// 3. Token-streaming event schema & worker resource-policy schema (FLM-05)
// -----------------------------------------------------------------------------
constexpr uint32_t kMaxStreamTextBytes = 256;
constexpr uint64_t kMaxStreamSessionBytes = 1024ull * 1024ull;  // 1 MiB per request
constexpr uint32_t kMaxStreamTokensPerRequest = 4096;

enum class TokenStreamEventKind : uint8_t {
  Start = 1,
  Token = 2,
  Done = 3,
  Cancelled = 4,
  Error = 5
};

struct TokenStreamEvent {
  uint64_t session_id = 0;
  uint64_t sequence = 0;
  TokenStreamEventKind kind = TokenStreamEventKind::Token;
  int32_t token_id = -1;
  std::string text;
  bool has_logprob = false;
  double logprob = 0.0;
  double elapsed_ms = 0.0;
  ErrorCode error_code = ErrorCode::InvalidArgument;
  std::string finish_reason;
};

inline bool valid_finish_reason(const std::string& reason) {
  return reason == "eos" || reason == "length" || reason == "cancelled" || reason == "error";
}

inline Status validate_token_stream_event(const TokenStreamEvent& ev,
                                          uint64_t* expected_seq = nullptr,
                                          uint64_t* cumulative_bytes = nullptr) {
  if (ev.session_id == 0) return Err(ErrorCode::InvalidArgument, "stream session_id must be non-zero");
  if (!std::isfinite(ev.elapsed_ms) || ev.elapsed_ms < 0.0)
    return Err(ErrorCode::InvalidArgument, "stream elapsed_ms must be finite and >= 0");
  if (ev.has_logprob && (!std::isfinite(ev.logprob) || ev.logprob > 0.0))
    return Err(ErrorCode::InvalidArgument, "stream logprob must be finite and <= 0");
  if (!contract_detail::valid_stream_text(ev.text, kMaxStreamTextBytes))
    return Err(ErrorCode::PayloadTooLarge, "stream text invalid or exceeds 256 bytes");

  switch (ev.kind) {
    case TokenStreamEventKind::Start:
      if (ev.token_id != -1 || ev.has_logprob || !ev.text.empty() || !ev.finish_reason.empty())
        return Err(ErrorCode::InvalidArgument, "start event carries unexpected fields");
      break;
    case TokenStreamEventKind::Token:
      if (ev.token_id < 0)
        return Err(ErrorCode::InvalidArgument, "token event requires non-negative token_id");
      if (!ev.finish_reason.empty())
        return Err(ErrorCode::InvalidArgument, "token event must not set finish_reason");
      break;
    case TokenStreamEventKind::Done:
      if (ev.token_id != -1 || ev.has_logprob || !ev.text.empty())
        return Err(ErrorCode::InvalidArgument, "done event carries unexpected fields");
      if (ev.finish_reason != "eos" && ev.finish_reason != "length")
        return Err(ErrorCode::InvalidArgument, "invalid done finish_reason");
      break;
    case TokenStreamEventKind::Cancelled:
      if (ev.token_id != -1 || ev.has_logprob || !ev.text.empty())
        return Err(ErrorCode::InvalidArgument, "cancelled event carries unexpected fields");
      if (ev.finish_reason != "cancelled")
        return Err(ErrorCode::InvalidArgument, "cancelled event requires finish_reason=cancelled");
      break;
    case TokenStreamEventKind::Error:
      if (ev.token_id != -1 || ev.has_logprob || !ev.text.empty())
        return Err(ErrorCode::InvalidArgument, "error event carries unexpected fields");
      if (!valid_finish_reason(ev.finish_reason) || ev.finish_reason != "error")
        return Err(ErrorCode::InvalidArgument, "error event requires finish_reason=error");
      break;
    default:
      return Err(ErrorCode::UnknownMessageType, "unknown token stream event kind");
  }

  if (expected_seq != nullptr) {
    if (ev.sequence < *expected_seq) return Err(ErrorCode::SequenceReplay, "stream sequence replay");
    if (ev.sequence > *expected_seq) return Err(ErrorCode::SequenceGap, "stream sequence gap");
    if (*expected_seq == std::numeric_limits<uint64_t>::max())
      return Err(ErrorCode::Overflow, "stream sequence overflow");
  }
  if (cumulative_bytes != nullptr) {
    const uint64_t add = static_cast<uint64_t>(ev.text.size());
    if (add > kMaxStreamSessionBytes || *cumulative_bytes > kMaxStreamSessionBytes - add)
      return Err(ErrorCode::PayloadTooLarge, "stream session byte cap exceeded");
    *cumulative_bytes += add;
  }
  if (expected_seq != nullptr) ++(*expected_seq);
  return Ok();
}

// Worker resource-policy schema enforcing FLM-05 (1 GiB RAM floor) and CCR-1 (>= 1 reserved core).
constexpr uint64_t kMinWorkerRamBytes = 1024ull * 1024ull * 1024ull;  // 1 GiB (FLM-05)
constexpr uint64_t kMaxWorkerRamBytes = 16ull * 1024ull * 1024ull * 1024ull * 1024ull;  // 16 TiB
constexpr uint64_t kMaxWorkerVramBytes = 16ull * 1024ull * 1024ull * 1024ull * 1024ull;
constexpr uint32_t kMinReservedCpuCores = 1;  // CCR-1 foreground core floor
constexpr uint32_t kMaxWorkerCpuCores = 4096;
constexpr uint32_t kMaxWorkerContextTokens = 1048576;
constexpr uint32_t kMaxWorkerConcurrentSessions = 4096;
constexpr uint8_t kPolicyCompNone = 1u << 0;
constexpr uint8_t kPolicyCompZstd = 1u << 1;
constexpr uint8_t kPolicyCompLz4 = 1u << 2;
constexpr uint8_t kPolicyCompKnownMask = kPolicyCompNone | kPolicyCompZstd | kPolicyCompLz4;

struct WorkerResourcePolicySchema {
  uint64_t max_ram_bytes = 4ull * kMinWorkerRamBytes;
  uint64_t reserved_ram_floor_bytes = kMinWorkerRamBytes;
  uint64_t max_vram_bytes = 0;
  uint32_t total_cpu_cores = 4;
  uint32_t reserved_cpu_cores = kMinReservedCpuCores;
  uint32_t max_context_tokens = 2048;
  uint32_t max_concurrent_sessions = 1;
  uint32_t max_bandwidth_kbps = 0;  // 0 = unlimited
  double max_cpu_percent = 80.0;
  double max_gpu_percent = 90.0;
  uint8_t allowed_compression_mask = kPolicyCompKnownMask;
  bool allow_files = false;
};

inline Status validate_worker_resource_policy(const WorkerResourcePolicySchema& p) {
  if (p.reserved_ram_floor_bytes < kMinWorkerRamBytes)
    return Err(ErrorCode::InsufficientCapacity, "reserved_ram_floor_bytes below FLM-05 1 GiB floor");
  if (p.max_ram_bytes < kMinWorkerRamBytes || p.max_ram_bytes > kMaxWorkerRamBytes)
    return Err(ErrorCode::InvalidArgument, "max_ram_bytes outside allowed bounds");
  if (p.reserved_ram_floor_bytes > p.max_ram_bytes)
    return Err(ErrorCode::InvalidArgument, "reserved_ram_floor_bytes exceeds max_ram_bytes");
  if (p.max_vram_bytes > kMaxWorkerVramBytes)
    return Err(ErrorCode::InvalidArgument, "max_vram_bytes exceeds cap");
  if (p.total_cpu_cores == 0 || p.total_cpu_cores > kMaxWorkerCpuCores)
    return Err(ErrorCode::InvalidArgument, "total_cpu_cores outside [1,4096]");
  if (p.reserved_cpu_cores < kMinReservedCpuCores)
    return Err(ErrorCode::InsufficientCapacity, "reserved_cpu_cores below CCR-1 floor");
  if (p.reserved_cpu_cores >= p.total_cpu_cores)
    return Err(ErrorCode::InsufficientCapacity, "no worker cpu cores left after reservation");
  if (p.max_context_tokens == 0 || p.max_context_tokens > kMaxWorkerContextTokens)
    return Err(ErrorCode::InvalidArgument, "max_context_tokens outside allowed bounds");
  if (p.max_concurrent_sessions == 0 || p.max_concurrent_sessions > kMaxWorkerConcurrentSessions)
    return Err(ErrorCode::InvalidArgument, "max_concurrent_sessions outside [1,4096]");
  if (!std::isfinite(p.max_cpu_percent) || p.max_cpu_percent <= 0.0 || p.max_cpu_percent > 100.0)
    return Err(ErrorCode::InvalidArgument, "max_cpu_percent must be finite in (0,100]");
  if (!std::isfinite(p.max_gpu_percent) || p.max_gpu_percent < 0.0 || p.max_gpu_percent > 100.0)
    return Err(ErrorCode::InvalidArgument, "max_gpu_percent must be finite in [0,100]");
  if ((p.allowed_compression_mask & kPolicyCompNone) == 0)
    return Err(ErrorCode::InvalidArgument, "compression mask must allow none");
  if ((p.allowed_compression_mask & ~kPolicyCompKnownMask) != 0)
    return Err(ErrorCode::InvalidArgument, "unknown compression bit in policy");
  return Ok();
}

// -----------------------------------------------------------------------------
// 4. Control-channel gateway framing contract (length-prefixed, bounded, seq)
//    Header (24 bytes, big-endian):
//      magic u32 ("P2GC") | version u16 | kind u16 |
//      stream_id u32 | payload_len u32 | sequence u64
// -----------------------------------------------------------------------------
constexpr uint32_t kGatewayControlMagic = 0x50324743u;  // "P2GC"
constexpr uint16_t kGatewayControlVersion = 1;
constexpr size_t kGatewayControlHeaderBytes = 24;
constexpr uint32_t kDefaultMaxGatewayControlFrameBytes = 1024u * 1024u;     // 1 MiB
constexpr uint32_t kHardMaxGatewayControlFrameBytes = 4u * 1024u * 1024u;   // 4 MiB

enum class GatewayControlMsgKind : uint16_t {
  Register = 1,
  Heartbeat = 2,
  PlanAssign = 3,
  PlanCancel = 4,
  TokenEvent = 5,
  WorkerStatus = 6,
  Error = 7
};

inline bool known_gateway_control_kind(uint16_t k) { return k >= 1u && k <= 7u; }

struct GatewayControlFrameHeader {
  uint16_t version = kGatewayControlVersion;
  GatewayControlMsgKind kind = GatewayControlMsgKind::Heartbeat;
  uint32_t stream_id = 0;
  uint32_t payload_len = 0;
  uint64_t sequence = 0;
};

struct DecodedGatewayControlFrame {
  GatewayControlFrameHeader header;
  std::vector<uint8_t> payload;
  size_t consumed = 0;
};

inline Result<std::array<uint8_t, kGatewayControlHeaderBytes>> encode_gateway_control_header(
    const GatewayControlFrameHeader& h,
    uint32_t max_frame_bytes = kDefaultMaxGatewayControlFrameBytes) {
  if (max_frame_bytes == 0 || max_frame_bytes > kHardMaxGatewayControlFrameBytes)
    return Err(ErrorCode::InvalidArgument, "invalid max_frame_bytes");
  if (h.version != kGatewayControlVersion)
    return Err(ErrorCode::UnsupportedVersion, "unsupported gateway control version");
  if (!known_gateway_control_kind(static_cast<uint16_t>(h.kind)))
    return Err(ErrorCode::UnknownMessageType, "unknown gateway control msg kind");
  if (h.stream_id == 0)
    return Err(ErrorCode::InvalidArgument, "gateway control stream_id must be non-zero");
  if (h.payload_len > max_frame_bytes)
    return Err(ErrorCode::PayloadTooLarge, "gateway control frame exceeds cap");

  std::vector<uint8_t> buf;
  buf.reserve(kGatewayControlHeaderBytes);
  put_u32(buf, kGatewayControlMagic);
  put_u16(buf, h.version);
  put_u16(buf, static_cast<uint16_t>(h.kind));
  put_u32(buf, h.stream_id);
  put_u32(buf, h.payload_len);
  put_u64(buf, h.sequence);

  std::array<uint8_t, kGatewayControlHeaderBytes> out{};
  std::memcpy(out.data(), buf.data(), kGatewayControlHeaderBytes);
  return out;
}

inline Result<GatewayControlFrameHeader> decode_gateway_control_header(
    const uint8_t* data,
    size_t len,
    uint32_t max_frame_bytes = kDefaultMaxGatewayControlFrameBytes) {
  if (max_frame_bytes == 0 || max_frame_bytes > kHardMaxGatewayControlFrameBytes)
    return Err(ErrorCode::InvalidArgument, "invalid max_frame_bytes");
  if (data == nullptr || len < kGatewayControlHeaderBytes)
    return Err(ErrorCode::Truncated, "gateway control header truncated");
  if (get_u32(data) != kGatewayControlMagic)
    return Err(ErrorCode::BadMagic, "gateway control bad magic");

  GatewayControlFrameHeader h;
  h.version = get_u16(data + 4u);
  if (h.version != kGatewayControlVersion)
    return Err(ErrorCode::UnsupportedVersion, "unsupported gateway control version");
  const uint16_t raw_kind = get_u16(data + 6u);
  if (!known_gateway_control_kind(raw_kind))
    return Err(ErrorCode::UnknownMessageType, "unknown gateway control msg kind");
  h.kind = static_cast<GatewayControlMsgKind>(raw_kind);
  h.stream_id = get_u32(data + 8u);
  if (h.stream_id == 0)
    return Err(ErrorCode::InvalidArgument, "gateway control stream_id must be non-zero");
  h.payload_len = get_u32(data + 12u);
  if (h.payload_len > max_frame_bytes)
    return Err(ErrorCode::PayloadTooLarge, "gateway control payload exceeds cap");
  h.sequence = get_u64(data + 16u);
  return h;
}

inline Result<std::vector<uint8_t>> encode_gateway_control_frame(
    GatewayControlFrameHeader header,
    const std::vector<uint8_t>& payload,
    uint32_t max_frame_bytes = kDefaultMaxGatewayControlFrameBytes) {
  if (payload.size() > static_cast<size_t>(max_frame_bytes) ||
      payload.size() > std::numeric_limits<uint32_t>::max())
    return Err(ErrorCode::PayloadTooLarge, "gateway control payload exceeds cap");
  header.payload_len = static_cast<uint32_t>(payload.size());
  const auto hdr = encode_gateway_control_header(header, max_frame_bytes);
  if (!hdr.ok()) return hdr.error();

  std::vector<uint8_t> out;
  out.reserve(kGatewayControlHeaderBytes + payload.size());
  out.insert(out.end(), hdr.value().begin(), hdr.value().end());
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

inline Result<DecodedGatewayControlFrame> decode_gateway_control_frame(
    const uint8_t* data,
    size_t len,
    uint32_t max_frame_bytes = kDefaultMaxGatewayControlFrameBytes) {
  const auto hdr = decode_gateway_control_header(data, len, max_frame_bytes);
  if (!hdr.ok()) return hdr.error();
  const auto& h = hdr.value();
  // SECURITY: check remaining bytes BEFORE allocating payload buffer (CWE-130/CWE-770).
  if (len - kGatewayControlHeaderBytes < h.payload_len)
    return Err(ErrorCode::Truncated, "gateway control payload truncated");
  DecodedGatewayControlFrame f;
  f.header = h;
  const uint8_t* p = data + kGatewayControlHeaderBytes;
  f.payload.assign(p, p + h.payload_len);
  f.consumed = kGatewayControlHeaderBytes + h.payload_len;
  return f;
}

inline Result<DecodedGatewayControlFrame> decode_gateway_control_frame(
    const std::vector<uint8_t>& buf,
    uint32_t max_frame_bytes = kDefaultMaxGatewayControlFrameBytes) {
  return decode_gateway_control_frame(buf.data(), buf.size(), max_frame_bytes);
}

// Per-stream strictly monotonic sequence tracker (bounded stream table, CWE-294/CWE-770).
class GatewayStreamSequenceTracker {
 public:
  static constexpr size_t kDefaultMaxStreams = 1024;
  explicit GatewayStreamSequenceTracker(size_t max_streams = kDefaultMaxStreams)
      : max_streams_(max_streams) {}

  Status accept(uint32_t stream_id, uint64_t seq) {
    if (stream_id == 0) return Err(ErrorCode::InvalidArgument, "stream_id must be non-zero");
    auto it = next_.find(stream_id);
    if (it == next_.end()) {
      if (next_.size() >= max_streams_)
        return Err(ErrorCode::ResourceExhausted, "gateway control stream table full");
      it = next_.emplace(stream_id, 0u).first;
    }
    if (seq < it->second) return Err(ErrorCode::SequenceReplay, "gateway control sequence replay");
    if (seq > it->second) return Err(ErrorCode::SequenceGap, "gateway control sequence gap");
    if (it->second == std::numeric_limits<uint64_t>::max())
      return Err(ErrorCode::Overflow, "gateway control sequence overflow");
    ++it->second;
    return Ok();
  }

  void end_stream(uint32_t stream_id) { next_.erase(stream_id); }
  size_t active_streams() const { return next_.size(); }

 private:
  size_t max_streams_;
  std::map<uint32_t, uint64_t> next_;
};

}  // namespace p2pgpu
