// test_protocol_contracts.cpp -- standalone C++20 unit tests for protocol_contracts.hpp.
// Compiles with ZERO external dependencies:
//   clang++ -std=c++20 -Wall -Wextra -Werror -Wpedantic -Iruntime/include \
//     runtime/tests/test_protocol_contracts.cpp -o test_protocol_contracts
#include <array>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

#include "p2pgpu/protocol_contracts.hpp"

using namespace p2pgpu;

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond)                                                              \
  do {                                                                           \
    if (cond) {                                                                  \
      ++g_pass;                                                                  \
    } else {                                                                     \
      ++g_fail;                                                                  \
      std::fprintf(stderr, "FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);       \
    }                                                                            \
  } while (0)

#define CHECK_ERR(expr, expected)                                                \
  do {                                                                           \
    auto _r = (expr);                                                            \
    CHECK(!_r.ok() && _r.error().code == ErrorCode::expected);                   \
  } while (0)

std::array<uint8_t, 32> make_bytes(uint8_t seed) {
  std::array<uint8_t, 32> out{};
  for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(seed + i);
  return out;
}

std::string hex32(const std::array<uint8_t, 32>& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s;
  s.reserve(64);
  for (uint8_t b : d) {
    s.push_back(kHex[b >> 4u]);
    s.push_back(kHex[b & 0x0fu]);
  }
  return s;
}

void test_sha256_kat() {
  const auto empty = contract_detail::sha256_bytes(nullptr, 0);
  const std::string empty_expected =
      std::string("e3b0c44298fc1c14") + "9afbf4c8996fb924" +
      "27ae41e4649b934c" + "a495991b7852b855";
  CHECK(hex32(empty) == empty_expected);

  const uint8_t abc[] = {'a', 'b', 'c'};
  const auto abc_hash = contract_detail::sha256_bytes(abc, sizeof(abc));
  const std::string abc_expected =
      std::string("ba7816bf8f01cfea") + "414140de5dae2223" +
      "b00361a396177a9c" + "b410ff61f20015ad";
  CHECK(hex32(abc_hash) == abc_expected);
}

void test_version_negotiation() {
  auto r1 = negotiate_protocol_version({1, 3}, {2, 5});
  CHECK(r1.ok() && r1.value().selected == 3 && r1.value().effective_floor == 2);

  auto r2 = negotiate_protocol_version({1, 4}, {1, 4}, 3);
  CHECK(r2.ok() && r2.value().selected == 4 && r2.value().effective_floor == 3);

  // Anti-downgrade: overlap exists at 1..2, but required_floor=3 refuses downgrade.
  CHECK_ERR(negotiate_protocol_version({1, 2}, {1, 5}, 3), UnsupportedVersion);
  CHECK_ERR(negotiate_protocol_version({1, 2}, {3, 4}), UnsupportedVersion);
  CHECK_ERR(negotiate_protocol_version({4, 5}, {1, 3}), UnsupportedVersion);

  // Invalid/inverted/out-of-bounds ranges fail closed.
  CHECK_ERR(negotiate_protocol_version({0, 2}, {1, 2}), InvalidArgument);
  CHECK_ERR(negotiate_protocol_version({3, 2}, {1, 4}), InvalidArgument);
  CHECK_ERR(negotiate_protocol_version({1, 1001}, {1, 2}), InvalidArgument);
  CHECK_ERR(negotiate_protocol_version({1, 2}, {1, 2}, 0), InvalidArgument);
}

HandshakeEnvelope make_hello(int64_t now_s) {
  HandshakeEnvelope h;
  h.kind = HandshakeMsgKind::Hello;
  h.sender.peer_id = "node-alpha.01";
  h.sender.spiffe_uri = "spiffe://nexus.local/peer/node-alpha.01";
  h.sender.public_key = make_bytes(0x11);
  h.sender.capabilities_mask = kPeerCapData | kPeerCapControl | kPeerCapStream;
  h.versions = {1, 3};
  h.client_nonce = make_bytes(0x31);
  h.issued_at_s = now_s - 5;
  h.expires_at_s = now_s + 60;
  h.digest_tag = compute_handshake_digest_tag(h);
  return h;
}

HandshakeEnvelope make_challenge(const HandshakeEnvelope& hello, int64_t now_s) {
  HandshakeEnvelope c;
  c.kind = HandshakeMsgKind::Challenge;
  c.sender.peer_id = "coord-01";
  c.sender.spiffe_uri = "spiffe://nexus.local/peer/coord-01";
  c.sender.public_key = make_bytes(0x51);
  c.sender.capabilities_mask = kPeerCapData | kPeerCapControl | kPeerCapStream;
  c.versions = {2, 4};
  c.client_nonce = hello.client_nonce;
  c.server_nonce = make_bytes(0x71);
  c.selected_version = 3;
  c.issued_at_s = now_s;
  c.expires_at_s = now_s + 60;
  c.digest_tag = compute_handshake_digest_tag(c);
  return c;
}

void test_peer_identity_and_handshake() {
  constexpr int64_t kNow = 1'700'000'000;
  NonceFreshnessCache cache(2);
  auto h = make_hello(kNow);
  CHECK(validate_handshake_envelope(h, kNow, nullptr, &cache, {}, "nexus.local").ok());
  CHECK(cache.size() == 1);

  // Replay of same client nonce rejected.
  CHECK_ERR(validate_handshake_envelope(h, kNow, nullptr, &cache, {}, "nexus.local"), PlanReplay);

  // Valid Challenge matching prior Hello.
  auto c = make_challenge(h, kNow);
  CHECK(validate_handshake_envelope(c, kNow, &h, &cache, {}, "nexus.local").ok());
  CHECK(cache.size() == 2);

  // Cache full of live nonces -> fail closed.
  auto h2 = make_hello(kNow);
  h2.client_nonce = make_bytes(0x91);
  h2.digest_tag = compute_handshake_digest_tag(h2);
  CHECK_ERR(validate_handshake_envelope(h2, kNow, nullptr, &cache, {}, "nexus.local"), ResourceExhausted);

  // Expired entries are evicted automatically before enforcing capacity.
  CHECK(validate_handshake_envelope(h2, kNow + 100, nullptr, nullptr, {120, 120, 1}, "nexus.local").ok());
  NonceFreshnessCache expiring_cache(1);
  CHECK(validate_handshake_envelope(h, kNow, nullptr, &expiring_cache, {}, "nexus.local").ok());
  auto h3 = make_hello(kNow + 200);
  h3.client_nonce = make_bytes(0xa1);
  h3.digest_tag = compute_handshake_digest_tag(h3);
  CHECK(validate_handshake_envelope(h3, kNow + 200, nullptr, &expiring_cache, {}, "nexus.local").ok());

  // Domain separation: Hello tag does not match Challenge even with same fields.
  auto bad_tag = h;
  bad_tag.digest_tag[0] ^= 0x01;
  CHECK_ERR(validate_handshake_envelope(bad_tag, kNow), BadSignature);

  // Tampering peer_id / trust domain / capabilities / zero nonce.
  auto bad_domain = h;
  CHECK_ERR(validate_handshake_envelope(bad_domain, kNow, nullptr, nullptr, {}, "evil.local"), UntrustedSigner);

  auto bad_cap = h;
  bad_cap.sender.capabilities_mask |= (1ull << 30);
  bad_cap.digest_tag = compute_handshake_digest_tag(bad_cap);
  CHECK_ERR(validate_handshake_envelope(bad_cap, kNow), InvalidArgument);

  auto zero_nonce = h;
  zero_nonce.client_nonce.fill(0);
  zero_nonce.digest_tag = compute_handshake_digest_tag(zero_nonce);
  CHECK_ERR(validate_handshake_envelope(zero_nonce, kNow), InvalidArgument);

  // Server nonce equal to client nonce refused.
  auto same_nonce = c;
  same_nonce.server_nonce = same_nonce.client_nonce;
  same_nonce.digest_tag = compute_handshake_digest_tag(same_nonce);
  CHECK_ERR(validate_handshake_envelope(same_nonce, kNow, &h), InvalidArgument);

  // Challenge selected version downgrade below negotiated value refused.
  auto downgraded = c;
  downgraded.selected_version = 2;
  downgraded.digest_tag = compute_handshake_digest_tag(downgraded);
  CHECK_ERR(validate_handshake_envelope(downgraded, kNow, &h), UnsupportedVersion);

  // TTL too long, expired, and future-dated rejected.
  auto long_ttl = make_hello(kNow);
  long_ttl.expires_at_s = long_ttl.issued_at_s + 500;
  long_ttl.digest_tag = compute_handshake_digest_tag(long_ttl);
  CHECK_ERR(validate_handshake_envelope(long_ttl, kNow), PlanTtlTooLong);
  CHECK_ERR(validate_handshake_envelope(h, kNow + 95), PlanExpired);
  CHECK_ERR(validate_handshake_envelope(h, kNow - 50), InvalidPlan);

  // Identity with all-zero public key refused.
  PeerIdentity empty_pk = h.sender;
  empty_pk.public_key.fill(0);
  CHECK_ERR(validate_peer_identity(empty_pk), InvalidArgument);

  // Overflow guard on issued_at_s + max_ttl_s.
  auto overflow_ts = make_hello(kNow);
  overflow_ts.issued_at_s = std::numeric_limits<int64_t>::max() - 5;
  overflow_ts.expires_at_s = std::numeric_limits<int64_t>::max();
  overflow_ts.digest_tag = compute_handshake_digest_tag(overflow_ts);
  CHECK_ERR(validate_handshake_envelope(overflow_ts, kNow), PlanTtlTooLong);
}

void test_stream_events_and_worker_policy() {
  uint64_t seq = 0;
  uint64_t bytes = 0;

  TokenStreamEvent start;
  start.session_id = 42;
  start.sequence = 0;
  start.kind = TokenStreamEventKind::Start;
  start.elapsed_ms = 0.0;
  CHECK(validate_token_stream_event(start, &seq, &bytes).ok());

  TokenStreamEvent tok;
  tok.session_id = 42;
  tok.sequence = 1;
  tok.kind = TokenStreamEventKind::Token;
  tok.token_id = 1234;
  tok.text = "hello";
  tok.has_logprob = true;
  tok.logprob = -0.25;
  tok.elapsed_ms = 12.5;
  CHECK(validate_token_stream_event(tok, &seq, &bytes).ok());
  CHECK(seq == 2 && bytes == 5);

  // Replay and gap rejected without advancing seq.
  CHECK_ERR(validate_token_stream_event(tok, &seq, &bytes), SequenceReplay);
  tok.sequence = 9;
  CHECK_ERR(validate_token_stream_event(tok, &seq, &bytes), SequenceGap);

  // Non-finite logprob / elapsed_ms, positive logprob, control chars, oversized text.
  tok.sequence = 2;
  tok.logprob = std::numeric_limits<double>::quiet_NaN();
  CHECK_ERR(validate_token_stream_event(tok), InvalidArgument);
  tok.logprob = 0.1;
  CHECK_ERR(validate_token_stream_event(tok), InvalidArgument);
  tok.logprob = -0.1;
  tok.elapsed_ms = std::numeric_limits<double>::infinity();
  CHECK_ERR(validate_token_stream_event(tok), InvalidArgument);
  tok.elapsed_ms = 1.0;
  tok.text = std::string(kMaxStreamTextBytes + 1, 'x');
  CHECK_ERR(validate_token_stream_event(tok), PayloadTooLarge);
  tok.text = std::string("bad") + '\x07';
  CHECK_ERR(validate_token_stream_event(tok), PayloadTooLarge);

  // Cumulative session byte cap enforced.
  tok.text = "ok";
  uint64_t near_cap = kMaxStreamSessionBytes - 1;
  CHECK_ERR(validate_token_stream_event(tok, nullptr, &near_cap), PayloadTooLarge);

  TokenStreamEvent done;
  done.session_id = 42;
  done.sequence = 2;
  done.kind = TokenStreamEventKind::Done;
  done.finish_reason = "eos";
  done.elapsed_ms = 30.0;
  CHECK(validate_token_stream_event(done, &seq, &bytes).ok());

  // Worker resource policy schema (FLM-05 1 GiB RAM floor & CCR-1 core floor).
  WorkerResourcePolicySchema pol;
  CHECK(validate_worker_resource_policy(pol).ok());

  auto low_floor = pol;
  low_floor.reserved_ram_floor_bytes = kMinWorkerRamBytes - 1;
  CHECK_ERR(validate_worker_resource_policy(low_floor), InsufficientCapacity);

  auto low_ram = pol;
  low_ram.max_ram_bytes = kMinWorkerRamBytes - 1;
  CHECK_ERR(validate_worker_resource_policy(low_ram), InvalidArgument);

  auto no_core = pol;
  no_core.reserved_cpu_cores = 0;
  CHECK_ERR(validate_worker_resource_policy(no_core), InsufficientCapacity);

  auto all_cores_reserved = pol;
  all_cores_reserved.reserved_cpu_cores = all_cores_reserved.total_cpu_cores;
  CHECK_ERR(validate_worker_resource_policy(all_cores_reserved), InsufficientCapacity);

  auto nan_cpu = pol;
  nan_cpu.max_cpu_percent = std::numeric_limits<double>::quiet_NaN();
  CHECK_ERR(validate_worker_resource_policy(nan_cpu), InvalidArgument);

  auto bad_gpu = pol;
  bad_gpu.max_gpu_percent = 101.0;
  CHECK_ERR(validate_worker_resource_policy(bad_gpu), InvalidArgument);

  auto no_none_comp = pol;
  no_none_comp.allowed_compression_mask = kPolicyCompZstd;
  CHECK_ERR(validate_worker_resource_policy(no_none_comp), InvalidArgument);

  auto unknown_comp = pol;
  unknown_comp.allowed_compression_mask = kPolicyCompNone | 0x80u;
  CHECK_ERR(validate_worker_resource_policy(unknown_comp), InvalidArgument);
}

void test_gateway_control_framing() {
  GatewayControlFrameHeader hdr;
  hdr.kind = GatewayControlMsgKind::PlanAssign;
  hdr.stream_id = 7;
  hdr.sequence = 0;
  const std::vector<uint8_t> payload = {'p', 'l', 'a', 'n', '-', 'o', 'k'};

  auto enc = encode_gateway_control_frame(hdr, payload);
  CHECK(enc.ok() && enc.value().size() == kGatewayControlHeaderBytes + payload.size());

  auto dec = decode_gateway_control_frame(enc.value());
  CHECK(dec.ok());
  CHECK(dec.value().header.version == kGatewayControlVersion);
  CHECK(dec.value().header.kind == GatewayControlMsgKind::PlanAssign);
  CHECK(dec.value().header.stream_id == 7);
  CHECK(dec.value().header.sequence == 0);
  CHECK(dec.value().payload == payload);
  CHECK(dec.value().consumed == enc.value().size());

  // Bad magic, version, kind, stream_id=0, truncated, and oversized payload cap.
  auto bad = enc.value();
  bad[0] ^= 0xff;
  CHECK_ERR(decode_gateway_control_frame(bad), BadMagic);

  bad = enc.value();
  bad[5] = 2;
  CHECK_ERR(decode_gateway_control_frame(bad), UnsupportedVersion);

  bad = enc.value();
  bad[7] = 99;
  CHECK_ERR(decode_gateway_control_frame(bad), UnknownMessageType);

  bad = enc.value();
  bad[11] = 0;
  CHECK_ERR(decode_gateway_control_frame(bad), InvalidArgument);

  bad = enc.value();
  bad.pop_back();
  CHECK_ERR(decode_gateway_control_frame(bad), Truncated);
  CHECK_ERR(decode_gateway_control_header(enc.value().data(), 10), Truncated);

  // Oversized payload_len rejected BEFORE allocation.
  bad = enc.value();
  bad[12] = 0x7f;
  CHECK_ERR(decode_gateway_control_frame(bad), PayloadTooLarge);
  CHECK_ERR(encode_gateway_control_frame(hdr, std::vector<uint8_t>(64), 32), PayloadTooLarge);
  CHECK_ERR(encode_gateway_control_header(hdr, kHardMaxGatewayControlFrameBytes + 1), InvalidArgument);

  // Sequence monotonicity tracker (bounded streams).
  GatewayStreamSequenceTracker tracker(2);
  CHECK(tracker.accept(1, 0).ok());
  CHECK(tracker.accept(1, 1).ok());
  CHECK_ERR(tracker.accept(1, 1), SequenceReplay);
  CHECK_ERR(tracker.accept(1, 0), SequenceReplay);
  CHECK_ERR(tracker.accept(1, 3), SequenceGap);
  CHECK_ERR(tracker.accept(0, 0), InvalidArgument);
  CHECK(tracker.accept(2, 0).ok());
  CHECK_ERR(tracker.accept(3, 0), ResourceExhausted);
  tracker.end_stream(1);
  CHECK(tracker.active_streams() == 1);
  CHECK(tracker.accept(3, 0).ok());
}

}  // namespace

int main() {
  test_sha256_kat();
  test_version_negotiation();
  test_peer_identity_and_handshake();
  test_stream_events_and_worker_policy();
  test_gateway_control_framing();
  std::printf("test_protocol_contracts: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
