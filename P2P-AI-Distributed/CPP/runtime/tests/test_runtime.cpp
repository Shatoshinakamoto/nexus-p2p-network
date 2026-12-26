// test_runtime.cpp -- unit + negative/security tests for the runtime headers.
// Includes an INSECURE test-only signature scheme (FNV-1a) -- INSECURE, DEV ONLY; it exists solely
// to exercise the verify path until a real Ed25519 verifier is integrated.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <algorithm>
#include <fstream>
#include <map>
#include <string>
#include "p2pgpu/pipeline_planner.hpp"
#include "p2pgpu/stage_runner.hpp"
#include "p2pgpu/tcp_channel.hpp"
#include "p2pgpu/cluster_planner.hpp"
#include "p2pgpu/compression.hpp"
#include "p2pgpu/prompt_verifier.hpp"
#include "p2pgpu/ed25519_verifier.hpp"
#include "p2pgpu/stage_protocol.hpp"
using namespace p2pgpu;

static int g_pass = 0, g_fail = 0;
#define CHECK(c) do { if (c) ++g_pass; else { ++g_fail; std::fprintf(stderr, "FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)
// Evaluates the expression exactly once (stateful calls such as handle() must not run twice).
#define CHECK_ERR(r, ec) do { auto _res = (r); CHECK(!_res.ok() && _res.error().code == ErrorCode::ec); } while (0)

namespace {
// INSECURE -- DEV ONLY: not a real signature; do not copy into production code.
struct TestVerifier : SignatureVerifier {
  static std::vector<uint8_t> sign(const std::vector<uint8_t>& msg, const std::string& who) {
    uint64_t h = 1469598103934665603ull;
    for (char c : who) { h ^= static_cast<uint8_t>(c); h *= 1099511628211ull; }
    for (uint8_t b : msg) { h ^= b; h *= 1099511628211ull; }
    std::vector<uint8_t> s; put_u64(s, h); return s;
  }
  bool verify(const std::vector<uint8_t>& m, const std::vector<uint8_t>& s, const std::string& w) const override {
    return s == sign(m, w);
  }
};

constexpr int64_t NOW = 1'000'000;
ExecutionPlan make_plan() {
  ExecutionPlan p;
  p.plan_id = 1; p.session_id = 7;
  p.model = {"llama", std::string(64, 'a'), 80};
  p.stages = {{0, "peer-a", 0, 0, 40}, {1, "peer-b", 0, 40, 80}};
  p.gateway_id = "gw-1"; p.issued_at_s = NOW - 10; p.expires_at_s = NOW + 600;
  p.nonce.fill(0x11);
  p.signature = TestVerifier::sign(canonical_bytes(p), p.gateway_id);
  return p;
}
WorkerPolicy make_policy() {
  WorkerPolicy w; w.local_peer_id = "peer-a"; w.local_device_count = 1;
  w.allowed_digests = {std::string(64, 'a')}; w.trusted_gateways = {"gw-1"};
  return w;
}
void resign(ExecutionPlan& p) { p.signature = TestVerifier::sign(canonical_bytes(p), p.gateway_id); }

void test_framing() {
  std::vector<uint8_t> pl = {1, 2, 3, 4};
  auto enc = encode_frame(MsgType::Activation, 9, 0, pl);
  CHECK(enc.ok());
  auto dec = decode_frame(enc.value());
  CHECK(dec.ok() && dec.value().payload == pl && dec.value().header.session_id == 9);
  auto bad = enc.value(); bad[0] ^= 0xFF; CHECK_ERR(decode_frame(bad), BadMagic);
  bad = enc.value(); bad[5] = 9; CHECK_ERR(decode_frame(bad), UnsupportedVersion);
  bad = enc.value(); bad[7] = 99; CHECK_ERR(decode_frame(bad), UnknownMessageType);
  bad = enc.value(); bad.back() ^= 1; CHECK_ERR(decode_frame(bad), ChecksumMismatch);
  bad = enc.value(); bad.pop_back(); CHECK_ERR(decode_frame(bad), Truncated);
  CHECK_ERR(decode_frame(enc.value().data(), 10), Truncated);
  bad = enc.value(); bad[24] = 0x7F;  // declared payload_len huge -> must reject before allocating
  CHECK_ERR(decode_frame(bad), PayloadTooLarge);
  CHECK_ERR(encode_frame(MsgType::Activation, 1, 0, std::vector<uint8_t>(100), 10), PayloadTooLarge);
  SequenceGuard g(2);
  CHECK(g.accept(1, 0).ok() && g.accept(1, 1).ok());
  CHECK_ERR(g.accept(1, 1), SequenceReplay);
  CHECK_ERR(g.accept(1, 5), SequenceGap);
  CHECK(g.accept(2, 0).ok());
  CHECK_ERR(g.accept(3, 0), ResourceExhausted);
}

void test_tensor() {
  CHECK_ERR(byte_size({DType::F32, {}}), InvalidArgument);
  CHECK_ERR(byte_size({DType::F32, {0, 4}}), InvalidArgument);
  CHECK_ERR(byte_size({DType::F32, {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu}}), Overflow);
  CHECK_ERR(byte_size({DType::F32, {65536, 65536}}), PayloadTooLarge);
  CHECK_ERR(byte_size({DType::F32, std::vector<uint32_t>(9, 1)}), InvalidArgument);
  CHECK(byte_size({DType::F16, {2, 3}}).value() == 12);
  std::vector<uint8_t> p = {1, 2, 0, 0, 0, 4};  // dtype F32 rank 2, claims dim=4 then truncated
  CHECK_ERR(decode_activation(p), Truncated);
  p = {1, 1, 0xFF, 0xFF, 0xFF, 0xFF};           // 4G elements * 4 bytes -> exceeds cap
  CHECK(!decode_activation(p).ok());
  p = {99, 1, 0, 0, 0, 1, 0, 0, 0, 0};           // unknown dtype
  CHECK_ERR(decode_activation(p), InvalidArgument);
}

void test_plan_authorization() {
  TestVerifier v; PlanReplayCache cache; auto pol = make_policy();
  auto ok = authorize_plan(make_plan(), pol, v, cache, NOW);
  CHECK(ok.ok() && ok.value().layer_begin == 0 && ok.value().layer_end == 40);
  { PlanReplayCache c; CHECK(authorize_plan(make_plan(), pol, v, c, NOW).ok());
    CHECK_ERR(authorize_plan(make_plan(), pol, v, c, NOW), PlanReplay); }
  { PlanReplayCache c; DenyAllVerifier d; CHECK_ERR(authorize_plan(make_plan(), pol, d, c, NOW), BadSignature); }
  { PlanReplayCache c; auto p = make_plan(); p.stages[1].peer_id = "evil";  // tamper after signing
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), BadSignature); }
  { PlanReplayCache c; auto p = make_plan(); p.stages[0].layer_end = 41; p.stages[1].layer_begin = 41; // tamper
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), BadSignature); }
  { PlanReplayCache c; CHECK_ERR(authorize_plan(make_plan(), pol, v, c, NOW + 601), PlanExpired); }
  { PlanReplayCache c; auto p = make_plan(); p.expires_at_s = p.issued_at_s + 999999; resign(p);
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), PlanTtlTooLong); }
  { PlanReplayCache c; auto p = make_plan(); p.issued_at_s = NOW + 500; p.expires_at_s = NOW + 900; resign(p);
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), InvalidPlan); }
  { PlanReplayCache c; auto p = make_plan(); p.model.digest = std::string(64, 'b'); resign(p);
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), ModelNotAllowed); }
  { PlanReplayCache c; auto p = make_plan(); p.gateway_id = "gw-evil"; resign(p);
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), UntrustedSigner); }
  { PlanReplayCache c; auto q = pol; q.local_peer_id = "peer-z"; CHECK_ERR(authorize_plan(make_plan(), q, v, c, NOW), NotAssigned); }
  { PlanReplayCache c; auto q = pol; q.local_device_count = 0; CHECK_ERR(authorize_plan(make_plan(), q, v, c, NOW), DeviceInvalid); }
  { PlanReplayCache c; auto p = make_plan(); p.stages[1].layer_begin = 41; resign(p);  // gap
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), InvalidPlan); }
  { PlanReplayCache c; auto p = make_plan(); p.stages[1].layer_begin = 39; resign(p);  // overlap
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), InvalidPlan); }
  { PlanReplayCache c; auto p = make_plan(); p.model.digest = "Model-Name-Not-Digest"; resign(p);
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), InvalidPlan); }
  { PlanReplayCache c(1); CHECK(authorize_plan(make_plan(), pol, v, c, NOW).ok());
    auto p = make_plan(); p.plan_id = 2; resign(p);
    CHECK_ERR(authorize_plan(p, pol, v, c, NOW), ResourceExhausted); }
}

void test_planner() {
  constexpr uint64_t GiB = 1ull << 30, MiB = 1ull << 20;
  PlannerInput in; in.layer_count = 80; in.weight_bytes_per_layer = 480 * MiB; in.kv_bytes_per_layer = 32 * MiB;
  in.runtime_overhead_bytes = GiB; in.devices = {{"a", 0, 24 * GiB}, {"b", 0, 24 * GiB}};
  auto p = plan_pipeline(in);
  CHECK(p.ok() && p.value().size() == 2 && p.value()[0].layer_end == 40 && p.value()[1].layer_begin == 40);
  auto single = in; single.devices.resize(1);  // model too big for one GPU
  CHECK_ERR(plan_pipeline(single), InsufficientCapacity);
  auto lat = in; lat.link_latency_us = {45000};  // WAN-class link rejected
  CHECK_ERR(plan_pipeline(lat), LatencyTooHigh);
  auto bad = in; bad.link_latency_us = {1, 2, 3}; CHECK_ERR(plan_pipeline(bad), InvalidArgument);
  auto het = in; het.layer_count = 60; het.devices = {{"a", 0, 24 * GiB}, {"b", 0, 12 * GiB}};
  auto h = plan_pipeline(het);
  CHECK(h.ok() && h.value().back().layer_end == 60);
  if (h.ok()) {  // every stage fits its own device
    uint64_t per = 512 * MiB;
    CHECK((h.value()[0].layer_end - h.value()[0].layer_begin) * per <= 24 * GiB);
    CHECK((h.value()[1].layer_end - h.value()[1].layer_begin) * per <= 12 * GiB);
  }
  auto zero = in; zero.weight_bytes_per_layer = 0; zero.kv_bytes_per_layer = 0; CHECK_ERR(plan_pipeline(zero), InvalidArgument);
  auto three = in; three.devices.push_back({"c", 0, 24 * GiB});
  auto t = plan_pipeline(three); CHECK(t.ok() && t.value().back().layer_end == 80);
}

void test_session_and_pipeline() {
  ExecutionSession s;
  CHECK_ERR(s.transition(SessionState::Running), InvalidTransition);
  CHECK(s.transition(SessionState::Authorized).ok() && s.transition(SessionState::Loading).ok());
  CHECK(s.transition(SessionState::Cancelled).ok());
  CHECK_ERR(s.transition(SessionState::Ready), InvalidTransition);  // terminal

  CpuBackend b0, b1, ref; StageRunner r0(b0, 7), r1(b1, 7);
  CHECK(r0.prepare({0, "a", 0, 0, 40}).ok() && r1.prepare({1, "b", 0, 40, 80}).ok());
  CHECK(ref.load_stage(0, 80).ok());
  Activation a; a.desc = {DType::F32, {1, 3}}; a.data.resize(12);
  const float v[3] = {0.25f, -1.5f, 8.0f}; std::memcpy(a.data.data(), v, 12);
  auto expect = ref.forward(a);
  auto f0 = encode_frame(MsgType::Activation, 7, 0, encode_activation(a).value());
  auto mid = r0.handle(f0.value());
  CHECK(mid.ok());
  auto out = r1.handle(mid.value());
  CHECK(out.ok());
  auto fin = decode_activation(decode_frame(out.value()).value().payload);
  CHECK(fin.ok() && fin.value().data == expect.value().data);  // pipeline == single backend
  CHECK_ERR(r0.handle(f0.value()), SequenceReplay);            // replayed frame rejected
  auto wrong = encode_frame(MsgType::Activation, 8, 1, encode_activation(a).value());
  CHECK_ERR(r0.handle(wrong.value()), NotAssigned);            // wrong session rejected
  auto cancel = encode_frame(MsgType::Cancel, 7, 1, {});
  CHECK(r0.handle(cancel.value()).ok() && r0.state() == SessionState::Cancelled);
  auto after = encode_frame(MsgType::Activation, 7, 2, encode_activation(a).value());
  CHECK_ERR(r0.handle(after.value()), InvalidTransition);      // no work after cancel
  // Corrupt activation payload -> session fails safely (ADR-007).
  CpuBackend b2; StageRunner r2(b2, 5); CHECK(r2.prepare({0, "a", 0, 0, 10}).ok());
  auto junk = encode_frame(MsgType::Activation, 5, 0, {1, 9, 0});
  CHECK(!r2.handle(junk.value()).ok() && r2.state() == SessionState::Failed);
}

// ---------- Mock transport for channel testing ----------
//
// Records bytes sent and delivers queued bytes on recv. Not encrypted
// (matches PlainTcpTransport security profile: DEV ONLY).
class MockTransport : public Transport {
 public:
  MockTransport() = default;
  ~MockTransport() override = default;

  Result<Unit> connect(const std::string&, uint16_t,
                       int /*connect_timeout_ms*/ = 5000) override {
    connected_ = true;
    return Ok();
  }
  Result<std::unique_ptr<Transport>> accept() override {
    return Err(ErrorCode::InvalidArgument, "accept not supported");
  }
  Status send(const uint8_t* data, size_t n, int /*send_timeout_ms*/ = kDefaultSendTimeoutMs) override {
    sent_.insert(sent_.end(), data, data + n);
    return Ok();
  }
  Result<size_t> recv(uint8_t* buf, size_t capacity,
                      int /*recv_timeout_ms*/ = 5000) override {
    if (recv_queue_.empty()) return Err(ErrorCode::InvalidArgument, "no data");
    size_t n = std::min(capacity, recv_queue_.front().size());
    std::memcpy(buf, recv_queue_.front().data(), n);
    recv_queue_.front().erase(recv_queue_.front().begin(),
                              recv_queue_.front().begin() + static_cast<long>(n));
    if (recv_queue_.front().empty()) recv_queue_.pop_front();
    return n;
  }
  void close() override { connected_ = false; }
  std::string remote_address() const override { return "mock:0"; }
  bool is_encrypted() const override { return false; }

  void queue_recv(const std::vector<uint8_t>& data) {
    recv_queue_.push_back(data);
  }
  const std::vector<uint8_t>& sent() const { return sent_; }
  bool connected() const { return connected_; }

 private:
  bool connected_ = false;
  std::vector<uint8_t> sent_;
  std::deque<std::vector<uint8_t>> recv_queue_;
};

void test_credit_window() {
  CreditWindow cw(100);
  CHECK(cw.credits() == 100);
  CHECK(!cw.exhausted());
  CHECK(cw.consume(60));
  CHECK(cw.credits() == 40);
  CHECK(!cw.consume(50));  // insufficient credits
  CHECK(cw.credits() == 40);
  cw.grant(30);
  CHECK(cw.credits() == 70);
  cw.grant(1000);          // capped at max (100)
  CHECK(cw.credits() == 100);
  CHECK(cw.consume(100));
  CHECK(cw.exhausted());
  CHECK(!cw.consume(1));
}

void test_channel_send_round_trip() {
  auto mt = std::make_unique<MockTransport>();
  MockTransport* mt_ptr = mt.get();
  Channel ch(std::move(mt), 42, kDefaultMaxPayload, 1024);

  std::vector<uint8_t> payload = {1, 2, 3, 4, 5};
  auto s = ch.send_frame(MsgType::Activation, 0, payload);
  CHECK(s.ok());
  // Credits consumed = frame size (32-byte header + CRC + 5 payload bytes)
  size_t expected_frame = kHeaderSize + payload.size();
  CHECK(ch.credits() == 1024 - expected_frame);

  // The mock transport should have received the complete encoded frame.
  const auto& sent = mt_ptr->sent();
  CHECK(sent.size() == expected_frame);
  CHECK(get_u32(sent.data()) == kMagic);                // magic
  CHECK(get_u16(sent.data() + 4) == kProtocolVersion);  // version
  CHECK(get_u16(sent.data() + 6) ==
        static_cast<uint16_t>(MsgType::Activation));    // type
  CHECK(get_u64(sent.data() + 8) == 42);                // session_id
  CHECK(get_u64(sent.data() + 16) == 0);                // sequence
  CHECK(get_u32(sent.data() + 24) ==
        static_cast<uint32_t>(payload.size()));         // payload_len
  // CRC and payload follow the header.
  CHECK(std::equal(sent.begin() + kHeaderSize, sent.end(), payload.begin()));
}

void test_channel_recv_round_trip() {
  auto mt = std::make_unique<MockTransport>();
  MockTransport* mt_ptr = mt.get();
  Channel ch(std::move(mt), 42, kDefaultMaxPayload, 1024);

  // Build a frame and queue it for receipt.
  Activation a; a.desc = {DType::F32, {1, 2}}; a.data.resize(8);
  const float v[2] = {1.5f, -2.5f};
  std::memcpy(a.data.data(), v, 8);
  auto enc = encode_activation(a);
  CHECK(enc.ok());
  auto frame_enc = encode_frame(MsgType::Activation, 42, 7, enc.value());
  CHECK(frame_enc.ok());
  mt_ptr->queue_recv(frame_enc.value());

  // Decode it back.
  auto dec = ch.recv_frame(1000);
  CHECK(dec.ok());
  CHECK(dec.value().header.session_id == 42);
  CHECK(dec.value().header.sequence == 7);
  CHECK(dec.value().header.type == MsgType::Activation);
  auto act = decode_activation(dec.value().payload);
  CHECK(act.ok());
  CHECK(act.value().data == a.data);

  // Credits should be granted back for the payload length.
  CHECK(ch.credits() == 1024);
}

// ---------- Compression tests ----------

void test_compression_none() {
  CompressionEngine engine;
  CompressionConfig config;
  config.min_compress_bytes = 0;  // compress even small payloads for testing

  std::vector<uint8_t> input = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

  auto result = engine.compress(input.data(), input.size(),
                                CompressionAlgorithm::NONE, config);
  CHECK(result.ok());
  CHECK(result.value().algorithm == CompressionAlgorithm::NONE);
  CHECK(result.value().original_size == input.size());
  CHECK(result.value().compressed_size == input.size() + 1);  // + 1-byte algorithm tag

  auto decompressed = engine.decompress(result.value().data, config);
  CHECK(decompressed.ok());
  CHECK(decompressed.value().data == input);
}

void test_compression_zstd_when_available() {
  CompressionEngine engine;
  CompressionConfig config;
  config.min_compress_bytes = 0;

  std::string text = "This is a test message for compression. ";
  text += text + text + text + text;  // ~300 bytes, compressible
  std::vector<uint8_t> input(text.begin(), text.end());

  auto result = engine.compress(input.data(), input.size(),
                                CompressionAlgorithm::ZSTD, config);
  CHECK(result.ok());

  if (result.value().algorithm == CompressionAlgorithm::ZSTD) {
    // zstd is available; check it actually compressed
    CHECK(result.value().compressed_size <= result.value().original_size);

    auto decompressed = engine.decompress(result.value().data, config);
    CHECK(decompressed.ok());
    CHECK(decompressed.value().data == input);
  } else {
    // zstd not available; should fall back to NONE
    CHECK(result.value().algorithm == CompressionAlgorithm::NONE);
  }
}

void test_compression_bomb_protection() {
  CompressionEngine engine;
  CompressionConfig config;
  config.max_decompressed_bytes = 100;  // very small cap

  // Try to decompress a payload that claims to be larger than the cap.
  // With NoCompression, the input itself is the data, so exceeding the cap
  // should be rejected.
  std::vector<uint8_t> oversized(200, 0x41);
  auto result = engine.decompress(oversized, config);
  CHECK(!result.ok());
  CHECK(result.error().code == ErrorCode::PayloadTooLarge);
}

void test_compression_savings() {
  double savings = compression_savings_percent(1000, 250);
  CHECK(savings == 75.0);

  savings = compression_savings_percent(1000, 1000);
  CHECK(savings == 0.0);

  savings = compression_savings_percent(0, 100);
  CHECK(savings == 0.0);
}

// ---------- Cluster planner tests ----------

void test_cluster_planner_basic() {
  ClusterPlannerInput in;
  in.layer_count = 80;
  in.weight_bytes_per_layer = 100ull * 1024 * 1024;  // 100 MB per layer
  in.kv_bytes_per_layer = 10ull * 1024 * 1024;        // 10 MB per layer
  in.runtime_overhead_bytes = 1ull * 1024 * 1024 * 1024;  // 1 GB overhead
  in.apex_min_vram_gb = 64;
  in.enable_apex_synthesis = true;

  // Tier 1: 24 GB VRAM
  ClusterCapacity c1;
  c1.tier = ClusterTier::TIER_1_STANDARD;
  c1.min_vram_gb = 8;
  c1.max_vram_gb = 24;
  c1.min_ram_gb = 64;
  c1.max_peers = 2;

  // Tier 2: 48 GB VRAM
  ClusterCapacity c2;
  c2.tier = ClusterTier::TIER_2_AGGREGATOR;
  c2.min_vram_gb = 32;
  c2.max_vram_gb = 48;
  c2.min_ram_gb = 128;
  c2.max_peers = 2;

  // Tier 3: 80 GB VRAM
  ClusterCapacity c3;
  c3.tier = ClusterTier::TIER_3_APEX_PREP;
  c3.min_vram_gb = 64;
  c3.max_vram_gb = 80;
  c3.min_ram_gb = 256;
  c3.max_peers = 2;

  // Tier 4: 96 GB VRAM (apex)
  ClusterCapacity c4;
  c4.tier = ClusterTier::TIER_4_APEX;
  c4.min_vram_gb = 64;
  c4.max_vram_gb = 96;
  c4.min_ram_gb = 512;
  c4.max_peers = 1;

  in.clusters = {c1, c2, c3, c4};

  auto plan = plan_clusters(in);
  CHECK(plan.ok());

  if (plan.ok()) {
    // All layers should be covered.
    auto s = validate_cluster_plan(plan.value(), in.layer_count);
    CHECK(s.ok());

    // Should use apex for final synthesis if enabled.
    if (plan.value().uses_apex) {
      CHECK(plan.value().apex_clusters_used >= 1);
    }

    // Total VRAM should be positive.
    CHECK(plan.value().total_vram_bytes > 0);
  }
}

void test_cluster_planner_insufficient_capacity() {
  ClusterPlannerInput in;
  in.layer_count = 80;
  in.weight_bytes_per_layer = 1000ull * 1024 * 1024 * 1024;  // 1 TB per layer - huge
  in.kv_bytes_per_layer = 0;
  in.runtime_overhead_bytes = 0;
  in.enable_apex_synthesis = false;

  // Tiny cluster that can't hold the model.
  ClusterCapacity c1;
  c1.tier = ClusterTier::TIER_1_STANDARD;
  c1.max_vram_gb = 1;
  c1.max_peers = 1;
  in.clusters = {c1};

  auto plan = plan_clusters(in);
  CHECK(!plan.ok());
  CHECK(plan.error().code == ErrorCode::InsufficientCapacity);
}

// ---------- Ed25519 verifier tests ----------

void test_ed25519_verifier_unknown_signer() {
  Ed25519Verifier v;
  std::vector<uint8_t> msg = {1, 2, 3};
  std::vector<uint8_t> sig(64, 0x42);

  // No keys registered; should fail closed.
  CHECK(!v.verify(msg, sig, "unknown-signer"));
  CHECK(!v.has_key("unknown-signer"));
  CHECK(v.key_count() == 0);
}

void test_ed25519_verifier_bad_signature_length() {
  Ed25519Verifier v;
  // Register a dummy key (hex of 32 zero bytes).
  std::string zero_key_hex(64, '0');
  auto s = v.set_trusted_key("test-signer", zero_key_hex);
  CHECK(s.ok());
  CHECK(v.has_key("test-signer"));
  CHECK(v.key_count() == 1);

  // Wrong signature length should fail.
  std::vector<uint8_t> msg = {1, 2, 3};
  std::vector<uint8_t> bad_sig(32, 0x42);  // only 32 bytes, not 64
  CHECK(!v.verify(msg, bad_sig, "test-signer"));

  // Revoke the key; verification should fail.
  v.revoke_key("test-signer");
  CHECK(!v.has_key("test-signer"));
  CHECK(v.key_count() == 0);
}

void test_ed25519_verifier_invalid_key_hex() {
  Ed25519Verifier v;
  auto s = v.set_trusted_key("test", "not-hex");
  CHECK(!s.ok());
  CHECK(v.key_count() == 0);
}

// ---------- Gateway-signed plan vector (Go gateway signer <-> this runtime) ----------
// protocol/examples/plan-v1.txt is written by the Go gateway's plan signer test with a public
// TEST-ONLY seed. Decoding it here with decode_plan, verifying it with the real Ed25519Verifier
// and authorizing it with authorize_plan proves the two implementations agree byte for byte
// (CWE-347). Every single-bit change of the encoded plan must be refused (CWE-345).

// Strict lowercase-hex decode; returns false on any other character or an odd length.
bool vec_from_hex(const std::string& h, std::vector<uint8_t>& out) {
  auto nib = [](char c) { return (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1; };
  if (h.size() % 2) return false;
  out.clear();
  for (size_t i = 0; i < h.size(); i += 2) {
    int hi = nib(h[i]), lo = nib(h[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<uint8_t>(hi * 16 + lo));
  }
  return true;
}

std::string vec_to_hex(const uint8_t* p, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
  return s;
}

// The vector is looked up in: $P2PGPU_PLAN_VECTOR, the source tree (compile-time path), and
// ./protocol/examples (the runtime image's layout). Test input only; not a trust decision.
std::map<std::string, std::string> load_plan_vector() {
  std::vector<std::string> paths;
  if (const char* e = std::getenv("P2PGPU_PLAN_VECTOR")) paths.emplace_back(e);
#ifdef P2PGPU_PLAN_VECTOR_SRC
  paths.emplace_back(P2PGPU_PLAN_VECTOR_SRC);
#endif
  paths.emplace_back("protocol/examples/plan-v1.txt");
  std::map<std::string, std::string> kv;
  for (const auto& path : paths) {
    std::ifstream f(path);
    if (!f) continue;
    std::string line;
    while (std::getline(f, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line.empty() || line[0] == '#') continue;
      const auto eq = line.find('=');
      if (eq == std::string::npos || line.compare(0, eq, "stage") == 0) continue;
      kv[line.substr(0, eq)] = line.substr(eq + 1);
    }
    break;
  }
  return kv;
}

void test_gateway_plan_vector() {
  auto kv = load_plan_vector();
  CHECK(!kv.empty());  // the vector must be found: a missing file is a failure, not a skip
  if (kv.empty()) return;
  std::vector<uint8_t> bytes, canonical;
  CHECK(vec_from_hex(kv["plan_hex"], bytes) && vec_from_hex(kv["canonical_hex"], canonical));
  auto d = decode_plan(bytes);
  CHECK(d.ok());
  if (!d.ok()) return;
  const ExecutionPlan& p = d.value();
  CHECK(p.plan_id == std::stoull(kv["plan_id"]) && p.session_id == std::stoull(kv["session_id"]));
  CHECK(p.gateway_id == kv["gateway_id"] && p.model.name == kv["model_name"] && p.model.digest == kv["model_digest"]);
  CHECK(p.model.layer_count == 16 && p.issued_at_s == std::stoll(kv["issued_at_s"]) &&
        p.expires_at_s == std::stoll(kv["expires_at_s"]));
  CHECK(vec_to_hex(p.nonce.data(), p.nonce.size()) == kv["nonce_hex"]);
  CHECK(p.stages.size() == 2 && p.stages[0].peer_id == "node-a" && p.stages[0].layer_end == 8 &&
        p.stages[1].peer_id == "node-b" && p.stages[1].device_index == 1 && p.stages[1].layer_begin == 8 &&
        p.stages[1].layer_end == 16);
  CHECK(canonical_bytes(p) == canonical && encode_plan(p) == bytes);
  const auto h = plan_hash(p);
  CHECK(vec_to_hex(h.data(), h.size()) == kv["plan_sha256"]);

  Ed25519Verifier v;
  CHECK(v.set_trusted_key(kv["gateway_id"], kv["public_key_hex"]).ok());
  WorkerPolicy tail;
  tail.local_peer_id = "node-b"; tail.local_device_count = 2;
  tail.allowed_digests = {kv["model_digest"]}; tail.trusted_gateways = {kv["gateway_id"]};
  const int64_t now = p.issued_at_s + 1;
  {  // the tail accepts its stage once; a second use is a replay
    PlanReplayCache c;
    auto r = authorize_plan(p, tail, v, c, now);
    CHECK(r.ok() && r.value().index == 1 && r.value().device_index == 1 && r.value().layer_begin == 8);
    CHECK_ERR(authorize_plan(p, tail, v, c, now), PlanReplay);
  }
  {  // the head gets stage 0
    PlanReplayCache c; auto head = tail; head.local_peer_id = "node-a";
    auto r = authorize_plan(p, head, v, c, now);
    CHECK(r.ok() && r.value().index == 0 && r.value().layer_end == 8);
  }
  { PlanReplayCache c; CHECK_ERR(authorize_plan(p, tail, v, c, p.expires_at_s), PlanExpired); }
  {  // the same plan under another pinned key for that gateway id does not verify
    Ed25519Verifier other; CHECK(other.set_trusted_key(kv["gateway_id"], std::string(64, '0')).ok());
    PlanReplayCache c; CHECK_ERR(authorize_plan(p, tail, other, c, now), BadSignature);
  }
  {  // a worker that does not trust this gateway id refuses it
    PlanReplayCache c; auto q = tail; q.trusted_gateways = {"gw-2"};
    CHECK_ERR(authorize_plan(p, q, v, c, now), UntrustedSigner);
  }
  // Every single-bit flip anywhere in the encoded plan (8 per byte) is refused by decode or authorization.
  size_t refused = 0;
  for (size_t i = 0; i < bytes.size(); ++i) {
    for (int bit = 0; bit < 8; ++bit) {
      auto b = bytes; b[i] = static_cast<uint8_t>(b[i] ^ (1u << bit));
      auto dd = decode_plan(b);
      PlanReplayCache c;
      if (!dd.ok() || !authorize_plan(dd.value(), tail, v, c, now).ok()) ++refused;
    }
  }
  CHECK(refused == bytes.size() * 8);
}

// ---------- Control message vectors ----------

// The messages of protocol/examples/control-v1.txt, built from fixed public test values ("name=hex" lines, in file
// order). The key seed is 32 bytes of 0x07: test data, never a real identity.
std::vector<std::pair<std::string, std::string>> build_control_vector() {
  std::array<uint8_t, 32> seed{};
  seed.fill(7);
  auto id = NodeIdentity::from_seed(seed);
  CHECK(id.ok());
  if (!id.ok()) return {};
  ResourcePolicy pol;
  pol.max_vram_bytes = 8ull << 30; pol.max_ram_bytes = 16ull << 30; pol.max_context_tokens = 4096;
  pol.max_concurrent_sessions = 2; pol.max_bandwidth_kbps = 100000; pol.max_cpu_percent = 50; pol.max_gpu_percent = 80;
  Hello h;
  h.node_id = "node-a"; h.public_key = id.value().public_key(); h.compression_mask = kCompNone | kCompZstd | kCompLz4;
  h.tier = 2; h.vram_bytes = 8ull << 30; h.cpu_threads = 8; h.nonce.fill(0x11);
  Challenge c;
  c.compression = kCompZstd; c.server_nonce.fill(0x22);
  auto reg = make_register(id.value(), h, c, pol);
  CHECK(reg.ok());
  if (!reg.ok()) return {};
  Checkpoint k;
  k.session_id = 0x1122334455667788ull; k.layer_begin = 8; k.layer_end = 16;
  k.next_in_seq = 5; k.next_out_seq = 5; k.completed_frames = 4;
  std::vector<uint8_t> tok;  // stage protocol TokenEvent body: position echo, token id
  put_u32(tok, 129); put_u32(tok, 9707);
  const auto hex = [](const std::vector<uint8_t>& v) { return vec_to_hex(v.data(), v.size()); };
  return {{"public_key", hex({h.public_key.begin(), h.public_key.end()})},
          {"hello", hex(encode(h))}, {"challenge", hex(encode(c))}, {"policy", hex(encode_policy(pol))},
          {"register_transcript", hex(register_transcript(h, c, pol))}, {"register", hex(encode(reg.value()))},
          {"register_ack", hex(encode(RegisterAck{true, 5000, 42}))}, {"checkpoint", hex(encode_checkpoint(k))},
          {"stage_token_event", hex(tok)}};
}

// The committed file must hold exactly these bytes, so a changed layout cannot pass unnoticed; tools/control_vectors.py
// checks the same file with an independent encoder written from the protocol text.
void test_control_vector() {
  std::string file;
  for (const std::string& path : {std::string(P2PGPU_CONTROL_VECTOR_SRC), std::string("protocol/examples/control-v1.txt")}) {
    std::ifstream f(path);
    if (!f) continue;
    for (std::string line; std::getline(f, line);) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (!line.empty() && line[0] != '#') file += line + "\n";
    }
    break;
  }
  std::string want;
  std::map<std::string, std::vector<uint8_t>> b;
  for (const auto& [name, hex] : build_control_vector()) {
    want += name + "=" + hex + "\n";
    CHECK(vec_from_hex(hex, b[name]));
  }
  CHECK(file == want);
  if (file != want) std::fprintf(stderr, "control-v1.txt should hold:\n%s", want.c_str());
  auto h = decode_hello(b["hello"]);
  auto c = decode_challenge(b["challenge"]);
  auto r = decode_register(b["register"]);
  CHECK(h.ok() && c.ok() && r.ok() && decode_register_ack(b["register_ack"]).ok() && decode_checkpoint(b["checkpoint"]).ok());
  if (!h.ok() || !c.ok() || !r.ok()) return;
  std::string key;
  for (const auto& [name, hex] : build_control_vector()) if (name == "public_key") key = hex;
  Ed25519Verifier v;
  CHECK(v.set_trusted_key("node-a", key).ok());
  CHECK(verify_register(h.value(), c.value(), r.value(), v).ok());
  // SECURITY: every single-bit change of the signed registration is refused (CWE-345).
  size_t refused = 0;
  for (size_t i = 0; i < b["register"].size() * 8; ++i) {
    auto x = b["register"];
    x[i / 8] = static_cast<uint8_t>(x[i / 8] ^ (1u << (i % 8)));
    auto rr = decode_register(x);
    if (!rr.ok() || !verify_register(h.value(), c.value(), rr.value(), v).ok()) ++refused;
  }
  CHECK(refused == b["register"].size() * 8);
}

// ---------- Prompt verifier tests ----------

void test_prompt_verifier_consistent() {
  PromptVerifier v;
  std::string prompt = "Explain distributed GPU networks in detail with examples";
  std::string response = "Distributed GPU networks allow multiple GPUs to work together "
                         "on AI inference. Examples include pipeline parallelism where "
                         "model layers are split across GPUs.";

  auto r = v.verify(prompt, response, ClusterTier::TIER_1_STANDARD);
  CHECK(r.consistent);
  CHECK(r.confidence > 0.0);
  CHECK(r.prompt_tokens > 0);
  CHECK(r.response_tokens > 0);
}

void test_prompt_verifier_empty_response() {
  PromptVerifier v;
  auto r = v.verify("some prompt", "", ClusterTier::TIER_1_STANDARD);
  CHECK(!r.consistent);
  CHECK(r.confidence == 0.0);
  CHECK(r.hallucination_risk);
}

void test_prompt_verifier_chain() {
  PromptVerifier v;
  std::string prompt = "What is P2P GPU computing?";
  std::vector<std::pair<ClusterTier, std::string>> responses = {
      {ClusterTier::TIER_1_STANDARD, "P2P GPU computing distributes workloads"},
      {ClusterTier::TIER_2_AGGREGATOR, "P2P GPU computing shares GPU resources"},
      {ClusterTier::TIER_4_APEX, "P2P GPU computing enables distributed AI inference across GPU clusters"}};

  auto chain = v.verify_chain(prompt, responses);
  CHECK(!chain.any_drift);
  CHECK(chain.final.consistent);
  CHECK(chain.per_tier.size() == 3);
}

void test_backend_kinds_vendor_neutral() {
  CHECK(parse_backend_kind("cuda") == BackendKind::kCuda);
  CHECK(parse_backend_kind("rocm") == BackendKind::kRocm && parse_backend_kind("hip") == BackendKind::kRocm);
  CHECK(parse_backend_kind("vulkan") == BackendKind::kVulkan && parse_backend_kind("directml") == BackendKind::kCpu);  // no silent DirectML->Vulkan alias
  CHECK(parse_backend_kind("metal") == BackendKind::kMetal);
  CHECK(parse_backend_kind("") == BackendKind::kCpu && parse_backend_kind("cpu") == BackendKind::kCpu);
  CHECK(std::string(backend_kind_name(BackendKind::kRocm)) == "rocm");
}

}  // namespace

int main() {
  test_backend_kinds_vendor_neutral();
  test_framing(); test_tensor(); test_plan_authorization(); test_planner();
  test_session_and_pipeline(); test_credit_window(); test_channel_send_round_trip();
  test_channel_recv_round_trip(); test_compression_none();
  test_compression_zstd_when_available(); test_compression_bomb_protection();
  test_compression_savings(); test_cluster_planner_basic();
  test_cluster_planner_insufficient_capacity(); test_ed25519_verifier_unknown_signer();
  test_ed25519_verifier_bad_signature_length();
  test_ed25519_verifier_invalid_key_hex(); test_prompt_verifier_consistent();
  test_prompt_verifier_empty_response(); test_prompt_verifier_chain();
  test_gateway_plan_vector();
  test_control_vector();
  std::printf("%s: %d checks passed, %d failed\n", g_fail ? "FAIL" : "PASS",
              g_pass, g_fail);
  return g_fail ? 1 : 0;
}
