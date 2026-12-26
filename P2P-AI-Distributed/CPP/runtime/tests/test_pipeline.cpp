// test_pipeline.cpp -- chains of three and more stages and everything built around them.
//
// Purpose: (1) stage chains: same tokens as one process, every refusal travels back signed, hops cannot be skipped;
//   (2) link probes and half-precision activations (stage protocol version 2); (3) adaptive compression;
//   (4) SessionScheduler and TicketLock; (5) checkpoints and recovery on a replacement peer; (6) the link planner;
//   (7) ring collectives; (8) with P2PGPU_TEST_MODEL (and -DP2PGPU_WITH_LLAMA=ON) a real model over three stages, f16
//   activations and a failure in the middle of an answer. Without it (8) prints SKIPPED.
// Trust boundary: none; loopback only, keys generated per run. The plaintext transport is INSECURE -- DEV ONLY; the
//   same chain over mTLS through the real worker loop is in test_mtls.cpp.
// Security: regression cases for CWE-345, CWE-294, CWE-20, CWE-770, CWE-918 (unconfigured next stage) and CWE-354.
#include <sodium.h>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>
#include "p2pgpu/collectives.hpp"
#include "p2pgpu/fair_scheduler.hpp"
#include "p2pgpu/ggml_stage.hpp"
#include "p2pgpu/gguf_inference.hpp"
#include "p2pgpu/link_planner.hpp"
#include "p2pgpu/session_checkpoint.hpp"
#include "p2pgpu/stage_protocol.hpp"

using namespace p2pgpu;
namespace fs = std::filesystem;

static int g_fail = 0, g_pass = 0;
#define CHECK(c) do { if (c) ++g_pass; else { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)
template <class T> static bool failed_with(const Result<T>& r, ErrorCode c) {
  if (!r.ok() && r.error().code != c) std::printf("  got %s (%s)\n", to_string(r.error().code), r.error().detail.c_str());
  return !r.ok() && r.error().code == c;
}

#include "stage_test_rig.hpp"
using namespace p2pgpu_test;

// One worker node: accepts `accepts` connections one after the other and serves each with one StageServer.
struct Node {
  PlainTcpListener l;
  uint16_t port = 0;
  Status result = Ok();
  std::atomic<uint64_t> steps{0};
  std::thread th;
  Node(const Rig& r, const std::string& peer, StageCompute* c, const std::map<std::string, uint16_t>& next = {},
       const std::function<void(StageServerConfig&)>& tweak = nullptr, int accepts = 1) {
    port = l.listen("127.0.0.1", 0).value();
    StageServerConfig cfg = r.server_cfg(c, 0);
    cfg.policy.local_peer_id = peer;
    cfg.identity = &r.key_of(peer);
    if (!next.empty()) {
      cfg.connect_next = [next, lim = cfg.limits](const ExecutionPlan& p, const StageAssignment& n) -> Result<Channel> {
        auto it = next.find(n.peer_id);
        if (it == next.end()) return Err(ErrorCode::NotAssigned, "next");
        auto t = std::make_unique<PlainTcpTransport>();
        if (auto s = t->connect("127.0.0.1", it->second, 2000); !s.ok()) return s.error();
        return Channel(std::move(t), p.session_id, stage_max_payload(lim));
      };
    }
    if (tweak) tweak(cfg);
    th = std::thread([this, cfg, accepts] {
      StageServer srv(cfg);
      for (int i = 0; i < accepts; ++i) {
        auto c2 = l.accept(4000);
        if (!c2.ok()) { result = c2.error(); return; }
        Channel ch(std::move(c2.value()), 0, stage_max_payload(cfg.limits));
        result = srv.serve_session(ch);
        steps = srv.steps_served();
        ch.close();
      }
    });
  }
  void join() { if (th.joinable()) th.join(); }
  ~Node() { join(); }
};

static Result<StageGeneration> head_run(const Rig& r, uint16_t port, const ExecutionPlan& p, StageCompute* hc,
                                        const std::vector<int32_t>& prompt, uint32_t n,
                                        const std::function<void(StageHeadConfig&)>& tweak = nullptr, StageLink** link = nullptr,
                                        std::unique_ptr<StageHead>* keep = nullptr,
                                        const std::function<bool(int32_t)>& eos = [](int32_t) { return false; }) {
  auto t = std::make_unique<PlainTcpTransport>();
  if (auto s = t->connect("127.0.0.1", port, 2000); !s.ok()) return s.error();
  auto cfg = r.head_cfg(hc, p);
  if (tweak) tweak(cfg);
  Channel ch(std::move(t), p.session_id, stage_max_payload(cfg.limits));
  auto head = std::make_unique<StageHead>(cfg);
  auto g = head->generate(ch, prompt, n, eos);
  if (link && keep) { *link = head->link(); *keep = std::move(head); }
  return g;
}

static const std::vector<int32_t> kPrompt{5, 9, 2, 40};

static void test_chains() {
  Rig r;
  {  // three stages
    MockStage h(0, 1), m(1, 3), t(3, 4);
    Node tail(r, "node-c", &t);
    Node mid(r, "node-b", &m, {{"node-c", tail.port}});
    auto g = head_run(r, mid.port, r.chain_plan(1, 11, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 8);
    mid.join(); tail.join();
    CHECK(g.ok() && g.value().tokens == chain_reference(kPrompt, 8, {0, 1, 3, 4}));
    CHECK(g.ok() && g.value().tokens != local_reference(kPrompt, 8));  // the middle stage really computed
    CHECK(mid.result.ok() && tail.result.ok());
    CHECK(mid.steps == 8 && tail.steps == 8);
  }
  {  // replay_from: the kept tokens of a resumed answer go one per frame; the answer is the same
    MockStage h(0, 1), m(1, 3), t(3, 4);
    Node tail(r, "node-c", &t);
    Node mid(r, "node-b", &m, {{"node-c", tail.port}});
    auto g = head_run(r, mid.port, r.chain_plan(6, 16, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 3,
                      [](StageHeadConfig& c) { c.replay_from = 2; });
    mid.join(); tail.join();
    CHECK(g.ok() && g.value().tokens == chain_reference(kPrompt, 3, {0, 1, 3, 4}));
    CHECK(tail.steps == 1 + 2 + 2);  // two prompt tokens together, two alone, two generated ones
  }
  {  // four stages, one layer each; each middle dials only its own successor
    MockStage h(0, 1), m1(1, 2), m2(2, 3), t(3, 4);
    Node tail(r, "node-d", &t);
    Node c(r, "node-c", &m2, {{"node-d", tail.port}});
    Node b(r, "node-b", &m1, {{"node-c", c.port}});
    auto g = head_run(r, b.port, r.chain_plan(2, 12, {"node-a", "node-b", "node-c", "node-d"}, {0, 1, 2, 3, 4}), &h, kPrompt, 6);
    b.join(); c.join(); tail.join();
    CHECK(g.ok() && g.value().tokens == chain_reference(kPrompt, 6, {0, 1, 2, 3, 4}));
    CHECK(b.result.ok() && c.result.ok() && tail.result.ok());
  }
  {  // a middle stage without a configured next stage refuses, and no session starts
    MockStage h(0, 1), m(1, 3);
    Node mid(r, "node-b", &m);
    auto g = head_run(r, mid.port, r.chain_plan(3, 13, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 2,
                      [](StageHeadConfig& c) { c.recv_timeout_ms = 1000; });
    mid.join();
    CHECK(!g.ok() && failed_with(mid.result, ErrorCode::InvalidArgument));
  }
  {  // SECURITY (CWE-918): the plan names a next peer the operator did not configure
    MockStage h(0, 1), m(1, 3);
    Node mid(r, "node-b", &m, {{"node-d", 1}});
    auto g = head_run(r, mid.port, r.chain_plan(4, 14, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 2);
    mid.join();
    CHECK(failed_with(g, ErrorCode::NotAssigned));  // the signed reason reached the head
  }
  {  // SECURITY (CWE-345): the head cannot skip the middle stage and drive the tail itself
    MockStage h(0, 1), t(3, 4);
    Node tail(r, "node-c", &t);
    auto g = head_run(r, tail.port, r.chain_plan(5, 15, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 2);
    tail.join();
    CHECK(!g.ok() && failed_with(tail.result, ErrorCode::BadSignature) && tail.steps == 0);
  }
  {  // a peer listed twice is refused by the worker
    MockStage h(0, 1), m(1, 3), t(3, 4);
    Node mid(r, "node-b", &m, {{"node-a", 1}});
    auto g = head_run(r, mid.port, r.chain_plan(6, 16, {"node-a", "node-b", "node-a"}, {0, 1, 3, 4}), &h, kPrompt, 2);
    mid.join();
    CHECK(!g.ok() && failed_with(mid.result, ErrorCode::InvalidPlan) && mid.steps == 0);
  }
  {  // the tail refuses the model: its reason arrives at the head through the middle stage, before any compute
    MockStage h(0, 1), m(1, 3), t(3, 4);
    Node tail(r, "node-c", &t, {}, [](StageServerConfig& c) { c.policy.allowed_digests = {std::string(64, 'b')}; });
    Node mid(r, "node-b", &m, {{"node-c", tail.port}});
    auto g = head_run(r, mid.port, r.chain_plan(7, 17, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 2);
    mid.join(); tail.join();
    CHECK(failed_with(g, ErrorCode::ModelNotAllowed) && mid.steps == 0 && tail.steps == 0);
  }
  {  // cancel by the head frees both stages at once instead of leaving the tail to its timeout
    MockStage h(0, 1), m(1, 3), t(3, 4);
    Node tail(r, "node-c", &t);
    Node mid(r, "node-b", &m, {{"node-c", tail.port}});
    int polls = 0;
    const auto t0 = std::chrono::steady_clock::now();
    auto g = head_run(r, mid.port, r.chain_plan(8, 18, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 50,
                      [&](StageHeadConfig& c) { c.cancel_requested = [&] { return ++polls > 4; }; });
    mid.join(); tail.join();
    CHECK(g.ok() && g.value().cancelled && mid.result.ok() && tail.result.ok());
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(2000));
  }
}

static void v2(StageHeadConfig& c) { c.negotiate_version = true; c.protocol_min = 1; c.protocol_max = 2; }
static void tail_v2(StageServerConfig& c) { c.protocol_max = 2; }

static void test_probe_and_f16() {
  Rig r;
  // binary16: every finite half survives a round trip; rounding matches the nearest representable value
  bool ok = true;
  for (uint32_t i = 0; i < 0x10000; ++i) {
    const auto h = static_cast<uint16_t>(i);
    if ((h & 0x7C00) == 0x7C00) continue;
    ok = ok && float_to_half(half_to_float(h)) == h;
  }
  CHECK(ok);
  bool nearest = true;
  for (uint32_t i = 0; i < 200000; ++i) {
    const float f = std::ldexp(static_cast<float>(randombytes_uniform(1u << 24)) / 8388608.0f - 1.0f, static_cast<int>(randombytes_uniform(40)) - 24);
    if (std::fabs(f) > 65504.0f) continue;
    const uint16_t h = float_to_half(f);
    const float e = std::fabs(half_to_float(h) - f);
    const uint16_t mag = h & 0x7FFF, sg = h & 0x8000;
    if (mag > 0) nearest = nearest && e <= std::fabs(half_to_float(static_cast<uint16_t>(sg | (mag - 1))) - f);
    if (mag < 0x7BFF) nearest = nearest && e <= std::fabs(half_to_float(static_cast<uint16_t>(sg | (mag + 1))) - f);
  }
  CHECK(nearest);
  CHECK(float_to_half(65504.0f) == 0x7BFF && float_to_half(65520.0f) == 0x7C00 && float_to_half(-0.0f) == 0x8000);
  CHECK(encode_activation_f16(0, 1, 2, {1.0f, 70000.0f}).empty());  // does not fit: the caller sends f32
  {
    StageLimits lim;
    auto b = encode_activation_f16(3, 2, 4, {1, 2, 3, 4, 5, 6, 7, -8});
    auto d = decode_activation_f16(b, lim);
    CHECK(d.ok() && d.value().n_past == 3 && d.value().hidden == (std::vector<float>{1, 2, 3, 4, 5, 6, 7, -8}));
    b.pop_back();
    CHECK(!decode_activation_f16(b, lim).ok());
    CHECK(!decode_activation_f16({}, lim).ok());
    b.back() = 0x7C;  // big-endian 0x7C00: the last value becomes infinity
    b.push_back(0);
    CHECK(b.size() == 13 + 16);
    CHECK(!decode_activation_f16(b, lim).ok());
    std::vector<uint8_t> big{kActivationF16Tag, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F, 8, 0, 0, 0};
    CHECK(!decode_activation_f16(big, lim).ok());  // absurd n_tokens, refused before allocating (CWE-770)
  }
  {  // probe and f16 over a three-stage chain; every hop sends half the bytes
    MockStage h(0, 1), m(1, 3), t(3, 4);
    Node tail(r, "node-c", &t, {}, tail_v2);
    Node mid(r, "node-b", &m, {{"node-c", tail.port}}, [](StageServerConfig& c) { c.protocol_max = 2; c.next_f16 = true; });
    LinkMetrics lm;
    StageLink* link = nullptr;
    std::unique_ptr<StageHead> keep;
    auto g = head_run(r, mid.port, r.chain_plan(20, 30, {"node-a", "node-b", "node-c"}, {0, 1, 3, 4}), &h, kPrompt, 8,
                      [&](StageHeadConfig& c) { v2(c); c.activation_f16 = true; c.probe_link = true; c.on_link = [&](const LinkMetrics& x) { lm = x; }; },
                      &link, &keep);
    mid.join(); tail.join();
    CHECK(g.ok() && g.value().tokens == chain_reference(kPrompt, 8, {0, 1, 3, 4}));
    CHECK(link && link->negotiated_version() == 2 && link->f16_frames_sent() == 8);
    CHECK(link && link->activation_bytes_sent() < link->activation_bytes_original() * 2 / 3);
    CHECK(validate_link(lm).ok() && lm.samples == 8 && lm.rtt_us < 1'000'000);
#ifdef __linux__
    CHECK(lm.loss_known);
#endif
  }
  {  // a version 1 peer: no probe, f32, same answer
    MockStage h(0, 2), t(2, 4);
    Node tail(r, "node-b", &t);
    bool measured = false;
    StageLink* link = nullptr;
    std::unique_ptr<StageHead> keep;
    auto g = head_run(r, tail.port, r.plan(21, 31, 4, 2, Rig::digest()), &h, kPrompt, 4,
                      [&](StageHeadConfig& c) { v2(c); c.activation_f16 = true; c.probe_link = true; c.on_link = [&](const LinkMetrics&) { measured = true; }; },
                      &link, &keep);
    tail.join();
    CHECK(g.ok() && g.value().tokens == local_reference(kPrompt, 4) && !measured && link->f16_frames_sent() == 0);
  }
  {  // SECURITY: the tail stops a peer that probes without end (CWE-400), and a version 1 session has no probes at all
    MockStage t(2, 4);
    Node tail(r, "node-b", &t, {}, tail_v2, 2);
    for (uint16_t vmax : {uint16_t{2}, uint16_t{1}}) {
      auto p = r.plan(22u + vmax, 32u + vmax, 4, 2, Rig::digest());
      auto tr = std::make_unique<PlainTcpTransport>();
      CHECK(tr->connect("127.0.0.1", tail.port, 2000).ok());
      StageLinkConfig lc;
      lc.plan = p; lc.verifier = &r.ver; lc.identity = &r.a; lc.allow_plaintext_dev_only = true; lc.recv_timeout_ms = 2000;
      lc.negotiate_version = true; lc.protocol_max = vmax;
      Channel ch(std::move(tr), p.session_id, stage_max_payload(lc.limits));
      StageLink link(lc);
      CHECK(link.open(ch).ok());
      if (vmax == 1) { CHECK(failed_with(link.probe(ch), ErrorCode::UnsupportedVersion)); (void)link.close(ch); continue; }
      const auto ph = plan_hash(p);
      Result<Frame> last = Err(ErrorCode::Truncated, "");
      uint32_t answered = 0;
      for (uint64_t seq = 1; seq < 100; ++seq) {  // by hand: StageLink itself would stop earlier
        if (!ch.send_frame(MsgType::Heartbeat, seq, seal_message(r.a, StageDir::HeadToTail, MsgType::Heartbeat, p.session_id, seq, ph, {1})).ok()) break;
        last = ch.recv_frame(2000);
        if (!last.ok() || last.value().header.type != MsgType::Heartbeat) break;
        ++answered;
      }
      CHECK(answered == kMaxProbeFrames && last.ok() && last.value().header.type == MsgType::Error);
    }
  }
  {  // probe arithmetic
    auto m = summarize_probes({1000, 1200, 900, 1100}, {11900, 10900}, 1'250'000);
    CHECK(m.ok() && m.value().rtt_us == 900 && m.value().bandwidth_kbps == 1'000'000 && m.value().jitter_us == 233);
    CHECK(summarize_probes({1000}, {500}, 1000).ok());  // faster than the small probe: clamped, no wrap-around
    CHECK(!summarize_probes({}, {1}, 1).ok() && !summarize_probes({1}, {1}, 0).ok());
    CHECK(!validate_link({}).ok());
  }
}

static void test_adaptive() {
  // Compressible data on a slow link: a codec wins. The same data on a very fast link: none wins.
  auto settle = [](uint64_t kbps, double lz4_us, double zstd_us, size_t lz4_out, size_t zstd_out) {
    AdaptiveCompressor a(kbps);
    CompressionAlgorithm last = CompressionAlgorithm::NONE;
    for (int i = 0; i < 20; ++i) {
      last = a.pick(100000);
      if (last == CompressionAlgorithm::LZ4) a.observe(last, 100000, lz4_out, lz4_us);
      if (last == CompressionAlgorithm::ZSTD) a.observe(last, 100000, zstd_out, zstd_us);
    }
    return last;
  };
  CHECK(settle(10'000, 100, 500, 60000, 40000) == CompressionAlgorithm::ZSTD);
  CHECK(settle(2'000'000, 100, 500, 60000, 40000) == CompressionAlgorithm::LZ4);
  CHECK(settle(40'000'000, 100, 500, 60000, 40000) == CompressionAlgorithm::NONE);
  CHECK(settle(10'000, 100, 500, 100000, 99900) == CompressionAlgorithm::NONE);  // incompressible
  {  // losers are measured again, so a change is noticed
    AdaptiveCompressor a(10'000);
    uint32_t lz4 = 0;
    for (uint32_t i = 0; i < 4 * AdaptiveCompressor::kReprobeEvery; ++i) {
      auto c = a.pick(100000);
      if (c == CompressionAlgorithm::LZ4) { ++lz4; a.observe(c, 100000, 90000, 100); }
      if (c == CompressionAlgorithm::ZSTD) a.observe(c, 100000, 40000, 500);
    }
    CHECK(lz4 >= 2 && lz4 <= 4);
  }
  {  // end to end: same tokens, and a tail that did not announce compression never receives a compressed frame
    Rig r;
    for (bool accept : {true, false}) {
      MockStage h(0, 2), t(2, 4);
      Node tail(r, "node-b", &t, {}, [&](StageServerConfig& c) { c.accept_activation_compression = accept; });
      StageLink* link = nullptr;
      std::unique_ptr<StageHead> keep;
      std::vector<int32_t> prompt(200, 7);
      auto g = head_run(r, tail.port, r.plan(accept ? 40 : 41, accept ? 50 : 51, 4, 2, Rig::digest()), &h, prompt, 4,
                        [](StageHeadConfig& c) { c.adaptive_compression = true; c.activation_compression_min_bytes = 16; }, &link, &keep);
      tail.join();
      CHECK(g.ok() && g.value().tokens == local_reference(prompt, 4));
      CHECK(link->compression_negotiated() == accept && (link->compressed_frames_sent() > 0) == accept);
    }
  }
}

static void test_scheduler() {
  using S = SessionScheduler;
  {  // a peer with many waiting sessions does not starve another
    S s({8, 0, 1000});
    for (uint64_t i = 1; i <= 4; ++i) CHECK(s.admit(i, "busy", 0) == S::Admission::Queued);
    CHECK(s.admit(5, "busy", 0) == S::Admission::PeerShareFull);  // half of the queue at most
    CHECK(s.admit(6, "quiet", 0) == S::Admission::Queued);
    CHECK(s.next() == 1u);
    CHECK(s.next() == 6u);  // quiet has no running session: it goes before busy's older ones
    s.finished("busy"); s.finished("quiet");
    CHECK(s.next() == 2u);  // both idle again: least recently started first
    s.finished("busy");
    CHECK(s.next() == 3u && s.waiting() == 1);
  }
  {  // cap per peer, queue bound, expiry
    S s({2, 1, 100});
    CHECK(s.admit(1, "a", 0, true) == S::Admission::Queued && s.next() == 1u);
    CHECK(s.admit(2, "a", 10) == S::Admission::Queued);
    CHECK(!s.next().has_value());  // a is at its cap
    CHECK(s.admit(3, "b", 50) == S::Admission::Queued && s.admit(4, "c", 50) == S::Admission::QueueFull);
    CHECK(s.next() == 3u);
    CHECK(s.expire(110).empty() && s.expire(111) == std::vector<uint64_t>{2} && s.waiting() == 0);
    S none({0, 0, 100});
    CHECK(none.admit(1, "a", 0) == S::Admission::QueueFull);
  }
  {  // TicketLock: two threads that both want the lock all the time alternate strictly once both are waiting
    TicketLock m;
    std::vector<int> order;
    std::atomic<int> ready{0};
    auto work = [&](int id) {
      ++ready;
      while (ready < 2) std::this_thread::yield();
      for (int i = 0; i < 200; ++i) {
        std::lock_guard<TicketLock> lk(m);
        order.push_back(id);
        std::this_thread::sleep_for(std::chrono::microseconds(100));  // the other one queues up meanwhile
      }
    };
    std::thread a(work, 0), b(work, 1);
    a.join(); b.join();
    int longest = 0, run = 0;
    size_t first_other = 0;
    while (first_other < order.size() && order[first_other] == order[0]) ++first_other;
    for (size_t i = first_other + 1; i < order.size() && i < 300; ++i) {
      run = order[i] == order[i - 1] ? run + 1 : 0;
      longest = std::max(longest, run);
    }
    CHECK(order.size() == 400 && longest <= 3);  // a plain mutex gives runs of dozens; a few allow for a paused thread
  }
}

// A stage that fails after `good` steps, as a crashed or unplugged node does.
struct DyingStage : MockStage {
  int left;
  DyingStage(uint32_t b, uint32_t e, int good) : MockStage(b, e), left(good) {}
  Result<StageOutput> run(const StageInput& in) override {
    if (left-- <= 0) return Err(ErrorCode::DeviceInvalid, "gone");
    return MockStage::run(in);
  }
};

static void test_checkpoint() {
  if (sodium_init() < 0) return;
  CheckpointKey key, other;
  randombytes_buf(key.k.data(), 32);
  randombytes_buf(other.k.data(), 32);
  SessionCheckpoint c{std::string(64, 'a'), 20, {5, 9, 2}, {7, 8}};
  auto s = seal_checkpoint(c, key);
  CHECK(s.ok());
  auto back = open_checkpoint(s.value(), key);
  CHECK(back.ok() && back.value().prompt == c.prompt && back.value().generated == c.generated && back.value().max_new_tokens == 20 && back.value().model_digest == c.model_digest);
  CHECK(failed_with(open_checkpoint(s.value(), other), ErrorCode::BadSignature));
  bool all = true;
  for (size_t i = 0; i < s.value().size(); ++i) {  // SECURITY: every single changed byte is noticed (CWE-354)
    auto t = s.value();
    t[i] ^= 1;
    all = all && !open_checkpoint(t, key).ok();
  }
  for (size_t n = 0; n < s.value().size(); ++n) all = all && !open_checkpoint({s.value().begin(), s.value().begin() + static_cast<std::ptrdiff_t>(n)}, key).ok();
  CHECK(all);
  CHECK(seal_checkpoint(c, key).value() != s.value());  // fresh nonce
  CHECK(!seal_checkpoint({"xyz", 20, {1}, {}}, key).ok() && !seal_checkpoint({c.model_digest, 20, {}, {}}, key).ok());
  CHECK(!seal_checkpoint({c.model_digest, 1, {1}, {1, 2}}, key).ok() && !seal_checkpoint({c.model_digest, 5, {-1}, {}}, key).ok());

  // SECURITY: a fresh random directory, not a predictable temp path (CWE-377).
  const fs::path dir = fs::temp_directory_path() / ("p2pckpt-" + std::to_string(randombytes_random()) + std::to_string(randombytes_random()));
  CHECK(fs::create_directory(dir));
  const std::string file = (dir / "s.ckpt").string();
  CHECK(write_checkpoint_file(file, s.value()).ok() && write_checkpoint_file(file, s.value()).ok());  // replaces
  CHECK(fs::file_size(file) == s.value().size());
  CHECK(std::distance(fs::directory_iterator(dir), fs::directory_iterator()) == 1);  // no temporary file left
#ifndef _WIN32
  CHECK((fs::status(file).permissions() & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
#endif
  CHECK(!write_checkpoint_file((dir / "no" / "s").string(), s.value()).ok());
  fs::remove_all(dir);

  // Recovery: the tail dies in the middle of the answer; node-c replaces node-b, with other layer cuts and one more
  // stage. The user sees every token exactly once and the same answer as without the failure.
  Rig r;
  const auto want = chain_reference(kPrompt, 12, {0, 2, 4});
  {
    MockStage h(0, 2), t2(2, 4);
    DyingStage t1(2, 4, 5);
    Node first(r, "node-b", &t1), second(r, "node-c", &t2);
    const std::vector<ExecutionPlan> plans{r.chain_plan(60, 70, {"node-a", "node-b"}, {0, 2, 4}), r.chain_plan(61, 71, {"node-a", "node-c"}, {0, 2, 4})};
    SessionCheckpoint ck{Rig::digest(), 12, kPrompt, {}};
    std::vector<int32_t> seen;
    std::vector<std::string> events;
    uint32_t saves = 0;
    RecoveryConfig rc;
    rc.max_attempts = 2; rc.checkpoint_every = 2;
    rc.on_token = [&](int32_t t) { seen.push_back(t); };
    rc.on_event = [&](const std::string& e) { events.push_back(e); };
    rc.save = [&](const SessionCheckpoint&) -> Status { ++saves; return Ok(); };
    auto g = generate_with_recovery(ck, rc, [&](uint32_t a, const std::vector<int32_t>& p, uint32_t n, const std::function<void(int32_t)>& on) {
      return head_run(r, a == 0 ? first.port : second.port, plans[a], &h, p, n, [&](StageHeadConfig& cfg) { cfg.on_token = on; });
    });
    first.join(); second.join();
    CHECK(g.ok() && g.value().tokens == want && seen == want);
    CHECK(events.size() == 1 && events[0] == "event=session_lost attempt=1 code=DeviceInvalid tokens_kept=5");
    CHECK(saves >= 5);
  }
  {  // no replacement left: the error is returned and the checkpoint keeps what was produced; a later process resumes
    MockStage h(0, 2);
    DyingStage t1(2, 4, 4);
    Node first(r, "node-b", &t1);
    SessionCheckpoint ck{Rig::digest(), 12, kPrompt, {}};
    RecoveryConfig rc;
    rc.max_attempts = 1;
    auto g = generate_with_recovery(ck, rc, [&](uint32_t, const std::vector<int32_t>& p, uint32_t n, const std::function<void(int32_t)>& on) {
      return head_run(r, first.port, r.chain_plan(62, 72, {"node-a", "node-b"}, {0, 2, 4}), &h, p, n, [&](StageHeadConfig& cfg) { cfg.on_token = on; });
    });
    first.join();
    CHECK(failed_with(g, ErrorCode::DeviceInvalid) && ck.generated.size() == 4);
    CHECK(std::equal(ck.generated.begin(), ck.generated.end(), want.begin()));
    auto moved = open_checkpoint(seal_checkpoint(ck, key).value(), key);
    CHECK(moved.ok());
    MockStage hh(0, 2), tt(2, 4);
    Node next(r, "node-d", &tt);
    auto g2 = generate_with_recovery(moved.value(), rc, [&](uint32_t, const std::vector<int32_t>& p, uint32_t n, const std::function<void(int32_t)>& on) {
      return head_run(r, next.port, r.chain_plan(63, 73, {"node-a", "node-d"}, {0, 2, 4}), &hh, p, n, [&](StageHeadConfig& cfg) { cfg.on_token = on; });
    });
    next.join();
    CHECK(g2.ok() && g2.value().tokens == want);
    // A finished checkpoint starts no session at all.
    auto g3 = generate_with_recovery(moved.value(), rc, [&](uint32_t, const std::vector<int32_t>&, uint32_t, const std::function<void(int32_t)>&) -> Result<StageGeneration> {
      return Err(ErrorCode::InvalidTransition, "must not run");
    });
    CHECK(g3.ok() && g3.value().tokens == want);
  }
  {  // bounds
    SessionCheckpoint ck{Rig::digest(), 12, kPrompt, {}};
    RecoveryConfig rc;
    rc.max_attempts = kMaxRecoveryAttempts + 1;
    CHECK(!generate_with_recovery(ck, rc, [](uint32_t, const std::vector<int32_t>&, uint32_t, const std::function<void(int32_t)>&) -> Result<StageGeneration> { return StageGeneration{}; }).ok());
    rc.max_attempts = 1;
    auto g = generate_with_recovery(ck, rc, [](uint32_t, const std::vector<int32_t>&, uint32_t n, const std::function<void(int32_t)>& on) -> Result<StageGeneration> {
      for (uint32_t i = 0; i < n + 50; ++i) on(1);  // a session that delivers more than asked for
      return StageGeneration{};
    });
    CHECK(g.ok() && g.value().tokens.size() == 12);
  }
}

static void test_planner() {
  const LinkMetrics lan{940'000, 300, 40, 0, true, 8}, wifi{200'000, 4000, 3000, 2000, true, 8},
      wan{50'000, 40'000, 5000, 1000, true, 8}, sat{20'000, 600'000, 50'000, 10'000, true, 8};
  LinkPlannerInput in;
  in.layer_count = 40;
  in.bytes_per_layer = 1ull << 30;
  in.n_embd = 4096;
  in.devices = {{"head", 0, 24ull << 30, 500}, {"near", 0, 24ull << 30, 500}, {"far", 0, 80ull << 30, 200}};
  in.links = {{{0, 1}, lan}, {{0, 2}, wan}, {{1, 2}, wan}};
  auto p = plan_over_links(in);
  CHECK(p.ok() && p.value().stages.size() == 2 && p.value().stages[1].peer_id == "near");  // LAN beats the faster far card
  if (p.ok()) {
    uint32_t at = 0;
    for (auto& s : p.value().stages) { CHECK(s.layer_begin == at && s.layer_end > at && s.layer_end - s.layer_begin <= 22); at = s.layer_end; }
    CHECK(at == 40);
  }
  in.devices[1].free_vram_bytes = 4ull << 30;  // near is too small now: the far one is needed
  p = plan_over_links(in);
  CHECK(p.ok() && p.value().stages.size() >= 2);
  bool far = false;
  if (p.ok()) for (auto& s : p.value().stages) far = far || s.peer_id == "far";
  CHECK(far);
  in.max_token_ms = 40;
  CHECK(failed_with(plan_over_links(in), ErrorCode::LatencyTooHigh));  // impractical: refused with a reason
  in.max_token_ms = 1000;
  in.devices[0].free_vram_bytes = 100ull << 30;
  p = plan_over_links(in);
  CHECK(p.ok() && p.value().stages.size() == 1 && p.value().network_ms == 0);  // fits on the head: no hop at all
  in.devices[0].free_vram_bytes = 24ull << 30;
  // Order: head-near-far over good links instead of head-far-near over a satellite link.
  in.devices[1].free_vram_bytes = 10ull << 30;
  in.devices[2].free_vram_bytes = 16ull << 30;
  in.links = {{{0, 1}, lan}, {{0, 2}, sat}, {{1, 2}, wifi}};
  p = plan_over_links(in);
  CHECK(p.ok() && p.value().stages.size() == 3 && p.value().stages[1].peer_id == "near" && p.value().stages[2].peer_id == "far");
  in.links[{1, 2}].loss_ppm = 60'000;  // too lossy to use; the satellite path is what is left
  in.links[{0, 2}].loss_ppm = 60'000;
  CHECK(failed_with(plan_over_links(in), ErrorCode::InsufficientCapacity));
  // Loss and jitter cost time.
  CHECK(hop_us(wan, 100000) > hop_us({50'000, 40'000, 5000, 0, true, 8}, 100000) && hop_us(wifi, 1000) > 4000 + 3000);
  // SECURITY: nonsense input is refused, never planned with.
  auto bad = in;
  bad.links[{0, 1}] = {};
  CHECK(!plan_over_links(bad).ok());
  bad = in; bad.devices[1].us_per_layer_token = std::nan("");
  CHECK(!plan_over_links(bad).ok());
  bad = in; bad.devices[2].peer_id = "near";
  CHECK(!plan_over_links(bad).ok());
  bad = in; bad.links[{2, 1}] = lan;
  CHECK(!plan_over_links(bad).ok());
  bad = in; bad.devices.resize(8, bad.devices[0]);
  CHECK(!plan_over_links(bad).ok());
}

static void test_collectives() {
  for (uint32_t n : {2u, 3u, 4u}) {
    std::vector<PlainTcpListener> ls(n);
    std::vector<uint16_t> ports(n);
    for (uint32_t i = 0; i < n; ++i) ports[i] = ls[i].listen("127.0.0.1", 0).value();
    std::vector<std::vector<float>> data(n), gathered(n);
    std::vector<Status> st(n, Ok());
    std::vector<std::thread> th;
    const size_t len = 300001;  // not divisible, and larger than the socket buffers: would deadlock without threads
    for (uint32_t i = 0; i < n; ++i)
      th.emplace_back([&, i] {
        PlainTcpTransport next;
        if (auto s = next.connect("127.0.0.1", ports[(i + 1) % n], 3000); !s.ok()) { st[i] = s.error(); return; }
        auto prev = ls[i].accept(3000);
        if (!prev.ok()) { st[i] = prev.error(); return; }
        data[i].resize(len);
        for (size_t k = 0; k < len; ++k) data[i][k] = static_cast<float>((k % 1000) * (i + 1));
        RingComm ring(i, n, &next, prev.value().get());
        st[i] = ring.all_reduce(data[i]);
        if (!st[i].ok()) return;
        gathered[i].assign(10, -1.f);
        for (size_t k = ring.begin(i, 10); k < ring.end(i, 10); ++k) gathered[i][k] = static_cast<float>(k);
        st[i] = ring.all_gather(gathered[i]);
      });
    for (auto& t : th) t.join();
    bool ok = true;
    for (uint32_t i = 0; i < n; ++i) {
      ok = ok && st[i].ok() && data[i].size() == len && gathered[i].size() == 10;
      for (size_t k = 0; ok && k < len; ++k) ok = data[i][k] == static_cast<float>((k % 1000) * (n * (n + 1) / 2));
      for (size_t k = 0; ok && k < 10; ++k) ok = gathered[i][k] == static_cast<float>(k);
    }
    CHECK(ok);
  }
  std::vector<float> d(4);
  CHECK(!RingComm(0, 1, nullptr, nullptr).all_reduce(d).ok());
}

static void test_real_model() {
  const char* mp = std::getenv("P2PGPU_TEST_MODEL");
  const char* sh = std::getenv("P2PGPU_TEST_MODEL_SHA256");
  if (!llama_build_info().llama_enabled || !mp || !*mp || !sh) {
    std::printf("SKIPPED real three-stage model test: needs llama.cpp, P2PGPU_TEST_MODEL and P2PGPU_TEST_MODEL_SHA256\n");
    return;
  }
  const std::string sha = sh;
  auto tok = LlamaTokenizer::load(mp);
  auto L = ggml_stage_layer_count(mp, sha, 8ull << 30);
  CHECK(tok.ok() && L.ok());
  if (!tok.ok() || !L.ok()) return;
  const uint32_t N = L.value(), x = N / 3, y = 2 * N / 3;
  auto load = [&](uint32_t b, uint32_t e) {
    GgmlStageConfig c;
    c.model = mp; c.layer_begin = b; c.layer_end = e; c.n_ctx = 256; c.expected_sha256 = sha; c.n_threads = 2;
    return GgmlStageExecutor::load(c);
  };
  auto h = load(0, x), m = load(x, y), t = load(y, N), rest = load(x, N);
  for (auto* e : {&h, &m, &t, &rest})
    if (!e->ok()) std::printf("  load: %s %s\n", to_string(e->error().code), e->error().detail.c_str());
  CHECK(h.ok() && m.ok() && t.ok() && rest.ok());
  if (!h.ok() || !m.ok() || !t.ok() || !rest.ok()) return;
  const auto prompt = tok.value()->tokenize("The capital of France is").value();
  Rig r;
  auto lim = [&](auto& c) { c.limits.max_ctx = 256; c.recv_timeout_ms = 20000; };
  auto srv = [&](StageServerConfig& c) { lim(c); c.policy.allowed_digests = {sha}; c.protocol_max = 2; };
  const std::vector<std::string> abc{"node-a", "node-b", "node-c"};
  const std::vector<uint32_t> cuts{0, x, y, N};
  std::vector<int32_t> two, three, f16;
  auto text = [&](const std::vector<int32_t>& v) { std::string s; for (int32_t k : v) s += tok.value()->piece(k); return s; };
  {
    Node tail(r, "node-b", rest.value().get(), {}, srv);
    auto g = head_run(r, tail.port, r.chain_plan(80, 90, {"node-a", "node-b"}, {0, x, N}, sha), h.value().get(), prompt, 12, [&](StageHeadConfig& c) { lim(c); });
    CHECK(g.ok());
    if (g.ok()) two = g.value().tokens;
  }
  for (bool half : {false, true}) {
    Node tail(r, "node-c", t.value().get(), {}, srv);
    Node mid(r, "node-b", m.value().get(), {{"node-c", tail.port}}, [&](StageServerConfig& c) { srv(c); c.next_f16 = half; });
    auto g = head_run(r, mid.port, r.chain_plan(81u + half, 91u + half, abc, cuts, sha), h.value().get(), prompt, 12,
                      [&](StageHeadConfig& c) { lim(c); v2(c); c.activation_f16 = half; });
    CHECK(g.ok());
    if (g.ok()) (half ? f16 : three) = g.value().tokens;
  }
  CHECK(two.size() == 12 && three == two);
  CHECK(f16.size() == 12);
  std::printf("real model, layers [0,%u) [%u,%u) [%u,%u): three stages \"%s\"; f16 activations %s\n", x, x, y, y, N,
              text(three).c_str(), f16 == two ? "gave the same tokens" : "gave other tokens (allowed, lossy)");
  {  // the tail disappears after 5 steps; one node that holds both remaining ranges takes over
    struct Dying : StageCompute {
      StageCompute* c; int left = 5;
      explicit Dying(StageCompute* cc) : c(cc) {}
      uint32_t layer_begin() const override { return c->layer_begin(); }
      uint32_t layer_end() const override { return c->layer_end(); }
      uint32_t n_layer() const override { return c->n_layer(); }
      uint32_t n_embd() const override { return c->n_embd(); }
      uint32_t n_ctx() const override { return c->n_ctx(); }
      uint32_t n_vocab() const override { return c->n_vocab(); }
      Status reset() override { return c->reset(); }
      Result<StageOutput> run(const StageInput& in) override {
        if (left-- <= 0) return Err(ErrorCode::DeviceInvalid, "gone");
        return c->run(in);
      }
    } dying(t.value().get());
    Node tail(r, "node-c", &dying, {}, srv);
    Node mid(r, "node-b", m.value().get(), {{"node-c", tail.port}}, srv);
    Node spare(r, "node-d", rest.value().get(), {}, srv);
    const std::vector<ExecutionPlan> plans{r.chain_plan(83, 93, abc, cuts, sha), r.chain_plan(84, 94, {"node-a", "node-d"}, {0, x, N}, sha)};
    SessionCheckpoint ck{sha, 12, prompt, {}};
    RecoveryConfig rc;
    rc.max_attempts = 2;
    auto g = generate_with_recovery(ck, rc, [&](uint32_t a, const std::vector<int32_t>& p, uint32_t n, const std::function<void(int32_t)>& on) {
      return head_run(r, a == 0 ? mid.port : spare.port, plans[a], h.value().get(), p, n, [&](StageHeadConfig& c) {
        lim(c);
        c.on_token = on;
        // One at a time, as the lost session computed them: a batch rounds differently and may pick another word at a tie.
        if (a > 0) c.replay_from = static_cast<uint32_t>(prompt.size());
      });
    });
    CHECK(g.ok() && g.value().tokens == two);
    std::printf("real model, tail lost after 5 tokens, replaced by one node: \"%s\"\n", g.ok() ? text(g.value().tokens).c_str() : "failed");
  }
}

int main() {
  test_chains();
  test_probe_and_f16();
  test_adaptive();
  test_scheduler();
  test_checkpoint();
  test_planner();
  test_collectives();
  test_real_model();
  std::printf("test_pipeline: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
