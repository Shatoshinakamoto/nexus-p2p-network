// stage_test_rig.hpp -- shared fixtures for the stage protocol tests (two stages and longer chains).
//
// Purpose: one definition of the deterministic mock stages, the reference generator and
// the key/plan rig, used by test_sharded.cpp (plaintext loopback, DEV ONLY transport)
// and test_mtls.cpp (the same protocol over MtlsTransport/MtlsListener).
// Trust boundary: none. Test-only code; keys are generated per run with libsodium and
// never written to disk. Plans are signed by an in-memory "gateway-1" key.
// Security: Rig::server_cfg/head_cfg set allow_plaintext_dev_only = true for the
// plaintext tests (INSECURE -- DEV ONLY, loopback only); mTLS tests set it to false.
#pragma once
#include <sodium.h>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "p2pgpu/stage_protocol.hpp"

namespace p2pgpu_test {
using namespace p2pgpu;

// ---- deterministic mock stages ------------------------------------------------------------------------------
struct MockStage : StageCompute {
  uint32_t lb, le, pos = 0;
  MockStage(uint32_t b, uint32_t e) : lb(b), le(e) {}
  uint32_t layer_begin() const override { return lb; }
  uint32_t layer_end() const override { return le; }
  uint32_t n_layer() const override { return 4; }
  uint32_t n_embd() const override { return 8; }
  uint32_t n_ctx() const override { return 256; }
  uint32_t n_vocab() const override { return 100; }
  Status reset() override { pos = 0; return Ok(); }
  Result<StageOutput> run(const StageInput& in) override {
    const uint32_t nt = is_head() ? static_cast<uint32_t>(in.tokens.size()) : in.n_tokens;
    if (in.n_past != pos) return Err(ErrorCode::SequenceReplay, "mock n_past");
    StageOutput o;
    if (is_head()) {
      o.hidden.resize(static_cast<size_t>(nt) * 8);
      for (uint32_t i = 0; i < nt; ++i)
        for (uint32_t j = 0; j < 8; ++j) o.hidden[i * 8 + j] = static_cast<float>(in.tokens[i]) * 0.5f + static_cast<float>(j) + static_cast<float>(pos + i);
    } else if (is_middle()) {
      // A middle stage changes every value, so a chain that skipped it would give other tokens than the reference.
      if (nt == 0 || in.hidden.size() != static_cast<size_t>(nt) * 8) return Err(ErrorCode::InvalidArgument, "mock middle");
      o.hidden = in.hidden;
      for (float& v : o.hidden) v = v * 0.75f + static_cast<float>(lb);
    } else {
      // SECURITY: bounds check before reading the last token's hidden row (CWE-125). With n_tokens == 0
      // the index below would wrap to ~4 billion; with a short `hidden` it would read past the end.
      // GCC 14+ (-Warray-bounds, an error under -Werror) rejects the unchecked read.
      if (nt == 0 || in.hidden.size() < static_cast<size_t>(nt) * 8)
        return Err(ErrorCode::InvalidArgument, "mock tail: hidden smaller than n_tokens * n_embd");
      float s = 0;
      for (uint32_t j = 0; j < 8; ++j) s += in.hidden[(nt - 1) * 8 + j];
      o.token = static_cast<int32_t>(static_cast<int64_t>(s * 3.0f) % 97);
      if (o.token < 0) o.token = -o.token;
    }
    pos += nt;
    return o;
  }
};

inline std::vector<int32_t> local_reference(const std::vector<int32_t>& prompt, uint32_t max_new) {
  MockStage h(0, 2), t(2, 4);
  StageInput in; in.tokens = prompt; in.n_tokens = static_cast<uint32_t>(prompt.size());
  auto ho = h.run(in);
  StageInput ti; ti.n_past = 0; ti.n_tokens = in.n_tokens; ti.hidden = ho.value().hidden;
  int32_t tok = t.run(ti).value().token;
  std::vector<int32_t> out;
  uint32_t pos = in.n_tokens;
  for (;;) {
    out.push_back(tok);
    if (out.size() >= max_new) break;
    StageInput a; a.n_past = pos; a.tokens = {tok}; a.n_tokens = 1;
    auto hh = h.run(a);
    StageInput b; b.n_past = pos; b.n_tokens = 1; b.hidden = hh.value().hidden;
    tok = t.run(b).value().token;
    ++pos;
  }
  return out;
}

// The same generation computed in one process over any split, e.g. {0, 1, 3, 4} = three stages.
inline std::vector<int32_t> chain_reference(const std::vector<int32_t>& prompt, uint32_t max_new, const std::vector<uint32_t>& cuts) {
  std::vector<MockStage> st;
  for (size_t i = 0; i + 1 < cuts.size(); ++i) st.emplace_back(cuts[i], cuts[i + 1]);
  std::vector<int32_t> in = prompt, out;
  uint32_t pos = 0;
  while (out.size() < max_new) {
    StageInput x; x.n_past = pos; x.tokens = in; x.n_tokens = static_cast<uint32_t>(in.size());
    int32_t tok = -1;
    for (auto& s : st) {
      auto o = s.run(x);
      if (!o.ok()) return {};
      x.hidden = o.value().hidden;
      tok = o.value().token;
    }
    pos += x.n_tokens;
    out.push_back(tok);
    in = {tok};
  }
  return out;
}

// ---- rig -----------------------------------------------------------------------------------------------------
struct Rig {
  NodeIdentity gw = NodeIdentity::generate().value();
  NodeIdentity a = NodeIdentity::generate().value();
  NodeIdentity b = NodeIdentity::generate().value();
  NodeIdentity c = NodeIdentity::generate().value();  // node-c, a third stage
  NodeIdentity d = NodeIdentity::generate().value();  // node-d, a fourth stage or a replacement
  NodeIdentity rogue = NodeIdentity::generate().value();
  Ed25519Verifier ver;
  Rig() {
    ver.set_trusted_key("gateway-1", gw.public_key_hex());
    ver.set_trusted_key("node-a", a.public_key_hex());
    ver.set_trusted_key("node-b", b.public_key_hex());
    ver.set_trusted_key("node-c", c.public_key_hex());
    ver.set_trusted_key("node-d", d.public_key_hex());
  }
  static int64_t now() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
  ExecutionPlan plan(uint64_t id, uint64_t sid, uint32_t layers, uint32_t split, const std::string& digest,
                     const NodeIdentity* signer = nullptr, int64_t ttl = 600) const {
    ExecutionPlan p;
    p.plan_id = id; p.session_id = sid;
    p.model = {"test", digest, layers};
    p.stages = {{0, "node-a", 0, 0, split}, {1, "node-b", 0, split, layers}};
    p.gateway_id = "gateway-1";
    p.issued_at_s = now() - 1; p.expires_at_s = now() + ttl;
    randombytes_buf(p.nonce.data(), p.nonce.size());
    const auto sig = (signer ? *signer : gw).sign(canonical_bytes(p));
    p.signature.assign(sig.begin(), sig.end());
    return p;
  }
  // A plan over `peers`, peer i holding layers [cuts[i], cuts[i+1]).
  ExecutionPlan chain_plan(uint64_t id, uint64_t sid, const std::vector<std::string>& peers, const std::vector<uint32_t>& cuts,
                           const std::string& digest_hex = digest()) const {
    ExecutionPlan p = plan(id, sid, cuts.back(), 1, digest_hex);
    p.stages.clear();
    for (size_t i = 0; i < peers.size(); ++i) p.stages.push_back({static_cast<uint16_t>(i), peers[i], 0, cuts[i], cuts[i + 1]});
    const auto sig = gw.sign(canonical_bytes(p));
    p.signature.assign(sig.begin(), sig.end());
    return p;
  }
  const NodeIdentity& key_of(const std::string& peer) const {
    return peer == "node-a" ? a : peer == "node-b" ? b : peer == "node-c" ? c : d;
  }
  static std::string digest() { return std::string(64, 'a'); }
  StageServerConfig server_cfg(StageCompute* c, uint64_t sid, const std::string& ledger = {}) const {
    StageServerConfig s;
    s.policy.local_peer_id = "node-b"; s.policy.local_device_count = 1;
    s.policy.allowed_digests = {digest()}; s.policy.trusted_gateways = {"gateway-1"};
    s.verifier = &ver; s.identity = &b; s.compute = c; s.expected_session_id = sid;
    s.ledger_path = ledger; s.allow_plaintext_dev_only = true; s.recv_timeout_ms = 3000;
    return s;
  }
  StageHeadConfig head_cfg(StageCompute* c, const ExecutionPlan& p, const NodeIdentity* id = nullptr) const {
    StageHeadConfig h;
    h.plan = p; h.local_peer_id = "node-a"; h.verifier = &ver; h.identity = id ? id : &a; h.compute = c;
    h.allow_plaintext_dev_only = true; h.recv_timeout_ms = 3000;
    return h;
  }
};

inline Channel make_channel(std::unique_ptr<Transport> t, uint64_t sid, const StageLimits& lim = {}) {
  return Channel(std::move(t), sid, stage_max_payload(lim));
}

}  // namespace p2pgpu_test
