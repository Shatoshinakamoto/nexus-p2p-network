// fuzz_messages.cpp -- fuzz target for the message body decoders: the stage protocol's activation body, the
// tensor activation format, the control-plane messages (Hello, Challenge, Register, RegisterAck, resource
// policy, checkpoint) and the stage protocol's Error body.
//
// Purpose: these bodies come from peers (after frame decoding) or from checkpoint files. The first input byte
//   picks the decoder; the rest is the body.
// Invariants checked:
//   * no crash, sanitizer report or allocation sized by an unchecked field, for any input;
//   * stage activation: the hidden state has exactly n_tokens * n_embd finite values within the limits, and
//     re-encoding gives back the input (one encoding per message);
//   * tensor activation: re-encoding gives back the input;
//   * control-plane messages and checkpoints: encode(decode(x)) decodes again to the same encoding (stable);
//   * half-precision activation: the same bounds, finite values, and re-encoding gives back the input;
//   * session checkpoint file: nothing but an untouched sealed file opens;
//   * stage Error body: accepted only as exactly 2 bytes holding a known ErrorCode, and re-encodes to the input.
// Security: CWE-20, CWE-125, CWE-130, CWE-190, CWE-770, CWE-1284 (unchecked quantities). See fuzz_harness.hpp.
// Dependencies: p2pgpu_runtime (stage_protocol.hpp, activation.hpp, control_plane.hpp, session_checkpoint.hpp).
#include <cmath>

#include "fuzz_harness.hpp"
#include "p2pgpu/activation.hpp"
#include "p2pgpu/control_plane.hpp"
#include "p2pgpu/session_checkpoint.hpp"
#include "p2pgpu/stage_protocol.hpp"

using namespace p2pgpu;

namespace {
// Small limits so the bounds are reachable with short inputs.
StageLimits limits() {
  StageLimits l;
  l.max_tokens_per_frame = 16;
  l.max_ctx = 64;
  l.max_embd = 64;
  return l;
}

// encode(decode(x)) must decode again and encode to the same bytes.
template <class Decode, class Encode>
void stable(const std::vector<uint8_t>& body, Decode dec, Encode enc) {
  auto a = dec(body);
  if (!a.ok()) return;
  const auto e1 = enc(a.value());
  auto b = dec(e1);
  FUZZ_CHECK(b.ok());
  FUZZ_CHECK(enc(b.value()) == e1);
}

// One valid sealed checkpoint under the fixed test key; the nonce is random, so it is made once per process.
const std::vector<uint8_t>& checkpoint_seed() {
  static const std::vector<uint8_t> seed = [] {
    CheckpointKey key;
    key.k.fill(0x42);
    SessionCheckpoint c;
    c.model_digest = std::string(64, 'a');
    c.max_new_tokens = 8;
    c.prompt = {1, 2, 3};
    c.generated = {4, 5};
    auto s = seal_checkpoint(c, key);
    return s.ok() ? s.value() : std::vector<uint8_t>{};
  }();
  return seed;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 256 * 1024) return 0;
  const std::vector<uint8_t> body(data + 1, data + size);
  switch (data[0] % 11) {
    case 0: {
      const StageLimits lim = limits();
      auto m = decode_activation(body, lim);
      if (!m.ok()) break;
      const auto& v = m.value();
      FUZZ_CHECK(v.n_tokens >= 1 && v.n_tokens <= lim.max_tokens_per_frame);
      FUZZ_CHECK(v.n_embd >= 1 && v.n_embd <= lim.max_embd);
      FUZZ_CHECK(v.n_past + v.n_tokens <= lim.max_ctx);
      FUZZ_CHECK(v.hidden.size() == static_cast<size_t>(v.n_tokens) * v.n_embd);
      for (float x : v.hidden) FUZZ_CHECK(std::isfinite(x));
      FUZZ_CHECK(encode_activation(v.n_past, v.n_tokens, v.n_embd, v.hidden) == body);
      break;
    }
    case 1: {
      auto a = decode_activation(body);  // activation.hpp tensor format
      if (!a.ok()) break;
      auto e = encode_activation(a.value());
      FUZZ_CHECK(e.ok() && e.value() == body);
      break;
    }
    case 2:
      stable(body, [](const std::vector<uint8_t>& b) { return decode_hello(b); },
             [](const Hello& h) { return encode(h); });
      break;
    case 3:
      stable(body, [](const std::vector<uint8_t>& b) { return decode_challenge(b); },
             [](const Challenge& c) { return encode(c); });
      break;
    case 4:
      stable(body, [](const std::vector<uint8_t>& b) { return decode_register(b); },
             [](const Register& r) { return encode(r); });
      break;
    case 5:
      stable(body, [](const std::vector<uint8_t>& b) { return decode_register_ack(b); },
             [](const RegisterAck& r) { return encode(r); });
      break;
    case 6:
      stable(body, [](const std::vector<uint8_t>& b) { return decode_policy(b.data(), b.size()); },
             [](const ResourcePolicy& p) { return encode_policy(p); });
      break;
    case 7:
      stable(body, [](const std::vector<uint8_t>& b) { return decode_checkpoint(b); },
             [](const Checkpoint& c) { return encode_checkpoint(c); });
      break;
    case 9: {  // the half-precision activation body: same bounds as case 0, and one encoding per message
      const StageLimits lim = limits();
      auto m = decode_activation_f16(body, lim);
      if (!m.ok()) break;
      const auto& v = m.value();
      FUZZ_CHECK(v.n_tokens >= 1 && v.n_tokens <= lim.max_tokens_per_frame && v.n_embd >= 1 && v.n_embd <= lim.max_embd);
      FUZZ_CHECK(v.n_past + v.n_tokens <= lim.max_ctx);
      FUZZ_CHECK(v.hidden.size() == static_cast<size_t>(v.n_tokens) * v.n_embd);
      for (float x : v.hidden) FUZZ_CHECK(std::isfinite(x));
      FUZZ_CHECK(encode_activation_f16(v.n_past, v.n_tokens, v.n_embd, v.hidden) == body);
      break;
    }
    case 10: {  // a session checkpoint file: without the key's tag nothing is ever accepted (CWE-345)
      CheckpointKey key;
      key.k.fill(0x42);
      auto o = open_checkpoint(body, key);
      if (o.ok()) FUZZ_CHECK(body == checkpoint_seed());  // only the untouched seed opens
      break;
    }
    default: {  // 8: stage protocol Error body (protocol-v0.2.md section 7)
      auto e = decode_stage_error(body);
      if (!e.ok()) break;
      FUZZ_CHECK(body.size() == 2);
      FUZZ_CHECK(static_cast<uint16_t>(e.value()) <= static_cast<uint16_t>(ErrorCode::ResourceExhausted));
      FUZZ_CHECK(encode_stage_error(e.value()) == body);
      break;
    }
  }
  return 0;
}

std::vector<std::vector<uint8_t>> p2pgpu_fuzz_seeds() {
  std::vector<std::vector<uint8_t>> seeds;
  auto add = [&](uint8_t sel, const std::vector<uint8_t>& b) {
    std::vector<uint8_t> s{sel};
    s.insert(s.end(), b.begin(), b.end());
    seeds.push_back(std::move(s));
  };
  add(0, encode_activation(3, 2, 4, {0.5f, -1.f, 2.f, 0.f, 1e-3f, -0.f, 3.f, 4.f}));
  Activation a;
  a.desc.dtype = DType::F32;
  a.desc.shape = {2, 3};
  a.data.assign(24, 0x11);
  if (auto e = encode_activation(a); e.ok()) add(1, e.value());
  Hello h;
  h.node_id = "node-a";
  h.compression_mask = kCompNone | kCompZstd;
  h.vram_bytes = 8ull << 30;
  h.cpu_threads = 8;
  add(2, encode(h));
  Challenge c;
  c.compression = kCompZstd;
  add(3, encode(c));
  Register r;
  r.policy.max_ram_bytes = 1ull << 30;
  r.policy.max_context_tokens = 2048;
  add(4, encode(r));
  RegisterAck ack;
  ack.accepted = true;
  ack.heartbeat_interval_ms = 5000;
  ack.peer_session = 99;
  add(5, encode(ack));
  add(6, encode_policy(r.policy));
  Checkpoint cp;
  cp.session_id = 7;
  cp.layer_begin = 0;
  cp.layer_end = 12;
  cp.next_in_seq = 5;
  cp.next_out_seq = 6;
  cp.completed_frames = 4;
  add(7, encode_checkpoint(cp));
  add(8, encode_stage_error(ErrorCode::PlanReplay));
  add(9, encode_activation_f16(3, 2, 4, {0.5f, -1.f, 2.f, 0.f, 1e-3f, -0.f, 3.f, 4.f}));
  add(10, checkpoint_seed());
  add(8, encode_stage_error(ErrorCode::ResourceExhausted));
  return seeds;
}
