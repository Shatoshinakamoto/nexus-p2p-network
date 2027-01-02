// stage_protocol.cpp -- see stage_protocol.hpp for purpose, trust boundary and security controls.
#include "p2pgpu/stage_protocol.hpp"
#include <sodium.h>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace p2pgpu {
namespace {

constexpr const char* kStageDomain = "P2PGPU-STAGE-V1";
constexpr size_t kSig = 64;
constexpr size_t kMaxPlanBytes = 16 * 1024;  // SECURITY: bound the Open frame (CWE-770)
const std::array<uint8_t, 32> kZeroHash{};

int64_t system_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

// Bounds-checked reader: every get verifies remaining length first (CWE-125).
struct Reader {
  const uint8_t* p; size_t n; size_t off = 0; bool bad = false;
  Reader(const uint8_t* d, size_t len) : p(d), n(len) {}
  bool need(size_t k) { if (bad || n - off < k) { bad = true; return false; } return true; }
  uint16_t u16() { if (!need(2)) return 0; auto v = get_u16(p + off); off += 2; return v; }
  uint32_t u32() { if (!need(4)) return 0; auto v = get_u32(p + off); off += 4; return v; }
  uint64_t u64() { if (!need(8)) return 0; auto v = get_u64(p + off); off += 8; return v; }
  std::string str(size_t max_len) {
    const uint32_t l = u32();
    if (bad || l > max_len || !need(l)) { bad = true; return {}; }
    std::string s(reinterpret_cast<const char*>(p + off), l); off += l; return s;
  }
  std::vector<uint8_t> bytes(size_t k) {
    if (!need(k)) return {};
    std::vector<uint8_t> v(p + off, p + off + k); off += k; return v;
  }
};

std::vector<uint8_t> transcript(StageDir dir, MsgType type, uint64_t session, uint64_t seq,
                                const std::array<uint8_t, 32>& phash, const std::vector<uint8_t>& body) {
  std::vector<uint8_t> t;
  put_str(t, kStageDomain);  // SECURITY: domain separation (CWE-347)
  put_u8(t, static_cast<uint8_t>(dir));
  put_u16(t, static_cast<uint16_t>(type));
  put_u64(t, session);
  put_u64(t, seq);
  t.insert(t.end(), phash.begin(), phash.end());
  put_u32(t, static_cast<uint32_t>(body.size()));
  t.insert(t.end(), body.begin(), body.end());
  return t;
}

}  // namespace

std::vector<uint8_t> encode_plan(const ExecutionPlan& plan) {
  auto o = canonical_bytes(plan);
  put_u32(o, static_cast<uint32_t>(plan.signature.size()));
  o.insert(o.end(), plan.signature.begin(), plan.signature.end());
  return o;
}

Result<ExecutionPlan> decode_plan(const std::vector<uint8_t>& b) {
  if (b.size() > kMaxPlanBytes) return Err(ErrorCode::PayloadTooLarge, "plan");
  Reader r(b.data(), b.size());
  ExecutionPlan p;
  if (r.str(32) != "P2PGPU-PLAN-V1") return Err(ErrorCode::InvalidPlan, "tag");
  p.plan_id = r.u64();
  p.session_id = r.u64();
  p.model.name = r.str(kMaxIdLen * 2);
  p.model.digest = r.str(64);
  p.model.layer_count = r.u32();
  p.gateway_id = r.str(kMaxIdLen);
  p.issued_at_s = static_cast<int64_t>(r.u64());
  p.expires_at_s = static_cast<int64_t>(r.u64());
  auto nonce = r.bytes(16);
  const uint32_t ns = r.u32();
  if (r.bad || nonce.size() != 16 || ns == 0 || ns > kMaxStages) return Err(ErrorCode::InvalidPlan, "header");
  std::copy(nonce.begin(), nonce.end(), p.nonce.begin());
  for (uint32_t i = 0; i < ns; ++i) {
    StageAssignment s;
    s.index = r.u16();
    s.peer_id = r.str(kMaxIdLen);
    s.device_index = r.u32();
    s.layer_begin = r.u32();
    s.layer_end = r.u32();
    if (r.bad) return Err(ErrorCode::InvalidPlan, "stage");
    p.stages.push_back(std::move(s));
  }
  const uint32_t sl = r.u32();
  if (r.bad || sl != kSig) return Err(ErrorCode::InvalidPlan, "signature length");
  p.signature = r.bytes(sl);
  if (r.bad || r.off != b.size()) return Err(ErrorCode::InvalidPlan, "trailing bytes");
  // SECURITY: only canonical encodings are accepted, so signed bytes == parsed fields (CWE-347).
  if (encode_plan(p) != b) return Err(ErrorCode::InvalidPlan, "non-canonical");
  return p;
}

std::array<uint8_t, 32> plan_hash(const ExecutionPlan& plan) {
  std::array<uint8_t, 32> h{};
  const auto e = encode_plan(plan);
  crypto_hash_sha256(h.data(), e.data(), e.size());
  return h;
}

std::vector<uint8_t> seal_message(const NodeIdentity& id, StageDir dir, MsgType type, uint64_t session,
                                  uint64_t seq, const std::array<uint8_t, 32>& phash,
                                  const std::vector<uint8_t>& body) {
  const auto sig = id.sign(transcript(dir, type, session, seq, phash, body));
  std::vector<uint8_t> out = body;
  out.insert(out.end(), sig.begin(), sig.end());
  return out;
}

Result<std::vector<uint8_t>> open_message(const Ed25519Verifier& v, const std::string& signer_id, StageDir dir,
                                          MsgType type, uint64_t session, uint64_t seq,
                                          const std::array<uint8_t, 32>& phash,
                                          const std::vector<uint8_t>& payload) {
  if (payload.size() < kSig) return Err(ErrorCode::Truncated, "message");
  std::vector<uint8_t> body(payload.begin(), payload.end() - static_cast<std::ptrdiff_t>(kSig));
  std::vector<uint8_t> sig(payload.end() - static_cast<std::ptrdiff_t>(kSig), payload.end());
  if (!v.verify(transcript(dir, type, session, seq, phash, body), sig, signer_id))
    return Err(ErrorCode::BadSignature, "message");
  return body;
}

std::vector<uint8_t> encode_activation(uint32_t n_past, uint32_t n_tokens, uint32_t n_embd,
                                       const std::vector<float>& hidden) {
  std::vector<uint8_t> o;
  o.reserve(12 + hidden.size() * 4);
  put_u32(o, n_past); put_u32(o, n_tokens); put_u32(o, n_embd);
  for (float f : hidden) { uint32_t u; std::memcpy(&u, &f, 4); put_u32(o, u); }
  return o;
}

Result<ActivationMsg> decode_activation(const std::vector<uint8_t>& body, const StageLimits& lim) {
  if (body.size() < 12) return Err(ErrorCode::Truncated, "activation header");
  ActivationMsg m;
  m.n_past = get_u32(body.data());
  m.n_tokens = get_u32(body.data() + 4);
  m.n_embd = get_u32(body.data() + 8);
  // SECURITY: ranges validated before any allocation sized from peer data (CWE-130/CWE-770).
  if (m.n_tokens == 0 || m.n_tokens > lim.max_tokens_per_frame) return Err(ErrorCode::InvalidArgument, "n_tokens");
  if (m.n_embd == 0 || m.n_embd > lim.max_embd) return Err(ErrorCode::InvalidArgument, "n_embd");
  if (m.n_past > lim.max_ctx || m.n_tokens > lim.max_ctx - m.n_past) return Err(ErrorCode::ResourceExhausted, "context");
  const uint64_t count = static_cast<uint64_t>(m.n_tokens) * m.n_embd;
  if (body.size() != 12 + count * 4) return Err(ErrorCode::InvalidArgument, "activation length");
  m.hidden.resize(static_cast<size_t>(count));
  for (size_t i = 0; i < m.hidden.size(); ++i) {
    const uint32_t u = get_u32(body.data() + 12 + i * 4);
    std::memcpy(&m.hidden[i], &u, 4);
    if (!std::isfinite(m.hidden[i])) return Err(ErrorCode::InvalidArgument, "non-finite activation");
  }
  return m;
}

uint16_t float_to_half(float f) {
  uint32_t x;
  std::memcpy(&x, &f, 4);
  const uint16_t sign = static_cast<uint16_t>((x >> 16) & 0x8000u);
  const uint32_t mag = x & 0x7FFFFFFFu;
  if (mag > 0x7F800000u) return static_cast<uint16_t>(sign | 0x7E00u);   // NaN
  if (mag >= 0x477FF000u) return static_cast<uint16_t>(sign | 0x7C00u);  // rounds to more than 65504: infinity
  if (mag < 0x33000001u) return sign;                                    // rounds to zero
  uint32_t man = (mag & 0x7FFFFFu) | 0x800000u;
  const int exp = static_cast<int>(mag >> 23) - 127;
  // Normal halves drop 13 mantissa bits, subnormal ones more; exp >= -25 here, so the shift is at most 24.
  const int shift = exp >= -14 ? 13 : -exp - 1;
  const uint32_t rest = man & ((1u << shift) - 1u), half = 1u << (shift - 1);
  man >>= shift;
  if (rest > half || (rest == half && (man & 1u))) ++man;  // to nearest, ties to even; a carry moves up correctly
  const uint32_t base = exp >= -14 ? static_cast<uint32_t>(exp + 14) << 10 : 0u;
  return static_cast<uint16_t>(sign | (base + man));
}

float half_to_float(uint16_t h) {
  const uint32_t sign = static_cast<uint32_t>(h & 0x8000u) << 16;
  uint32_t exp = (h >> 10) & 31u, man = h & 0x3FFu, x;
  if (exp == 31u) x = sign | 0x7F800000u | man << 13;
  else if (exp != 0) x = sign | (exp + 112u) << 23 | man << 13;
  else if (man == 0) x = sign;
  else {  // subnormal half: normalize (at most 10 steps)
    exp = 113u;
    while (!(man & 0x400u)) { man <<= 1; --exp; }
    x = sign | exp << 23 | (man & 0x3FFu) << 13;
  }
  float f;
  std::memcpy(&f, &x, 4);
  return f;
}

std::vector<uint8_t> encode_activation_f16(uint32_t n_past, uint32_t n_tokens, uint32_t n_embd,
                                           const std::vector<float>& hidden) {
  std::vector<uint8_t> o;
  o.reserve(13 + hidden.size() * 2);
  o.push_back(kActivationF16Tag);
  put_u32(o, n_past); put_u32(o, n_tokens); put_u32(o, n_embd);
  for (float f : hidden) {
    const uint16_t h = float_to_half(f);
    if ((h & 0x7C00u) == 0x7C00u) return {};  // infinity or NaN: this frame does not fit binary16
    put_u16(o, h);
  }
  return o;
}

Result<ActivationMsg> decode_activation_f16(const std::vector<uint8_t>& body, const StageLimits& lim) {
  if (body.size() < 13 || body[0] != kActivationF16Tag) return Err(ErrorCode::Truncated, "f16 activation header");
  ActivationMsg m;
  m.n_past = get_u32(body.data() + 1);
  m.n_tokens = get_u32(body.data() + 5);
  m.n_embd = get_u32(body.data() + 9);
  // SECURITY: the same range checks as decode_activation, before any allocation (CWE-130, CWE-770).
  if (m.n_tokens == 0 || m.n_tokens > lim.max_tokens_per_frame) return Err(ErrorCode::InvalidArgument, "n_tokens");
  if (m.n_embd == 0 || m.n_embd > lim.max_embd) return Err(ErrorCode::InvalidArgument, "n_embd");
  if (m.n_past > lim.max_ctx || m.n_tokens > lim.max_ctx - m.n_past) return Err(ErrorCode::ResourceExhausted, "context");
  const uint64_t count = static_cast<uint64_t>(m.n_tokens) * m.n_embd;
  if (body.size() != 13 + count * 2) return Err(ErrorCode::InvalidArgument, "activation length");
  m.hidden.resize(static_cast<size_t>(count));
  for (size_t i = 0; i < m.hidden.size(); ++i) {
    m.hidden[i] = half_to_float(get_u16(body.data() + 13 + i * 2));
    if (!std::isfinite(m.hidden[i])) return Err(ErrorCode::InvalidArgument, "non-finite activation");
  }
  return m;
}

// ---- PlanLedger ---------------------------------------------------------------------------------------------
std::string PlanLedger::key(const ExecutionPlan& p) {
  static const char* hex = "0123456789abcdef";
  std::string k = p.gateway_id + "/" + std::to_string(p.plan_id) + "/";
  for (uint8_t b : p.nonce) { k.push_back(hex[b >> 4]); k.push_back(hex[b & 15]); }
  return k;
}

Status PlanLedger::load(int64_t now_s) {
  seen_.clear();
  if (path_.empty()) return Ok();
  std::ifstream in(path_);
  bool dropped = false;
  std::string line;
  while (in && std::getline(in, line)) {
    const auto sp = line.rfind(' ');
    if (sp == std::string::npos || line.size() > 512) return Err(ErrorCode::InvalidArgument, "ledger corrupt");
    int64_t exp = 0;
    try { exp = std::stoll(line.substr(sp + 1)); } catch (...) { return Err(ErrorCode::InvalidArgument, "ledger corrupt"); }
    if (exp <= now_s) { dropped = true; continue; }  // expired plans can never be accepted again anyway
    if (seen_.size() >= cap_) return Err(ErrorCode::ResourceExhausted, "ledger full");
    seen_[line.substr(0, sp)] = exp;
  }
  in.close();
  if (dropped) return compact();  // rewrite without expired entries
  return Ok();
}

Status PlanLedger::compact() const {
  // SECURITY: write a temp file next to the ledger and rename it over the ledger, so a crash leaves either the
  // old or the new ledger and never a partial one (CWE-662). The temp file is owner-only (CWE-732): a ledger
  // that others could edit would let them erase consumed plans and re-open a replay window.
  const std::string tmp = path_ + ".tmp";
  {
    std::ofstream o(tmp, std::ios::trunc);
    for (const auto& [k, e] : seen_) o << k << ' ' << e << '\n';
    o.flush();
    if (!o) return Err(ErrorCode::ResourceExhausted, "ledger write failed");  // fail closed (CWE-755)
  }
  std::error_code ec;
  std::filesystem::permissions(tmp, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace, ec);
  std::filesystem::rename(tmp, path_, ec);
#ifdef _WIN32
  // Some Windows runtimes refuse to rename over an existing file; retry after removing it.
  if (ec) { std::filesystem::remove(path_, ec); std::filesystem::rename(tmp, path_, ec); }
#endif
  if (ec) return Err(ErrorCode::ResourceExhausted, "ledger rewrite failed");  // fail closed (CWE-755)
  return Ok();
}

bool PlanLedger::contains(const ExecutionPlan& p) const { return seen_.count(key(p)) != 0; }

Status PlanLedger::add(const ExecutionPlan& p, int64_t now_s) {
  // SECURITY: drop expired entries first. Without this a long-running worker fills the ledger after `cap_`
  // sessions and then refuses every plan until restarted (CWE-400). An expired plan is already refused by
  // authorize_plan (PlanExpired), so forgetting it cannot re-open a replay.
  bool dropped = false;
  for (auto it = seen_.begin(); it != seen_.end();) {
    if (it->second <= now_s) { it = seen_.erase(it); dropped = true; } else { ++it; }
  }
  if (seen_.size() >= cap_) return Err(ErrorCode::ResourceExhausted, "ledger full");  // CWE-770, fail closed
  const auto k = key(p);
  if (path_.empty()) { seen_[k] = p.expires_at_s; return Ok(); }
  if (dropped) {
    // Rewrite the whole file (it now also holds the new entry) so it stays bounded by cap_ lines.
    seen_[k] = p.expires_at_s;
    if (auto s = compact(); !s.ok()) { seen_.erase(k); return s; }
    return Ok();
  }
  std::error_code ec;
  const bool creating = !std::filesystem::exists(path_, ec);
  {
    std::ofstream o(path_, std::ios::app);
    o << k << ' ' << p.expires_at_s << '\n';
    o.flush();
    if (!o) return Err(ErrorCode::ResourceExhausted, "ledger write failed");  // fail closed (CWE-755)
  }
  // SECURITY: a ledger this process creates is owner-only, like the rewritten one in compact() (CWE-732).
  if (creating)
    std::filesystem::permissions(path_, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace, ec);
  seen_[k] = p.expires_at_s;
  return Ok();
}

// Last ErrorCode value; codes are numbered in enum order on the wire, so new codes go at the end of the enum.
static constexpr uint16_t kLastErrorCode = static_cast<uint16_t>(ErrorCode::ResourceExhausted);

std::vector<uint8_t> encode_stage_error(ErrorCode c) {
  std::vector<uint8_t> b;
  put_u16(b, static_cast<uint16_t>(c));
  return b;
}

Result<ErrorCode> decode_stage_error(const std::vector<uint8_t>& body) {
  // SECURITY: exact size and a known code only; the value comes from the peer (CWE-20).
  if (body.size() != 2) return Err(ErrorCode::Truncated, "error body size");
  const uint16_t v = get_u16(body.data());
  if (v > kLastErrorCode) return Err(ErrorCode::InvalidArgument, "unknown error code");
  return static_cast<ErrorCode>(v);
}

// ---- StageServer --------------------------------------------------------------------------------------------
StageServer::StageServer(StageServerConfig cfg) : cfg_(std::move(cfg)), ledger_(cfg_.ledger_path) {
  if (!cfg_.now_s) cfg_.now_s = system_now;
}

namespace {
void send_error(Channel& ch, uint64_t seq, ErrorCode c, int send_timeout_ms) {
  // Unsigned: used only before the head's signed Open is verified, so an unauthenticated peer gets no signed
  // statement from this node (no signing oracle). One code byte, no text (CWE-209); any Error frame is terminal.
  (void)ch.send_frame(MsgType::Error, seq, std::vector<uint8_t>{static_cast<uint8_t>(c)}, send_timeout_ms);
}

// SECURITY: on an authenticated transport (mTLS) the certificate identity of the peer must be the plan's peer
// for the other stage. Without this, any node holding a CA-issued certificate could connect and the session
// would rest on the Ed25519 message keys alone; with it, the TLS identity and the signing identity must agree
// (defense in depth, CWE-287/CWE-290, NIST IA-3). Plaintext transports carry no identity and are refused
// separately unless allow_plaintext_dev_only is set.
Status check_transport_peer(const Channel& ch, const std::string& expected_peer) {
  if (!ch.transport_encrypted()) return Ok();
  const std::string got = ch.transport_peer_identity();
  if (got.empty()) return Err(ErrorCode::NotAssigned, "authenticated transport has no peer identity");
  if (got != expected_peer) return Err(ErrorCode::NotAssigned, "transport peer identity does not match plan");
  return Ok();
}
}  // namespace

Status StageServer::serve_session(Channel& ch) { return serve_session(ch, cfg_.compute); }

Status StageServer::serve_session(Channel& ch, StageCompute* compute, uint64_t* steps_out) {
  if (steps_out) *steps_out = 0;
  if (!cfg_.verifier || !cfg_.identity || !compute) return Err(ErrorCode::InvalidArgument, "config");
  // A tail always; a middle stage only when the operator configured where the next stages live (fail closed).
  if (compute->is_head() || (!compute->is_tail() && !cfg_.connect_next))
    return Err(ErrorCode::InvalidArgument, "not a tail stage, and no next stage is configured");
  // A session slot must be the same stage as the configured one (same layers of the same model).
  if (cfg_.compute && cfg_.compute != compute &&
      (compute->layer_begin() != cfg_.compute->layer_begin() || compute->layer_end() != cfg_.compute->layer_end() ||
       compute->n_layer() != cfg_.compute->n_layer() || compute->n_embd() != cfg_.compute->n_embd()))
    return Err(ErrorCode::InvalidArgument, "session slot is not the configured stage");
  if (!ch.transport_encrypted() && !cfg_.allow_plaintext_dev_only)
    return Err(ErrorCode::InvalidTransition, "plaintext transport refused");  // CWE-319
  // Worker mode (expected_session_id == 0) takes the session id from the signed plan; see stage_protocol.hpp.
  const bool session_from_plan = cfg_.expected_session_id == 0;
  if (ch.session_id() != cfg_.expected_session_id) return Err(ErrorCode::InvalidArgument, "session binding");
  const int64_t now = cfg_.now_s();
  {
    std::lock_guard<std::mutex> lk(mu_);  // SECURITY: one load of the shared ledger (CWE-362)
    if (!ledger_loaded_) {
      if (auto s = ledger_.load(now); !s.ok()) return s;
      ledger_loaded_ = true;
    }
  }
  struct Reset { StageCompute* c; ~Reset() { (void)c->reset(); } } reset_guard{compute};
  // Set once the head's signed Open has verified: from then on refusals are signed (protocol-v0.2.md section 7)
  // and answer the sequence of the frame that caused them, so the head can act on the reason.
  bool head_authenticated = false;
  uint64_t err_sid = 0, reply_seq = 0;
  std::array<uint8_t, 32> err_phash{};
  auto fail = [&](Error e) -> Status {
    if (head_authenticated) {
      (void)ch.send_frame(MsgType::Error, reply_seq,
                          seal_message(*cfg_.identity, StageDir::TailToHead, MsgType::Error, err_sid, reply_seq,
                                       err_phash, encode_stage_error(e.code)),
                          cfg_.send_timeout_ms);
    } else {
      send_error(ch, 0, e.code, cfg_.send_timeout_ms);
    }
    return e;
  };

  auto first = ch.recv_frame(cfg_.recv_timeout_ms);
  if (!first.ok()) return first.error();
  const Frame& f0 = first.value();
  // In worker mode the candidate session comes from the (still unverified) frame header. It is trusted only
  // once the plan below, which is gateway-signed and names the same session, and the head's signature over it
  // have both been verified; until then nothing is signed or computed for it.
  const uint64_t sid = session_from_plan ? f0.header.session_id : cfg_.expected_session_id;
  if (sid == 0) return fail(Err(ErrorCode::InvalidArgument, "session id 0"));
  if (f0.header.type != MsgType::Hello || f0.header.sequence != 0 || f0.header.session_id != sid)
    return fail(Err(ErrorCode::InvalidTransition, "expected Open"));
  if (f0.payload.size() <= kSig) return fail(Err(ErrorCode::Truncated, "open"));
  if (cfg_.protocol_min < kStageVersionFloor || cfg_.protocol_min > cfg_.protocol_max ||
      cfg_.protocol_max > kStageVersionCeiling)
    return fail(Err(ErrorCode::InvalidArgument, "config"));
  const std::vector<uint8_t> open_body(f0.payload.begin(), f0.payload.end() - static_cast<std::ptrdiff_t>(kSig));
  // The legacy form is tried first: a plain plan decodes only when nothing trails it. Otherwise a trailer
  // "P2SV" | min | max (PRC-F-09) may follow the plan; the plan is then decoded without it. SECURITY: both forms
  // are canonical and exact-length (CWE-20), and the trailer is inside the head's signed body, so it cannot be
  // added, removed or changed in transit (CWE-345); the signature is verified below before it is believed.
  bool head_sent_range = false;
  uint16_t head_min = 1, head_max = 1;
  auto plan = decode_plan(open_body);
  if (!plan.ok() && open_body.size() > kStageVersionTrailerBytes) {
    const auto* t = open_body.data() + open_body.size() - kStageVersionTrailerBytes;
    if (std::memcmp(t, "P2SV", 4) == 0) {
      head_min = get_u16(t + 4);
      head_max = get_u16(t + 6);
      head_sent_range = true;
      plan = decode_plan(std::vector<uint8_t>(open_body.begin(), open_body.end() -
                                              static_cast<std::ptrdiff_t>(kStageVersionTrailerBytes)));
    }
  }
  if (!plan.ok()) return fail(plan.error());
  const ExecutionPlan& P = plan.value();
  if (auto s = validate_structure(P); !s.ok()) return fail(s.error());
  if (P.session_id != sid || P.stages.size() < 2) return fail(Err(ErrorCode::InvalidPlan, "session/stage count"));
  // Where this node stands in the chain. The plan is still unverified here; the position only selects WHICH peer has
  // to prove itself (certificate and signature below), and authorize_plan re-derives it from the verified plan.
  size_t my_index = 1;
  for (size_t i = 1; i < P.stages.size(); ++i)
    if (P.stages[i].peer_id == cfg_.policy.local_peer_id) { my_index = i; break; }
  // SECURITY: in a chain every peer appears once. A repeated peer would make "who may speak for this hop" ambiguous
  // and let one node's signature on one hop be accepted on another (CWE-345).
  for (size_t i = 0; i < P.stages.size(); ++i)
    for (size_t k = 0; k < i; ++k)
      if (P.stages.size() > 2 && P.stages[i].peer_id == P.stages[k].peer_id)
        return fail(Err(ErrorCode::InvalidPlan, "a peer holds two stages"));
  const std::string prev_id = P.stages[my_index - 1].peer_id;
  if (auto s = check_transport_peer(ch, prev_id); !s.ok()) return fail(s.error());
  // SECURITY: the head's signature is checked BEFORE the plan is consumed so an observer who only holds the
  // (public) plan cannot burn it by sending a forged Open.
  auto opened = open_message(*cfg_.verifier, prev_id, StageDir::HeadToTail, MsgType::Hello, sid, 0,
                             kZeroHash, f0.payload);
  if (!opened.ok()) return fail(opened.error());
  // The holder of the previous stage's key signed this Open for this session: its refusals may now be signed.
  head_authenticated = true;
  err_sid = sid;
  err_phash = plan_hash(P);
  // PRC-F-09: version negotiation, after the head's signature (so nobody unauthenticated can probe it) and
  // BEFORE the plan is consumed (a refused version does not burn the plan). The range is signed by the head.
  uint16_t selected_version = 1;
  if (head_sent_range) {
    if (head_min < kStageVersionFloor || head_min > head_max || head_max > kStageVersionCeiling)
      return fail(Err(ErrorCode::InvalidArgument, "version range"));
    auto v = negotiate_version(cfg_.protocol_min, cfg_.protocol_max, head_min, head_max);  // CWE-757: no downgrade
    if (!v.ok()) return fail(v.error());
    selected_version = v.value();
  }
  {
    // SECURITY: replay check, authorization and the ledger record are one step under the lock, so two sessions
    // opening the same plan at the same time cannot both be accepted (CWE-362, CWE-294).
    std::unique_lock<std::mutex> lk(mu_);
    if (ledger_.contains(P)) { lk.unlock(); return fail(Err(ErrorCode::PlanReplay, "ledger")); }
    auto mine = authorize_plan(P, cfg_.policy, *cfg_.verifier, cache_, now);
    if (!mine.ok()) { lk.unlock(); return fail(mine.error()); }
    const auto& m = mine.value();
    if (m.index != my_index || m.layer_begin != compute->layer_begin() || m.layer_end != compute->layer_end() ||
        P.model.layer_count != compute->n_layer() || P.stages[my_index - 1].layer_end != m.layer_begin) {
      lk.unlock();
      return fail(Err(ErrorCode::NotAssigned, "layer range does not match loaded stage"));
    }
    if (auto s = ledger_.add(P, now); !s.ok()) { lk.unlock(); return fail(s.error()); }
  }
  if (auto s = compute->reset(); !s.ok()) return fail(s.error());
  // SECURITY: bind only now, after the plan (gateway signature, TTL, allow-list, replay checks, this node's
  // layer range) and the head's Open signature have been verified (CWE-345, CWE-294).
  if (session_from_plan) {
    if (auto s = ch.bind_session(sid); !s.ok()) return fail(s.error());
  }

  // Middle stage: open the hop to the next stage first. Its refusal (or a failed connection) is this node's refusal,
  // signed with this node's own key, so the head learns the reason from the neighbour it can authenticate.
  std::unique_ptr<Channel> next_ch;
  std::unique_ptr<StageLink> next;
  struct CloseNext {  // the next stage is told at every exit, so it frees its slot at once instead of timing out
    std::unique_ptr<Channel>& c; std::unique_ptr<StageLink>& l; bool armed = false;
    ~CloseNext() { if (armed && c && l) (void)l->close(*c); }
  } close_next{next_ch, next};
  if (!compute->is_tail()) {
    auto c = cfg_.connect_next(P, P.stages[my_index + 1]);
    if (!c.ok()) return fail(c.error());
    next_ch = std::make_unique<Channel>(std::move(c.value()));
    StageLinkConfig lc;
    lc.plan = P;
    lc.local_index = static_cast<uint16_t>(my_index);
    lc.verifier = cfg_.verifier;
    lc.identity = cfg_.identity;
    lc.limits = cfg_.limits;
    lc.n_vocab = compute->n_vocab();
    lc.allow_plaintext_dev_only = cfg_.allow_plaintext_dev_only;
    lc.recv_timeout_ms = cfg_.recv_timeout_ms;
    lc.send_timeout_ms = cfg_.send_timeout_ms;
    lc.activation_compression = cfg_.next_compression;
    lc.adaptive_compression = cfg_.next_adaptive_compression;
    lc.activation_f16 = cfg_.next_f16;
    lc.negotiate_version = cfg_.next_f16;  // a legacy Open otherwise, which every worker understands
    lc.protocol_min = cfg_.protocol_min;
    lc.protocol_max = cfg_.protocol_max;
    next = std::make_unique<StageLink>(std::move(lc));
    if (auto s = next->open(*next_ch); !s.ok()) return fail(s.error());
    close_next.armed = true;
  }

  const auto phash = plan_hash(P);
  std::vector<uint8_t> ack_body;
  put_u64(ack_body, sid);
  // PRC-D-03: negotiation. Ninth byte = 1 announces "I accept CompressedActivation frames this session". Absent
  // (legacy 8-byte Ack) when disabled. The Ack is signed by the tail, so the head can trust the announcement.
  const bool compression_on = cfg_.accept_activation_compression;
  if (head_sent_range) {
    // Versioned Ack: 8-byte session | capability byte (0/1, always present) | selected version u16. Only sent to
    // a head that announced a range, so a legacy head never sees this length.
    ack_body.push_back(compression_on ? 1 : 0);
    put_u16(ack_body, selected_version);
  } else if (compression_on) {
    ack_body.push_back(1);
  }
  if (auto s = ch.send_frame(MsgType::Ack, 0,
                             seal_message(*cfg_.identity, StageDir::TailToHead, MsgType::Ack, sid, 0, phash, ack_body),
                             cfg_.send_timeout_ms);
      !s.ok()) return s;

  SequenceGuard guard(2);
  (void)guard.accept(sid, 0);
  uint32_t pos = 0;
  const uint32_t ctx_cap = std::min(cfg_.limits.max_ctx, compute->n_ctx());
  uint32_t probe_frames = 0;
  for (;;) {
    auto fr = ch.recv_frame(cfg_.recv_timeout_ms);
    if (!fr.ok()) return fr.error();
    const Frame& f = fr.value();
    reply_seq = f.header.sequence;  // a refusal answers this frame
    if (f.header.session_id != sid) return fail(Err(ErrorCode::InvalidArgument, "session id"));
    if (auto s = guard.accept(sid, f.header.sequence); !s.ok()) return fail(s.error());  // replay / gap
    if (f.header.type == MsgType::Cancel) {
      auto b = open_message(*cfg_.verifier, prev_id, StageDir::HeadToTail, MsgType::Cancel, sid, f.header.sequence,
                            phash, f.payload);
      if (!b.ok()) return fail(b.error());
      return Ok();
    }
    if (f.header.type == MsgType::Heartbeat && selected_version >= kStageVersionLinkProbe) {
      // Link probe (version 2): answer with the number of body bytes received. SECURITY: verified like every other
      // message, counted and size-capped (CWE-400, CWE-770); the content is ignored and never echoed, so a probe
      // cannot be used for amplification: the answer is smaller than the smallest probe.
      auto b = open_message(*cfg_.verifier, prev_id, StageDir::HeadToTail, MsgType::Heartbeat, sid, f.header.sequence,
                            phash, f.payload);
      if (!b.ok()) return fail(b.error());
      if (++probe_frames > kMaxProbeFrames || b.value().size() > kMaxProbeBytes)
        return fail(Err(ErrorCode::ResourceExhausted, "probe limit"));
      std::vector<uint8_t> rb;
      put_u32(rb, static_cast<uint32_t>(b.value().size()));
      if (auto s = ch.send_frame(MsgType::Heartbeat, f.header.sequence,
                                 seal_message(*cfg_.identity, StageDir::TailToHead, MsgType::Heartbeat, sid,
                                              f.header.sequence, phash, rb),
                                 cfg_.send_timeout_ms);
          !s.ok()) return s;
      ch.grant_credits(f.payload.size());
      continue;
    }
    // SECURITY: a compressed frame is accepted only when THIS tail announced it in the signed Ack (CWE-345/CWE-20).
    const bool is_compressed = f.header.type == MsgType::CompressedActivation;
    const bool f16_on = selected_version >= kStageVersionF16;
    if (f.header.type != MsgType::Activation && !(is_compressed && (compression_on || f16_on)))
      return fail(Err(ErrorCode::InvalidTransition, "unexpected type"));
    auto body = open_message(*cfg_.verifier, prev_id, StageDir::HeadToTail, f.header.type, sid,
                             f.header.sequence, phash, f.payload);
    if (!body.ok()) return fail(body.error());
    const bool is_f16 = is_compressed && f16_on && !body.value().empty() && body.value()[0] == kActivationF16Tag;
    if (is_compressed && !is_f16) {
      if (!compression_on) return fail(Err(ErrorCode::InvalidTransition, "compression not announced"));
      // SECURITY: the signature was verified first, then the output is capped at the largest legal activation
      // body (header + max_tokens * max_embd floats) so a malicious compressed body cannot balloon (CWE-409,
      // CWE-770). decode_activation below still checks the exact length and finite floats.
      CompressionConfig cc;
      cc.max_decompressed_bytes = static_cast<uint32_t>(
          12 + static_cast<uint64_t>(cfg_.limits.max_tokens_per_frame) * cfg_.limits.max_embd * 4);
      CompressionEngine engine;
      auto raw = engine.decompress(body.value(), cc);
      if (!raw.ok()) return fail(raw.error());
      body = std::move(raw.value().data);
    }
    auto act = is_f16 ? decode_activation_f16(body.value(), cfg_.limits) : decode_activation(body.value(), cfg_.limits);
    if (!act.ok()) return fail(act.error());
    ActivationMsg& a = act.value();
    if (a.n_embd != compute->n_embd()) return fail(Err(ErrorCode::InvalidArgument, "n_embd mismatch"));
    if (a.n_past != pos) return fail(Err(ErrorCode::SequenceReplay, "n_past continuity"));  // CWE-294
    if (a.n_tokens > ctx_cap - std::min(pos, ctx_cap) || pos > ctx_cap) return fail(Err(ErrorCode::ResourceExhausted, "context"));
    StageInput in;
    in.n_past = a.n_past; in.n_tokens = a.n_tokens; in.hidden = std::move(a.hidden);
    auto out = compute->run(in);
    if (!out.ok()) return fail(out.error());
    int32_t token = out.value().token;
    if (next) {
      // Middle stage: the token comes from the rest of the chain. A failure there ends this session too.
      auto t = next->forward(*next_ch, a.n_past, a.n_tokens, compute->n_embd(), out.value().hidden);
      if (!t.ok()) { close_next.armed = false; return fail(t.error()); }
      token = t.value();
    }
    pos += a.n_tokens;
    ++steps_;
    if (steps_out) ++*steps_out;
    std::vector<uint8_t> rb;
    put_u32(rb, pos);
    put_u32(rb, static_cast<uint32_t>(token));
    if (auto s = ch.send_frame(MsgType::TokenEvent, f.header.sequence,
                               seal_message(*cfg_.identity, StageDir::TailToHead, MsgType::TokenEvent, sid,
                                            f.header.sequence, phash, rb),
                               cfg_.send_timeout_ms);
        !s.ok()) return s;
    ch.grant_credits(f.payload.size());
  }
}

// ---- StageLink ----------------------------------------------------------------------------------------------
Error StageLink::peer_refusal(const Frame& f, uint64_t seq, const char* unsigned_detail) const {
  // SECURITY: the reason is believed only when the plan's next stage signed it for this session, this sequence and
  // this plan (CWE-345); an unsigned or forged Error still ends the session, but only as InvalidTransition.
  auto body = open_message(*cfg_.verifier, peer_id(), StageDir::TailToHead, MsgType::Error, cfg_.plan.session_id, seq,
                           phash_, f.payload);
  if (!body.ok()) return Err(ErrorCode::InvalidTransition, unsigned_detail);
  auto code = decode_stage_error(body.value());
  if (!code.ok()) return Err(ErrorCode::InvalidTransition, unsigned_detail);
  return Err(code.value(), std::string("tail refused: ") + to_string(code.value()));
}

Status StageLink::open(Channel& ch) {
  const auto& c = cfg_;
  if (!c.verifier || !c.identity || c.local_index + 1u >= c.plan.stages.size())
    return Err(ErrorCode::InvalidArgument, "config");
  if (!ch.transport_encrypted() && !c.allow_plaintext_dev_only)
    return Err(ErrorCode::InvalidTransition, "plaintext transport refused");  // CWE-319
  if (c.plan.session_id != ch.session_id()) return Err(ErrorCode::InvalidArgument, "session binding");
  if (c.negotiate_version && (c.protocol_min < kStageVersionFloor || c.protocol_min > c.protocol_max ||
                              c.protocol_max > kStageVersionCeiling))
    return Err(ErrorCode::InvalidArgument, "protocol version range");
  if (auto s = check_transport_peer(ch, peer_id()); !s.ok()) return s;
  phash_ = plan_hash(cfg_.plan);
  seq_ = 0; n_past_ = 0; steps_ = 0; probes_sent_ = 0;
  compressed_sent_ = f16_sent_ = bytes_sent_ = bytes_original_ = 0;
  const uint64_t sid = cfg_.plan.session_id;
  auto open_body = encode_plan(cfg_.plan);
  negotiated_version_ = 1;
  if (cfg_.negotiate_version) {
    // PRC-F-09: announce the range inside the signed Open body, after the plan ("P2SV" | min | max).
    open_body.insert(open_body.end(), {'P', '2', 'S', 'V'});
    put_u16(open_body, cfg_.protocol_min);
    put_u16(open_body, cfg_.protocol_max);
  }
  if (auto s = ch.send_frame(MsgType::Hello, 0,
                             seal_message(*cfg_.identity, StageDir::HeadToTail, MsgType::Hello, sid, 0, kZeroHash,
                                          open_body),
                             cfg_.send_timeout_ms);
      !s.ok()) return s;
  auto r = ch.recv_frame(cfg_.recv_timeout_ms);
  if (!r.ok()) return r.error();
  const Frame& f = r.value();
  if (f.header.type == MsgType::Error) return peer_refusal(f, 0, "tail rejected session");
  if (f.header.type != MsgType::Ack || f.header.sequence != 0 || f.header.session_id != sid)
    return Err(ErrorCode::InvalidTransition, "expected Ack");
  auto b = open_message(*cfg_.verifier, peer_id(), StageDir::TailToHead, MsgType::Ack, sid, 0, phash_, f.payload);
  if (!b.ok()) return b.error();
  // Legacy: 8 bytes, or 9 where the ninth announces compressed-activation support and must be exactly 1.
  // Versioned (PRC-F-09, only when this side announced a range): exactly 11 = session | capability 0/1 | version.
  const size_t ack_n = b.value().size();
  if (ack_n < 8 || get_u64(b.value().data()) != sid ||
      (cfg_.negotiate_version ? ack_n != 11 : (ack_n != 8 && ack_n != 9)))
    return Err(ErrorCode::InvalidArgument, "ack body");
  peer_accepts_compression_ = false;
  if (cfg_.negotiate_version) {
    const uint8_t cap = b.value()[8];
    const uint16_t ver = get_u16(b.value().data() + 9);
    if (cap > 1) return Err(ErrorCode::InvalidArgument, "ack capability byte");
    // SECURITY: the answer must lie in our own range, or a peer could pick a version we never offered (CWE-757).
    if (ver < cfg_.protocol_min || ver > cfg_.protocol_max) return Err(ErrorCode::UnsupportedVersion, "selected version");
    peer_accepts_compression_ = cap == 1;
    negotiated_version_ = ver;
  } else if (ack_n == 9) {
    if (b.value()[8] != 1) return Err(ErrorCode::InvalidArgument, "ack capability byte");
    peer_accepts_compression_ = true;
  }
  seq_ = 1;
  return Ok();
}

Result<int32_t> StageLink::forward(Channel& ch, uint32_t n_past, uint32_t n_tokens, uint32_t n_embd,
                                   const std::vector<float>& hidden) {
  const uint64_t sid = cfg_.plan.session_id;
  const uint64_t seq = seq_;
  auto body = encode_activation(n_past, n_tokens, n_embd, hidden);
  bytes_original_ += body.size();
  MsgType wire_type = MsgType::Activation;
  std::vector<uint8_t> half;
  if (cfg_.activation_f16 && negotiated_version_ >= kStageVersionF16) half = encode_activation_f16(n_past, n_tokens, n_embd, hidden);
  if (!half.empty()) {
    body = std::move(half);  // half the bytes; lz4 or zstd on top gains nothing worth its time (measured, see docs)
    wire_type = MsgType::CompressedActivation;
    ++f16_sent_;
  } else if (compression_negotiated()) {
    // Both sides opted in for this session. compress() falls back to the NONE tag when the body is small or
    // incompressible; then the plain Activation frame is sent instead (no pointless tag byte).
    const bool adapt = cfg_.adaptive_compression && body.size() >= cfg_.activation_compression_min_bytes;
    const CompressionAlgorithm alg = cfg_.adaptive_compression ? (adapt ? adaptive_.pick(body.size()) : CompressionAlgorithm::NONE)
                                                               : cfg_.activation_compression;
    if (alg != CompressionAlgorithm::NONE) {
      CompressionConfig cc;
      cc.min_compress_bytes = cfg_.activation_compression_min_bytes;
      CompressionEngine engine;
      const auto t0 = std::chrono::steady_clock::now();
      auto z = engine.compress(body.data(), body.size(), alg, cc);
      const double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
      if (adapt) adaptive_.observe(alg, body.size(), z.ok() ? z.value().data.size() : body.size(), us);
      if (z.ok() && !z.value().data.empty() && z.value().data[0] != static_cast<uint8_t>(CompressionAlgorithm::NONE)) {
        body = std::move(z.value().data);
        wire_type = MsgType::CompressedActivation;
        ++compressed_sent_;
      }
    }
  }
  bytes_sent_ += body.size();
  // SECURITY: the signature covers the frame type, so a compressed body cannot be replayed as a plain one.
  auto sealed = seal_message(*cfg_.identity, StageDir::HeadToTail, wire_type, sid, seq, phash_, body);
  if (auto s = ch.send_frame(wire_type, seq, sealed, cfg_.send_timeout_ms); !s.ok()) return s.error();
  ++seq_;
  auto r = ch.recv_frame(cfg_.recv_timeout_ms);
  if (!r.ok()) return r.error();
  const Frame& f = r.value();
  if (f.header.type == MsgType::Error) return peer_refusal(f, seq, "tail error");
  if (f.header.type != MsgType::TokenEvent || f.header.sequence != seq || f.header.session_id != sid)
    return Err(ErrorCode::InvalidTransition, "unexpected reply");
  auto rb = open_message(*cfg_.verifier, peer_id(), StageDir::TailToHead, MsgType::TokenEvent, sid, seq, phash_, f.payload);
  if (!rb.ok()) return rb.error();
  if (rb.value().size() != 8) return Err(ErrorCode::InvalidArgument, "reply body");
  const uint32_t pos = get_u32(rb.value().data());
  const int32_t tok = static_cast<int32_t>(get_u32(rb.value().data() + 4));
  if (pos != n_past_ + n_tokens) return Err(ErrorCode::SequenceReplay, "position echo");
  if (tok < 0 || (cfg_.n_vocab != 0 && static_cast<uint32_t>(tok) >= cfg_.n_vocab))
    return Err(ErrorCode::InvalidArgument, "token range");
  n_past_ = pos;
  ++steps_;
  ch.grant_credits(sealed.size());
  return tok;
}

Result<LinkMetrics> StageLink::probe(Channel& ch) {
  if (seq_ == 0 || negotiated_version_ < kStageVersionLinkProbe)
    return Err(ErrorCode::UnsupportedVersion, "link probes need stage protocol version 2");
  constexpr int kSmall = 8, kBulk = 3;
  if (probes_sent_ + kSmall + kBulk > kMaxProbeFrames) return Err(ErrorCode::ResourceExhausted, "probe limit");
  const uint64_t sid = cfg_.plan.session_id;
  const auto before = ch.loss_sample();
  std::vector<uint64_t> small_us, big_us;
  // The bulk probe never exceeds what the peer's frame cap and this side's credit window allow.
  const size_t bulk = std::min<size_t>(kMaxProbeBytes, stage_max_payload(cfg_.limits) - kSig);
  for (int i = 0; i < kSmall + kBulk; ++i) {
    std::vector<uint8_t> body(i < kSmall ? size_t{64} : bulk);
    // Random bytes: a compressing tunnel on the way (VPN, some WAN boxes) must not make the link look faster.
    randombytes_buf(body.data(), body.size());
    const uint64_t seq = seq_;
    // Signing is done before the clock starts; only sending, the network and the peer's answer are timed.
    const auto sealed = seal_message(*cfg_.identity, StageDir::HeadToTail, MsgType::Heartbeat, sid, seq, phash_, body);
    const auto t0 = std::chrono::steady_clock::now();
    if (auto s = ch.send_frame(MsgType::Heartbeat, seq, sealed, cfg_.send_timeout_ms); !s.ok()) return s.error();
    ++seq_; ++probes_sent_;
    auto r = ch.recv_frame(cfg_.recv_timeout_ms);
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
    if (!r.ok()) return r.error();
    const Frame& f = r.value();
    if (f.header.type == MsgType::Error) return peer_refusal(f, seq, "tail error");
    if (f.header.type != MsgType::Heartbeat || f.header.sequence != seq || f.header.session_id != sid)
      return Err(ErrorCode::InvalidTransition, "unexpected probe reply");
    // SECURITY: the answer is signed for this sequence, so an earlier answer cannot be replayed to look fast.
    auto rb = open_message(*cfg_.verifier, peer_id(), StageDir::TailToHead, MsgType::Heartbeat, sid, seq, phash_, f.payload);
    if (!rb.ok()) return rb.error();
    if (rb.value().size() != 4 || get_u32(rb.value().data()) != body.size())
      return Err(ErrorCode::InvalidArgument, "probe reply body");
    ch.grant_credits(sealed.size());
    (i < kSmall ? small_us : big_us).push_back(static_cast<uint64_t>(std::max<long long>(us, 1)));
  }
  auto m = summarize_probes(small_us, big_us, bulk);
  if (!m.ok()) return m;
  const auto after = ch.loss_sample();
  if (before && after && after->mss != 0) {
    // Retransmissions during the probe over the segments it needed. A lower bound on a quiet link: few samples.
    const uint64_t lost = after->retransmitted_segments - std::min(before->retransmitted_segments, after->retransmitted_segments);
    const uint64_t segs = std::max<uint64_t>(1, (kBulk * static_cast<uint64_t>(bulk)) / after->mss + kSmall);
    m.value().loss_ppm = static_cast<uint32_t>(std::min<uint64_t>(1'000'000, lost * 1'000'000 / segs));
    m.value().loss_known = true;
  }
  adaptive_.set_bandwidth(m.value().bandwidth_kbps);
  return m;
}

Status StageLink::close(Channel& ch) {
  const uint64_t sid = cfg_.plan.session_id;
  return ch.send_frame(MsgType::Cancel, seq_,
                       seal_message(*cfg_.identity, StageDir::HeadToTail, MsgType::Cancel, sid, seq_, phash_, {}),
                       cfg_.send_timeout_ms);
}

// ---- StageHead ----------------------------------------------------------------------------------------------
Status StageHead::check_config() const {
  const auto& c = cfg_;
  if (!c.verifier || !c.identity || !c.compute) return Err(ErrorCode::InvalidArgument, "config");
  if (auto s = validate_structure(c.plan); !s.ok()) return s;
  if (c.plan.stages.size() < 2 || c.plan.stages[0].peer_id != c.local_peer_id)
    return Err(ErrorCode::NotAssigned, "head must be stage 0 of a plan with at least 2 stages");
  if (!c.compute->is_head() || c.compute->is_tail() || c.compute->layer_end() != c.plan.stages[0].layer_end ||
      c.compute->n_layer() != c.plan.model.layer_count)
    return Err(ErrorCode::NotAssigned, "compute does not match plan");
  if (!c.verifier->verify(canonical_bytes(c.plan), c.plan.signature, c.plan.gateway_id))
    return Err(ErrorCode::BadSignature, "plan");
  return Ok();
}

Status StageHead::open(Channel& ch) {
  link_.reset();
  if (!ch.transport_encrypted() && !cfg_.allow_plaintext_dev_only)
    return Err(ErrorCode::InvalidTransition, "plaintext transport refused");  // CWE-319, before anything else
  if (auto s = check_config(); !s.ok()) return s;
  if (auto s = cfg_.compute->reset(); !s.ok()) return s;
  StageLinkConfig lc;
  lc.plan = cfg_.plan;
  lc.local_index = 0;
  lc.verifier = cfg_.verifier;
  lc.identity = cfg_.identity;
  lc.limits = cfg_.limits;
  lc.n_vocab = cfg_.compute->n_vocab();
  lc.allow_plaintext_dev_only = cfg_.allow_plaintext_dev_only;
  lc.recv_timeout_ms = cfg_.recv_timeout_ms;
  lc.send_timeout_ms = cfg_.send_timeout_ms;
  lc.activation_compression = cfg_.activation_compression;
  lc.adaptive_compression = cfg_.adaptive_compression;
  lc.activation_f16 = cfg_.activation_f16;
  lc.activation_compression_min_bytes = cfg_.activation_compression_min_bytes;
  lc.negotiate_version = cfg_.negotiate_version;
  lc.protocol_min = cfg_.protocol_min;
  lc.protocol_max = cfg_.protocol_max;
  link_ = std::make_unique<StageLink>(std::move(lc));
  if (auto s = link_->open(ch); !s.ok()) return s;
  if (cfg_.probe_link && link_->negotiated_version() >= kStageVersionLinkProbe) {
    auto m = link_->probe(ch);
    if (!m.ok()) return m.error();
    if (cfg_.on_link) cfg_.on_link(m.value());
  }
  return Ok();
}

Result<int32_t> StageHead::step(Channel& ch, const StageInput& in) {
  if (!link_) return Err(ErrorCode::InvalidTransition, "session not open");
  if (in.tokens.empty() || in.tokens.size() > cfg_.limits.max_tokens_per_frame)
    return Err(ErrorCode::InvalidArgument, "tokens per step");
  auto out = cfg_.compute->run(in);
  if (!out.ok()) return out.error();
  return link_->forward(ch, in.n_past, static_cast<uint32_t>(in.tokens.size()), cfg_.compute->n_embd(), out.value().hidden);
}

Status StageHead::close(Channel& ch) {
  if (!link_) return Err(ErrorCode::InvalidTransition, "session not open");
  return link_->close(ch);
}

Result<StageGeneration> StageHead::generate(Channel& ch, const std::vector<int32_t>& prompt, uint32_t max_new,
                                            const std::function<bool(int32_t)>& is_eos) {
  if (prompt.empty() || max_new == 0 || max_new > 4096) return Err(ErrorCode::InvalidArgument, "prompt/max_new");
  const uint32_t cap = std::min(cfg_.limits.max_ctx, cfg_.compute->n_ctx());
  if (prompt.size() > cap || max_new > cap - prompt.size()) return Err(ErrorCode::ResourceExhausted, "context");
  if (auto s = open(ch); !s.ok()) return s.error();
  StageGeneration g;
  // PRC-E-16: checked BEFORE every step, never inside one, so a frame is never half sent. On cancel the sealed
  // Cancel goes to the tail (it frees its slot and resets its KV state) and what was produced so far is returned.
  auto cancelled = [&]() {
    if (!cfg_.cancel_requested || !cfg_.cancel_requested()) return false;
    (void)close(ch);  // best effort: the tail's own receive timeout bounds cleanup if this send fails
    g.cancelled = true;
    g.remote_steps = link_->steps();
    return true;
  };
  int32_t tok = -1;
  for (size_t off = 0; off < prompt.size();) {
    if (cancelled()) return g;
    const size_t batch_end = cfg_.replay_from != 0 ? std::min<size_t>(cfg_.replay_from, prompt.size()) : prompt.size();
    const size_t n = off < batch_end ? std::min<size_t>(cfg_.limits.max_tokens_per_frame, batch_end - off) : 1;
    StageInput in;
    in.n_past = link_->position();
    in.tokens.assign(prompt.begin() + static_cast<std::ptrdiff_t>(off), prompt.begin() + static_cast<std::ptrdiff_t>(off + n));
    in.n_tokens = static_cast<uint32_t>(n);
    auto t = step(ch, in);
    if (!t.ok()) return t.error();
    tok = t.value();
    off += n;
  }
  for (;;) {
    if (is_eos && is_eos(tok)) { g.hit_eos = true; break; }
    g.tokens.push_back(tok);
    // PRC-F-10: one callback per accepted token, at most max_new of them (the loop below ends at max_new).
    if (cfg_.on_token) cfg_.on_token(tok);
    if (g.tokens.size() >= max_new) break;
    if (cancelled()) return g;
    StageInput in;
    in.n_past = link_->position(); in.tokens = {tok}; in.n_tokens = 1;
    auto t = step(ch, in);
    if (!t.ok()) return t.error();
    tok = t.value();
  }
  (void)close(ch);
  g.remote_steps = link_->steps();
  return g;
}

}  // namespace p2pgpu
