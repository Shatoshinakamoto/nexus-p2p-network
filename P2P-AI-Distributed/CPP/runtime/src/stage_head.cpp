// stage_head.cpp -- implementation of stage_head.hpp (head-side driver building blocks).
//
// Purpose: argument parsing, plan file decoding and the head's own plan authorization, prompt input, output
//   filtering, and one StageHead session over MtlsTransport. See stage_head.hpp for the trust boundaries and the
//   full list of controls; the SECURITY comments below mark where each one is applied.
// Dependencies: libsodium (sodium_base642bin: vetted, constant-time strict base64), OpenSSL via MtlsTransport,
//   secure_file.hpp for the plan and prompt files (POSIX and Windows).
#include "p2pgpu/stage_head.hpp"

#include <sodium.h>

#include <algorithm>
#include <iostream>
#include <memory>

#include "p2pgpu/cli_args.hpp"
#include "p2pgpu/spiffe_id.hpp"
#include "p2pgpu/mtls_transport.hpp"
#include "p2pgpu/secure_file.hpp"

namespace p2pgpu {
namespace {

using cli::is_hex;
using cli::lower;
using cli::parse_ipv4_port;
using cli::parse_stage_backend;
using cli::parse_uint;
using cli::valid_id;

// Replaces non-printable ASCII with '?' and caps the length (CWE-117). Same rule as the worker's
// sanitize_for_log, kept local so this file does not depend on the worker library.
std::string safe_log(const std::string& s, size_t max_len = 128) {
  std::string out;
  for (char ch : s) {
    if (out.size() >= max_len) break;
    const auto c = static_cast<unsigned char>(ch);
    out.push_back(c >= 0x20 && c < 0x7f ? static_cast<char>(c) : '?');
  }
  return out;
}

// Reads a whole regular file of at most max_bytes. SECURITY: one handle for the checks and the read (no
// check-then-open race, CWE-367); a FIFO or device is refused; the size is bounded before and while reading
// (CWE-770). POSIX and Windows through secure_file.hpp.
Result<std::string> read_bounded_file(const std::string& path, size_t max_bytes, const char* what) {
  std::string out;
  switch (read_checked_file(path, max_bytes, FileRule::Any, out)) {
    case FileReadError::None: return out;
    case FileReadError::Open:
    case FileReadError::Permissions: return Err(ErrorCode::InvalidArgument, std::string(what) + " file not found or unreadable");
    case FileReadError::NotRegular: return Err(ErrorCode::InvalidArgument, std::string(what) + " is not a regular file");
    case FileReadError::TooLarge: return Err(ErrorCode::PayloadTooLarge, std::string(what) + " file too large");
    case FileReadError::Read: break;
  }
  return Err(ErrorCode::InvalidArgument, std::string(what) + " file unreadable");
}

}  // namespace

Result<StageHeadOptions> parse_stage_head_args(const std::vector<std::string>& args) {
  StageHeadOptions o;
  auto bad = [](const std::string& flag, const char* why) {
    return Err(ErrorCode::InvalidArgument, flag + ": " + why);
  };
  for (size_t i = 0; i < args.size(); ++i) {
    const std::string& flag = args[i];
    if (flag.rfind("--", 0) != 0) return bad(safe_log(flag), "unexpected argument");
    if (i + 1 >= args.size()) return bad(safe_log(flag), "missing value");
    const std::string& v = args[++i];
    uint64_t n = 0;
    if (flag == "--connect") {
      if (!parse_ipv4_port(v, o.connect_host, o.connect_port)) return bad(flag, "expected IPV4:PORT, port 1-65535");
    } else if (flag == "--next") {
      if (!parse_next_peer(v, o.next_peers)) return bad(flag, "expected PEER_ID=IPV4:PORT, each peer once, at most 64");
    } else if (flag == "--activation-codec") {
      if (!parse_activation_codec(v, o.codec)) return bad(flag, "must be one of none, lz4, zstd, adaptive, f16");
    } else if (flag == "--probe" || flag == "--resume") {
      if (v != "on" && v != "off") return bad(flag, "must be on or off");
      (flag == "--probe" ? o.probe : o.resume) = v == "on";
    } else if (flag == "--failover-plan") {
      if (v.empty() || o.failover_plans.size() + 1 >= kMaxRecoveryAttempts) return bad(flag, "needs a path, at most 7 times");
      o.failover_plans.push_back(v);
    } else if (flag == "--checkpoint") { o.checkpoint_path = v;
    } else if (flag == "--checkpoint-key") { o.checkpoint_key_path = v;
    } else if (flag == "--replay") {
      if (v != "fast" && v != "exact") return bad(flag, "must be fast or exact");
      o.replay_exact = v == "exact";
    } else if (flag == "--checkpoint-every") {
      if (!parse_uint(v, 1, 4096, n)) return bad(flag, "must be 1-4096");
      o.checkpoint_every = static_cast<uint32_t>(n);
    } else if (flag == "--ca") { o.ca_path = v;
    } else if (flag == "--cert") { o.cert_path = v;
    } else if (flag == "--key") { o.key_path = v;
    } else if (flag == "--crl") { o.crl_path = v;
    } else if (flag == "--peer-id") {
      // SECURITY: the peer id is the <id> of this node's SPIFFE ID, so it uses the SPIFFE path alphabet
      // (no ':'); an id the certificate cannot carry would never authenticate (CWE-20, spiffe_id.hpp).
      if (!valid_spiffe_peer_id(v)) return bad(flag, "must match [A-Za-z0-9._-]{1,128}");
      o.peer_id = v;
    } else if (flag == "--trust-domain") {
      if (!valid_trust_domain(v)) return bad(flag, "must match [a-z0-9._-]{1,255}");
      o.trust_domain = v;
    } else if (flag == "--identity-seed") { o.identity_seed_path = v;
    } else if (flag == "--trust") { o.trust_path = v;
    } else if (flag == "--trusted-gateway") {
      if (!valid_id(v)) return bad(flag, "must match [A-Za-z0-9._:-]{1,128}");
      o.trusted_gateways.insert(v);
    } else if (flag == "--plan") { o.plan_path = v;
    } else if (flag == "--model") { o.model_path = v;
    } else if (flag == "--model-sha256") {
      if (!is_hex(v, 64)) return bad(flag, "must be 64 hex characters");
      o.model_sha256 = lower(v);  // plans carry the digest in lower case
    } else if (flag == "--prompt-file") {
      if (v.empty()) return bad(flag, "must be a path or - for stdin");
      o.prompt_path = v;
    } else if (flag == "--prompt-format") {
      if (v == "raw") o.chat_prompt = false;
      else if (v == "chatml") o.chat_prompt = true;
      else return bad(flag, "must be raw or chatml");
    } else if (flag == "--max-new-tokens") {
      if (!parse_uint(v, 1, 4096, n)) return bad(flag, "must be 1-4096");
      o.max_new_tokens = static_cast<uint32_t>(n);
    } else if (flag == "--n-ctx") {
      if (!parse_uint(v, 16, 32768, n)) return bad(flag, "must be 16-32768");
      o.n_ctx = static_cast<uint32_t>(n);
    } else if (flag == "--max-model-bytes") {
      // SECURITY: the cap on the GGUF file size stays (CWE-770); this only lets the operator raise it for a big
      // model. 1 MiB to 4 TiB.
      if (!parse_uint(v, 1ull << 20, 1ull << 42, n)) return bad(flag, "must be 1048576-4398046511104 (bytes)");
      o.max_model_bytes = n;
    } else if (flag == "--threads") {
      if (!parse_uint(v, 0, 1024, n)) return bad(flag, "must be 0-1024 (0 = all cores)");
      o.threads = static_cast<int32_t>(n);
    } else if (flag == "--backend") {
      if (!parse_stage_backend(v, o.backend)) return bad(flag, "must be one of cpu, vulkan, rocm, hip, cuda, metal");
    } else if (flag == "--gpu-device") {
      if (!parse_uint(v, 0, 63, n)) return bad(flag, "must be 0-63");
      o.gpu_device = static_cast<uint32_t>(n);
    } else if (flag == "--connect-timeout-ms") {
      if (!parse_uint(v, 100, 60000, n)) return bad(flag, "must be 100-60000");
      o.connect_timeout_ms = static_cast<int>(n);
    } else if (flag == "--recv-timeout-ms") {
      if (!parse_uint(v, 100, 600000, n)) return bad(flag, "must be 100-600000");
      o.recv_timeout_ms = static_cast<int>(n);
    } else if (flag == "--send-timeout-ms") {
      if (!parse_uint(v, 100, 600000, n)) return bad(flag, "must be 100-600000");
      o.send_timeout_ms = static_cast<int>(n);
    } else if (flag == "--protocol-range") {
      // MIN:MAX, decimal, 1 <= MIN <= MAX <= 1000 (kStageVersionFloor..kStageVersionCeiling).
      const auto colon = v.find(':');
      uint64_t lo = 0, hi = 0;
      if (colon == std::string::npos || !parse_uint(v.substr(0, colon), kStageVersionFloor, kStageVersionCeiling, lo) ||
          !parse_uint(v.substr(colon + 1), kStageVersionFloor, kStageVersionCeiling, hi) || lo > hi)
        return bad(flag, "expected MIN:MAX with 1 <= MIN <= MAX <= 1000");
      o.negotiate_version = true;
      o.protocol_min = static_cast<uint16_t>(lo);
      o.protocol_max = static_cast<uint16_t>(hi);
    } else if (flag == "--stream") {
      if (v == "on") o.stream = true;
      else if (v == "off") o.stream = false;
      else return bad(flag, "must be on or off");
    } else if (flag == "--mode") {
      if (v == "once") o.serve = false;
      else if (v == "serve") o.serve = true;
      else return bad(flag, "must be once or serve");
    } else if (flag == "--layers") {
      // B:E, 0 <= B < E <= 100000, decimal.
      const auto colon = v.find(':');
      uint64_t b = 0, e = 0;
      if (colon == std::string::npos || !parse_uint(v.substr(0, colon), 0, 100000, b) ||
          !parse_uint(v.substr(colon + 1), 1, 100000, e) || b >= e)
        return bad(flag, "expected BEGIN:END with BEGIN < END");
      o.serve_preload = true;
      o.serve_layer_begin = static_cast<uint32_t>(b);
      o.serve_layer_end = static_cast<uint32_t>(e);
    } else if (flag == "--prompt") {
      // SECURITY: a prompt on the command line is visible to every local user in the process list (CWE-214).
      return bad(flag, "is not supported: put the prompt in a file and use --prompt-file (or - for stdin)");
    } else {
      return bad(safe_log(flag), "unknown flag");
    }
  }
  // SECURITY: every control is mandatory; there are no insecure defaults (deny by default).
  struct Req { const char* flag; bool present; };
  const Req required[] = {
      {"--connect or --next", o.connect_port != 0 || !o.next_peers.empty()}, {"--ca", !o.ca_path.empty()},
      {"--cert", !o.cert_path.empty()},       {"--key", !o.key_path.empty()},
      {"--peer-id", !o.peer_id.empty()},      {"--identity-seed", !o.identity_seed_path.empty()},
      {"--trust", !o.trust_path.empty()},     {"--trusted-gateway", !o.trusted_gateways.empty()},
      {"--model", !o.model_path.empty()},     {"--model-sha256", !o.model_sha256.empty()},
  };
  for (const auto& r : required)
    if (!r.present) return bad(r.flag, "is required");
  if (o.serve) {
    // Resident mode: plans and prompts come per request on stdin, never from files named at start.
    if (!o.plan_path.empty()) return bad("--plan", "is not used with --mode serve (each request carries its plan)");
    if (!o.prompt_path.empty()) return bad("--prompt-file", "is not used with --mode serve (each request carries its prompt)");
    if (!o.failover_plans.empty() || !o.checkpoint_path.empty() || o.resume || o.replay_exact)
      return bad("--failover-plan, --checkpoint, --resume, --replay", "are only used with --mode once");
  } else {
    if (o.plan_path.empty()) return bad("--plan", "is required");
    // SECURITY: a resumed prompt comes from the authenticated checkpoint; a second source would be ambiguous.
    if (o.resume != o.prompt_path.empty()) return bad("--prompt-file", o.resume ? "is not used with --resume on" : "is required");
    if (o.checkpoint_path.empty() != o.checkpoint_key_path.empty()) return bad("--checkpoint", "and --checkpoint-key go together");
    if (o.resume && o.checkpoint_path.empty()) return bad("--resume", "needs --checkpoint and --checkpoint-key");
    if (o.serve_preload) return bad("--layers", "is only used with --mode serve");
  }
  // --stream is for one-request mode; resident mode streams per request (RUNS), so a flag there would be ignored.
  if (o.serve && o.stream) return bad("--stream", "is not used with --mode serve (use the RUNS request)");
  if ((o.codec.f16 || o.probe) && o.protocol_max < kStageVersionF16)
    return bad(o.probe ? "--probe" : "--activation-codec f16", "needs --protocol-range with a maximum of 2 or more");
  return o;
}

Result<ExecutionPlan> decode_plan_b64(const std::string& raw) {
  if (raw.size() > kMaxPlanFileBytes) return Err(ErrorCode::PayloadTooLarge, "plan text");
  // Leading and trailing whitespace (a final newline from `jq -r` or an editor) is not part of the value.
  const auto first = raw.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) return Err(ErrorCode::InvalidPlan, "plan file is empty");
  const std::string text = raw.substr(first, raw.find_last_not_of(" \t\r\n") - first + 1);
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init");
  // SECURITY: strict standard base64 via libsodium (padding required, non-canonical trailing bits refused);
  // only whitespace may be ignored, and the whole text must be consumed (CWE-20).
  std::vector<uint8_t> bin(text.size() / 4 * 3 + 3);
  size_t bin_len = 0;
  const char* end = nullptr;
  if (sodium_base642bin(bin.data(), bin.size(), text.data(), text.size(), " \t\r\n", &bin_len, &end,
                        sodium_base64_VARIANT_ORIGINAL) != 0 ||
      end != text.data() + text.size() || bin_len == 0)
    return Err(ErrorCode::InvalidPlan, "plan is not valid base64 (expected the plan_b64 value)");
  bin.resize(bin_len);
  // decode_plan bounds the size and accepts only canonical encodings (signed bytes == parsed fields).
  return decode_plan(bin);
}

Result<ExecutionPlan> load_plan_file(const std::string& path) {
  auto text = read_bounded_file(path, kMaxPlanFileBytes, "plan");
  if (!text.ok()) return text.error();
  return decode_plan_b64(text.value());
}

Result<StageAssignment> authorize_head_plan(const ExecutionPlan& plan, const StageHeadOptions& o,
                                            const Ed25519Verifier& verifier, int64_t now_s) {
  WorkerPolicy pol;
  pol.local_peer_id = o.peer_id;
  pol.local_device_count = 1;              // CPU stage; the plan must name device 0
  pol.allowed_digests = {o.model_sha256};  // SECURITY: only the model this head loads and verifies (ADR-005)
  pol.trusted_gateways = o.trusted_gateways;
  // A fresh cache: the head does not keep a ledger. The tail is the replay enforcement point (CWE-294) and the
  // head never retries a plan.
  PlanReplayCache cache;
  // SECURITY: structure, trusted signer, TTL, clock skew, expiry, signature, digest, own stage and device, all
  // before the model is loaded or the network is touched (CWE-345, NIST AC-3).
  auto mine = authorize_plan(plan, pol, verifier, cache, now_s);
  if (!mine.ok()) return mine.error();
  if (plan.stages.size() < 2) return Err(ErrorCode::NotAssigned, "a plan needs at least two stages");
  if (mine.value().index != 0) return Err(ErrorCode::NotAssigned, "this node is not stage 0 (the head) of the plan");
  // SECURITY: every peer once: a hop's messages are bound to the two peers' keys (stage_protocol.cpp, CWE-345).
  std::set<std::string> peers;
  for (const auto& st : plan.stages)
    if (!peers.insert(st.peer_id).second) return Err(ErrorCode::NotAssigned, "a peer holds two stages of the plan");
  // The tail signs every frame it sends; without its pinned key nothing it says could be verified.
  if (!verifier.has_key(plan.stages[1].peer_id))
    return Err(ErrorCode::UntrustedSigner, "the tail peer '" + safe_log(plan.stages[1].peer_id) + "' has no key in the trust file");
  return mine.value();
}

Result<std::vector<ChatPromptTurn>> parse_chat_prompt(const std::string& text) {
  if (text.size() > kMaxPromptBytes) return Err(ErrorCode::PayloadTooLarge, "chat prompt");
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init");
  std::vector<ChatPromptTurn> turns;
  size_t pos = 0, line_no = 0;
  while (pos < text.size()) {
    size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) nl = text.size();
    std::string line = text.substr(pos, nl - pos);
    pos = nl + 1;
    ++line_no;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    const size_t tab = line.find('\t');
    if (tab == std::string::npos)
      return Err(ErrorCode::InvalidArgument, "chat prompt line " + std::to_string(line_no) + ": expected ROLE<TAB>BASE64");
    ChatPromptTurn t;
    t.role = line.substr(0, tab);
    // SECURITY: allow-listed roles only (CWE-20).
    if (t.role != "system" && t.role != "user" && t.role != "assistant")
      return Err(ErrorCode::InvalidArgument, "chat prompt line " + std::to_string(line_no) + ": role must be system, user or assistant");
    const std::string b64 = line.substr(tab + 1);
    if (!b64.empty()) {
      std::vector<uint8_t> bin(b64.size() / 4 * 3 + 3);
      size_t bin_len = 0;
      const char* end = nullptr;
      // SECURITY: strict standard base64, nothing ignored, the whole field consumed (CWE-20).
      if (sodium_base642bin(bin.data(), bin.size(), b64.data(), b64.size(), nullptr, &bin_len, &end,
                            sodium_base64_VARIANT_ORIGINAL) != 0 || end != b64.data() + b64.size())
        return Err(ErrorCode::InvalidArgument, "chat prompt line " + std::to_string(line_no) + ": content is not valid base64");
      t.content.assign(reinterpret_cast<const char*>(bin.data()), bin_len);
    }
    turns.push_back(std::move(t));
    if (turns.size() > 512) return Err(ErrorCode::InvalidArgument, "chat prompt has more than 512 turns");
  }
  if (turns.empty()) return Err(ErrorCode::InvalidArgument, "chat prompt has no turns");
  return turns;
}

Result<CheckpointKey> load_checkpoint_key(const std::string& path) {
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init");
  std::string buf;
  // SECURITY: read straight into buf, wiped on every path (CWE-226); owner-only file (CWE-732).
  struct Wipe { std::string& b; ~Wipe() { sodium_memzero(&b[0], b.capacity()); } } wipe{buf};
  const auto r = read_checked_file(path, 256, FileRule::OwnerOnly, buf);
  if (r == FileReadError::Permissions)
    return Err(ErrorCode::InvalidArgument, std::string("checkpoint key file ") + permission_fix(FileRule::OwnerOnly));
  if (r != FileReadError::None) return Err(ErrorCode::InvalidArgument, "checkpoint key file not found or unreadable");
  size_t n = buf.size();
  while (n > 64 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) --n;
  CheckpointKey key;
  size_t got = 0;
  if (n != 64 || sodium_hex2bin(key.k.data(), key.k.size(), buf.data(), n, nullptr, &got, nullptr) != 0 || got != 32)
    return Err(ErrorCode::InvalidArgument, "checkpoint key must be 64 hex characters");
  return key;
}

Result<SessionCheckpoint> load_checkpoint(const StageHeadOptions& o, const CheckpointKey& key) {
  auto f = read_bounded_file(o.checkpoint_path, 1u << 20, "checkpoint");
  if (!f.ok()) return f.error();
  auto c = open_checkpoint(std::vector<uint8_t>(f.value().begin(), f.value().end()), key);
  if (!c.ok()) return c;
  // SECURITY: token ids mean something else in another model; never continue with different weights (CWE-494).
  if (c.value().model_digest != o.model_sha256) return Err(ErrorCode::ModelNotAllowed, "the checkpoint belongs to another model");
  return c;
}

Result<std::string> read_prompt(const std::string& path) {
  std::string p;
  if (path == "-") {
    // stdin: bounded read (CWE-770).
    char buf[4096];
    while (std::cin.read(buf, sizeof buf) || std::cin.gcount() > 0) {
      if (p.size() + static_cast<size_t>(std::cin.gcount()) > kMaxPromptBytes)
        return Err(ErrorCode::PayloadTooLarge, "prompt larger than 1 MiB");
      p.append(buf, static_cast<size_t>(std::cin.gcount()));
    }
  } else {
    auto f = read_bounded_file(path, kMaxPromptBytes, "prompt");
    if (!f.ok()) return f.error();
    p = std::move(f.value());
  }
  if (p.find_first_not_of(" \t\r\n") == std::string::npos) return Err(ErrorCode::InvalidArgument, "prompt is empty");
  return p;
}

std::string sanitize_model_output(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (char ch : s) {
    const auto c = static_cast<unsigned char>(ch);
    // SECURITY: no ESC or other controls reach the terminal (CWE-150); newline and tab are text.
    if ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7f) continue;
    out.push_back(ch);
  }
  return out;
}

Result<ServeRequest> parse_serve_request(const std::string& line) {
  auto bad = [] { return Err(ErrorCode::InvalidArgument, "malformed serve request line"); };
  if (line.size() > kMaxServeLineBytes) return bad();
  // "RUN " = the whole text in the OK answer; "RUNS " = per-token TOKEN frames first (PRC-F-10).
  bool stream = false;
  std::string prefix = "P2PHEAD1 RUN ";
  if (line.rfind("P2PHEAD1 RUNS ", 0) == 0) { prefix = "P2PHEAD1 RUNS "; stream = true; }
  if (line.rfind(prefix, 0) != 0) return bad();
  // Exactly three decimal fields separated by single spaces. SECURITY: strict format, no signs, no leading zeros
  // and bounded values before any byte of the payload is read (CWE-20, CWE-770).
  std::vector<std::string> f;
  size_t pos = prefix.size();
  while (pos <= line.size()) {
    const size_t sp = line.find(' ', pos);
    const size_t end = sp == std::string::npos ? line.size() : sp;
    f.push_back(line.substr(pos, end - pos));
    if (sp == std::string::npos) break;
    pos = sp + 1;
  }
  if (f.size() != 3) return bad();
  for (const auto& x : f)
    if (x.empty() || x.size() > 8 || (x.size() > 1 && x[0] == '0')) return bad();
  uint64_t plan = 0, prompt = 0, max_new = 0;
  if (!parse_uint(f[0], 1, kMaxPlanFileBytes, plan) || !parse_uint(f[1], 1, kMaxPromptBytes, prompt) ||
      !parse_uint(f[2], 1, 4096, max_new))
    return bad();
  ServeRequest r;
  r.stream = stream;
  r.plan_bytes = static_cast<size_t>(plan);
  r.prompt_bytes = static_cast<size_t>(prompt);
  r.max_new_tokens = static_cast<uint32_t>(max_new);
  return r;
}

bool is_serve_cancel_line(const std::string& line) { return line == "P2PHEAD1 CANCEL"; }

std::string serve_token_line(size_t text_bytes) { return "P2PHEAD1 TOKEN " + std::to_string(text_bytes) + "\n"; }

std::string serve_cancelled_line(size_t text_bytes, size_t tokens, size_t prompt_tokens) {
  return "P2PHEAD1 CANCELLED " + std::to_string(text_bytes) + " " + std::to_string(tokens) + " " +
         std::to_string(prompt_tokens) + "\n";
}

std::string serve_token_frames(const std::string& piece) {
  // SECURITY: every frame's length is bounded (CWE-770) so a model with a huge vocabulary entry cannot make one
  // unbounded write; the caller applies kMaxStreamTotalBytes across the whole request.
  std::string out;
  for (size_t off = 0; off < piece.size(); off += kMaxStreamPieceBytes) {
    const size_t n = std::min(kMaxStreamPieceBytes, piece.size() - off);
    out += serve_token_line(n);
    out.append(piece, off, n);
  }
  return out;
}

std::string serve_ready_line(uint32_t layer_begin, uint32_t layer_end) {
  return "P2PHEAD1 READY " + std::to_string(layer_begin) + " " + std::to_string(layer_end) + "\n";
}

std::string serve_ok_line(size_t text_bytes, size_t tokens, bool hit_eos, size_t prompt_tokens) {
  return "P2PHEAD1 OK " + std::to_string(text_bytes) + " " + std::to_string(tokens) + " " + (hit_eos ? "1" : "0") +
         " " + std::to_string(prompt_tokens) + "\n";
}

std::string serve_err_message(int code, const std::string& detail) {
  // SECURITY: the detail is a status text, reduced to printable ASCII and capped (CWE-117); never model output.
  const std::string d = safe_log(detail, 300);
  return "P2PHEAD1 ERR " + std::to_string(code == 1 ? 1 : 2) + " " + std::to_string(d.size()) + "\n" + d;
}

Result<StageGeneration> run_stage_head_session(const StageHeadOptions& o, const ExecutionPlan& plan,
                                               const NodeIdentity& identity, const Ed25519Verifier& verifier,
                                               StageCompute* compute, const std::vector<int32_t>& prompt,
                                               const std::function<bool(int32_t)>& is_eos,
                                               const StageHeadHooks* hooks) {
  if (plan.stages.size() < 2) return Err(ErrorCode::NotAssigned, "a plan needs at least two stages");
  PeerAddress at{o.connect_host, o.connect_port};
  if (auto it = o.next_peers.find(plan.stages[1].peer_id); it != o.next_peers.end()) at = it->second;
  if (at.port == 0) return Err(ErrorCode::NotAssigned, "no --next or --connect address for the plan's stage 1");
  MtlsTransport::Config tls;
  tls.ca_cert_path = o.ca_path;
  tls.client_cert_path = o.cert_path;
  tls.client_key_path = o.key_path;
  tls.crl_path = o.crl_path;  // a non-empty path turns CRL checking on
  tls.verify_peer = true;     // SECURITY: the tail must present a certificate from --ca (CWE-295)
  tls.trust_domain = o.trust_domain;  // empty: any trust domain under --ca
  // SECURITY: the tail's SPIFFE ID must name the plan's stage-1 peer (CWE-287, CWE-290). StageHead checks
  // the bound identity against the plan again before it sends anything.
  tls.expected_peer_id = plan.stages[1].peer_id;
  auto t = std::make_unique<MtlsTransport>();
  if (auto s = t->initialize(tls); !s.ok()) return s.error();
  if (auto c = t->connect(at.host, at.port, o.connect_timeout_ms); !c.ok()) return c.error();

  StageHeadConfig hcfg;
  hcfg.plan = plan;
  hcfg.local_peer_id = o.peer_id;
  hcfg.verifier = &verifier;
  hcfg.identity = &identity;
  hcfg.compute = compute;
  hcfg.allow_plaintext_dev_only = false;  // SECURITY: never (CWE-319)
  hcfg.recv_timeout_ms = o.recv_timeout_ms;
  hcfg.send_timeout_ms = o.send_timeout_ms;
  hcfg.negotiate_version = o.negotiate_version;  // PRC-F-09 (opt-in)
  hcfg.protocol_min = o.protocol_min;
  hcfg.protocol_max = o.protocol_max;
  hcfg.activation_compression = o.codec.algorithm;
  hcfg.adaptive_compression = o.codec.adaptive;
  hcfg.activation_f16 = o.codec.f16;
  hcfg.probe_link = o.probe;
  if (hooks) {
    hcfg.cancel_requested = hooks->cancel_requested;  // PRC-E-16 / PRC-F-11
    hcfg.on_token = hooks->on_token;                  // PRC-F-10
    hcfg.on_link = hooks->on_link;
    hcfg.replay_from = hooks->replay_from;
  }
  Channel ch(std::move(t), plan.session_id, stage_max_payload(hcfg.limits));
  StageHead head(hcfg);
  return head.generate(ch, prompt, o.max_new_tokens, is_eos);
}

}  // namespace p2pgpu
