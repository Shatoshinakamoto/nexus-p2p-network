// stage_worker.cpp -- implementation of stage_worker.hpp (tail-stage worker building blocks).
//
// Purpose: argument parsing, identity-seed and trust-file loading, and the accept loop that serves two-stage
//   sessions over MtlsListener with one long-lived StageServer. See stage_worker.hpp for the trust boundaries
//   and the full list of controls; the SECURITY comments below mark where each one is applied.
// Dependencies: OpenSSL (OPENSSL_cleanse for wiping the seed), secure_file.hpp for the seed and trust files (POSIX and
//   Windows).
#include "p2pgpu/stage_worker.hpp"
#include "p2pgpu/cli_args.hpp"
#include "p2pgpu/secure_file.hpp"
#include "p2pgpu/spiffe_id.hpp"

#include <openssl/crypto.h>

#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <regex>
#include <sstream>
#include <thread>

namespace p2pgpu {
namespace {

// Value parsers (parse_uint, is_hex, lower, valid_id, valid_ipv4) are shared with p2p_stage_head: cli_args.hpp.
using cli::is_hex;
using cli::lower;
using cli::parse_stage_backend;
using cli::parse_uint;
using cli::valid_id;
using cli::valid_ipv4;

std::string utc_now() {
  const std::time_t t = std::time(nullptr);
  std::tm tm{};
#ifdef _WIN32
  gmtime_s(&tm, &t);  // the Windows CRT's thread-safe form (arguments reversed)
#else
  gmtime_r(&t, &tm);
#endif
  char buf[32];
  std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

}  // namespace

std::string sanitize_for_log(const std::string& s, size_t max_len) {
  std::string out;
  out.reserve(std::min(s.size(), max_len));
  for (char ch : s) {
    if (out.size() >= max_len) break;
    const auto c = static_cast<unsigned char>(ch);
    // SECURITY: only printable ASCII passes; CR/LF and other controls cannot start a forged line (CWE-117).
    out.push_back(c >= 0x20 && c < 0x7f ? static_cast<char>(c) : '?');
  }
  return out;
}

Result<StageWorkerOptions> parse_stage_worker_args(const std::vector<std::string>& args) {
  StageWorkerOptions o;
  auto bad = [](const std::string& flag, const char* why) {
    return Err(ErrorCode::InvalidArgument, flag + ": " + why);
  };
  for (size_t i = 0; i < args.size(); ++i) {
    const std::string& flag = args[i];
    if (flag.rfind("--", 0) != 0) return bad(sanitize_for_log(flag), "unexpected argument");
    if (i + 1 >= args.size()) return bad(flag, "missing value");
    const std::string& v = args[++i];
    uint64_t n = 0;
    if (flag == "--listen") {
      // host:port, IPv4 literal only (the listener binds IPv4).
      const auto colon = v.rfind(':');
      if (colon == std::string::npos || !valid_ipv4(v.substr(0, colon)) ||
          !parse_uint(v.substr(colon + 1), 1, 65535, n))
        return bad(flag, "expected IPV4:PORT, port 1-65535");
      o.bind_host = v.substr(0, colon);
      o.port = static_cast<uint16_t>(n);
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
    } else if (flag == "--allow-digest") {
      // Digests are compared as lowercase hex, exactly as plans carry them.
      if (!is_hex(v, 64)) return bad(flag, "must be 64 hex characters (SHA-256)");
      o.allowed_digests.insert(lower(v));
    } else if (flag == "--ledger") { o.ledger_path = v;
    } else if (flag == "--model") { o.model_path = v;
    } else if (flag == "--model-sha256") {
      if (!is_hex(v, 64)) return bad(flag, "must be 64 hex characters");
      o.model_sha256 = lower(v);
    } else if (flag == "--layers") {
      // BEGIN:END, half-open [BEGIN, END); the executor checks END against the model's layer count.
      const auto colon = v.find(':');
      uint64_t b = 0, e = 0;
      if (colon == std::string::npos || !parse_uint(v.substr(0, colon), 1, 4096, b) ||
          !parse_uint(v.substr(colon + 1), 2, 4096, e) || b >= e)
        return bad(flag, "expected BEGIN:END with 1 <= BEGIN < END <= 4096 (a tail stage never starts at 0)");
      o.layer_begin = static_cast<uint32_t>(b);
      o.layer_end = static_cast<uint32_t>(e);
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
    } else if (flag == "--sessions") {
      // SECURITY: bounded (CWE-770): each slot is one more KV cache in device memory and one more thread.
      if (!parse_uint(v, 1, 16, n)) return bad(flag, "must be 1-16");
      o.sessions = static_cast<uint32_t>(n);
    } else if (flag == "--max-sessions") {
      if (!parse_uint(v, 0, 1000000000, n)) return bad(flag, "must be 0-1000000000 (0 = no limit)");
      o.max_sessions = static_cast<uint32_t>(n);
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
      o.protocol_min = static_cast<uint16_t>(lo);
      o.protocol_max = static_cast<uint16_t>(hi);
    } else if (flag == "--accept-timeout-ms") {
      if (!parse_uint(v, 100, 60000, n)) return bad(flag, "must be 100-60000");
      o.accept_timeout_ms = static_cast<int>(n);
    } else {
      return bad(sanitize_for_log(flag), "unknown flag");
    }
  }
  // SECURITY: every control the worker relies on is mandatory; there are no insecure defaults (deny by default).
  struct Req { const char* flag; bool present; };
  const Req required[] = {
      {"--listen", o.port != 0},          {"--ca", !o.ca_path.empty()},
      {"--cert", !o.cert_path.empty()},   {"--key", !o.key_path.empty()},
      {"--peer-id", !o.peer_id.empty()},  {"--identity-seed", !o.identity_seed_path.empty()},
      {"--trust", !o.trust_path.empty()}, {"--trusted-gateway", !o.trusted_gateways.empty()},
      {"--model-sha256", !o.model_sha256.empty()}, {"--ledger", !o.ledger_path.empty()},
      {"--model", !o.model_path.empty()}, {"--layers", o.layer_end != 0},
  };
  for (const auto& r : required)
    if (!r.present) return bad(r.flag, "is required");
  // SECURITY: a worker serves exactly one model, the file it loaded and verified against --model-sha256. Plans
  // name the model by that same SHA-256, so the allow-list is that digest and nothing else: a plan for any other
  // model would run on the wrong weights (CWE-494, ADR-005 digest not name). --allow-digest stays accepted for
  // explicit configs but must repeat the pinned digest.
  for (const auto& d : o.allowed_digests)
    if (d != o.model_sha256) return bad("--allow-digest", "must equal --model-sha256 (a worker serves only the model it loaded)");
  o.allowed_digests = {o.model_sha256};
  return o;
}

Result<NodeIdentity> load_identity_seed(const std::string& path) {
  // SECURITY: one handle for the type, size, permission checks and the read (no stat-then-open race, CWE-367),
  // on POSIX and Windows alike (secure_file.hpp). A symlink is followed, as Kubernetes and most secret stores
  // mount secrets through symlinks, and the checks apply to the file it resolves to. Like ssh, a secret key that
  // anyone else can read or write is refused (CWE-732, NIST AC-6): POSIX group/other bits, Windows DACL entries.
  std::string buf;
  // SECURITY: the bytes are read straight into buf, which is wiped on every path below (CWE-226).
  struct Wipe { std::string& b; ~Wipe() { OPENSSL_cleanse(&b[0], b.capacity()); } } wipe{buf};
  switch (read_checked_file(path, 256, FileRule::OwnerOnly, buf)) {
    case FileReadError::None: break;
    case FileReadError::Open: return Err(ErrorCode::InvalidArgument, "identity seed file not found or unreadable");
    case FileReadError::NotRegular: return Err(ErrorCode::InvalidArgument, "identity seed is not a regular file");
    case FileReadError::Permissions:
      return Err(ErrorCode::InvalidArgument,
                 std::string("identity seed file ") + permission_fix(FileRule::OwnerOnly));
    case FileReadError::TooLarge: return Err(ErrorCode::InvalidArgument, "identity seed file too large");
    case FileReadError::Read: return Err(ErrorCode::InvalidArgument, "identity seed file unreadable");
  }
  const size_t len = buf.size();
  std::array<uint8_t, 32> seed{};
  // Accept exactly 64 hex characters, optionally followed by one "\n" or "\r\n".
  size_t hex_len = len;
  if (hex_len > 0 && buf[hex_len - 1] == '\n') --hex_len;
  if (hex_len > 0 && buf[hex_len - 1] == '\r') --hex_len;
  bool ok = hex_len == 64;
  for (size_t i = 0; ok && i < 32; ++i) {
    auto nib = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    const int hi = nib(buf[2 * i]), lo = nib(buf[2 * i + 1]);
    if (hi < 0 || lo < 0) ok = false;
    else seed[i] = static_cast<uint8_t>(hi << 4 | lo);
  }
  Result<NodeIdentity> id = ok ? NodeIdentity::from_seed(seed)
                               : Result<NodeIdentity>(Err(ErrorCode::InvalidArgument,
                                                          "identity seed must be 64 hex characters"));
  // SECURITY: wipe both copies of the secret seed (CWE-226). OPENSSL_cleanse is not optimized away.
  OPENSSL_cleanse(seed.data(), seed.size());
  return id;  // buf is wiped by its guard
}

Result<size_t> load_trust_file(const std::string& path, Ed25519Verifier& v) {
  // SECURITY: the trust file decides who may sign plans, so its integrity matters as much as the seed's secrecy.
  // Same one-handle pattern as load_identity_seed (CWE-367): a regular file, at most 1 MiB (bounded memory,
  // CWE-770), and not writable by anyone else (POSIX group/other bits, Windows DACL write rights), or anyone with
  // that write access could add their own gateway key (CWE-732). Reading it is fine: it holds public keys only.
  std::string content;
  switch (read_checked_file(path, 1u << 20, FileRule::NotWritableByOthers, content)) {
    case FileReadError::None: break;
    case FileReadError::Open: return Err(ErrorCode::InvalidArgument, "trust file not found or unreadable");
    case FileReadError::NotRegular: return Err(ErrorCode::InvalidArgument, "trust file is not a regular file");
    case FileReadError::Permissions:
      return Err(ErrorCode::InvalidArgument,
                 std::string("trust file ") + permission_fix(FileRule::NotWritableByOthers));
    case FileReadError::TooLarge: return Err(ErrorCode::ResourceExhausted, "trust file larger than 1 MiB");
    case FileReadError::Read: return Err(ErrorCode::InvalidArgument, "trust file unreadable");
  }
  std::istringstream in(content);
  std::set<std::string> seen;
  std::string line;
  size_t lineno = 0;
  while (std::getline(in, line)) {
    ++lineno;
    if (line.size() > 512) return Err(ErrorCode::InvalidArgument, "trust file line " + std::to_string(lineno) + " too long");
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const auto first = line.find_first_not_of(" \t");
    if (first == std::string::npos || line[first] == '#') continue;
    std::istringstream ss(line);
    std::string id, key, extra;
    ss >> id >> key;
    if (id.empty() || key.empty() || (ss >> extra) || !valid_id(id) || !is_hex(key, 64))
      return Err(ErrorCode::InvalidArgument, "trust file line " + std::to_string(lineno) +
                                                 ": expected '<signer_id> <64 hex public key>'");
    // SECURITY: a signer listed twice makes the trust store ambiguous; fail closed instead of picking one.
    if (!seen.insert(id).second)
      return Err(ErrorCode::InvalidArgument, "trust file line " + std::to_string(lineno) + ": duplicate signer id");
    if (seen.size() > 4096) return Err(ErrorCode::ResourceExhausted, "trust file has more than 4096 entries");
    if (auto s = v.set_trusted_key(id, lower(key)); !s.ok())
      return Err(ErrorCode::InvalidArgument, "trust file line " + std::to_string(lineno) + ": invalid public key");
  }
  if (seen.empty()) return Err(ErrorCode::InvalidArgument, "trust file has no entries");
  return seen.size();
}

Result<StageWorkerStats> run_stage_worker(MtlsListener& listener, const StageServerConfig& server_cfg,
                                          uint32_t max_sessions, int accept_timeout_ms,
                                          const std::atomic<bool>& stop,
                                          const std::function<void(const std::string&)>& log) {
  return run_stage_worker(listener, server_cfg, std::vector<StageCompute*>{server_cfg.compute}, max_sessions,
                          accept_timeout_ms, stop, log);
}

Result<StageWorkerStats> run_stage_worker(MtlsListener& listener, const StageServerConfig& server_cfg,
                                          const std::vector<StageCompute*>& slots, uint32_t max_sessions,
                                          int accept_timeout_ms, const std::atomic<bool>& stop,
                                          const std::function<void(const std::string&)>& log) {
  if (server_cfg.expected_session_id != 0)
    return Err(ErrorCode::InvalidArgument, "worker takes sessions from signed plans (expected_session_id must be 0)");
  if (server_cfg.allow_plaintext_dev_only)
    return Err(ErrorCode::InvalidArgument, "worker never allows plaintext sessions");  // CWE-319
  // SECURITY: a bounded number of distinct, non-null tail slots of one stage (CWE-20, CWE-770). A slot listed
  // twice would let two sessions share one KV cache and read each other's state (CWE-362, CWE-200).
  if (slots.empty() || slots.size() > 16) return Err(ErrorCode::InvalidArgument, "worker needs 1-16 session slots");
  for (size_t i = 0; i < slots.size(); ++i) {
    if (!slots[i] || !slots[i]->is_tail() || slots[i]->is_head())
      return Err(ErrorCode::InvalidArgument, "every session slot must be a tail stage");
    if (slots[i]->layer_begin() != slots[0]->layer_begin() || slots[i]->n_layer() != slots[0]->n_layer())
      return Err(ErrorCode::InvalidArgument, "session slots must be the same stage");
    for (size_t k = 0; k < i; ++k)
      if (slots[k] == slots[i]) return Err(ErrorCode::InvalidArgument, "session slot listed twice");
  }
  std::mutex mu;  // guards st, busy, live and calls of `log`
  std::condition_variable freed;
  auto emit = [&](const std::string& msg) {  // caller holds mu
    if (log) log(utc_now() + " " + msg);
  };
  StageWorkerStats st;
  // SECURITY: ONE server for the worker's lifetime, so its replay cache (and loaded ledger) spans every
  // session; a fresh server per connection would let a spent plan be replayed until the ledger is re-read.
  StageServerConfig cfg = server_cfg;
  if (!cfg.compute) cfg.compute = slots[0];
  StageServer server(cfg);
  std::vector<bool> busy(slots.size(), false);
  std::vector<std::thread> threads;
  uint64_t handled = 0;
  {
    std::lock_guard<std::mutex> lk(mu);
    emit("event=listening port=" + std::to_string(listener.port()) + " slots=" + std::to_string(slots.size()));
  }
  // One session on slot `slot`; runs on its own thread when there are several slots.
  auto serve = [&](std::unique_ptr<Transport> t, size_t slot) {
    const std::string peer = sanitize_for_log(t->peer_identity());
    // Unbound channel (session 0): StageServer binds it to the signed plan's session after verification.
    Channel ch(std::move(t), 0, stage_max_payload(server_cfg.limits));
    uint64_t steps = 0;
    const Status s = server.serve_session(ch, slots[slot], &steps);
    ch.close();
    std::lock_guard<std::mutex> lk(mu);
    if (s.ok()) {
      ++st.sessions_ok;
      emit("event=session_ok peer=" + peer + " session=" + std::to_string(ch.session_id()) +
           " steps=" + std::to_string(steps) + " slot=" + std::to_string(slot));
    } else {
      ++st.sessions_failed;
      // SECURITY: the error code is logged, not the detail text, which may echo peer-controlled values.
      emit("event=session_rejected peer=" + peer + " code=" + to_string(s.error().code) +
           " steps=" + std::to_string(steps) + " slot=" + std::to_string(slot));
    }
    busy[slot] = false;
    freed.notify_all();
  };
  while (!stop.load() && (max_sessions == 0 || handled < max_sessions)) {
    // SECURITY: wait for a free slot BEFORE accepting, so a busy worker never holds more connections than it
    // can serve (CWE-400). The wait is bounded so `stop` is still seen.
    size_t slot = slots.size();
    {
      std::unique_lock<std::mutex> lk(mu);
      for (size_t i = 0; i < busy.size(); ++i)
        if (!busy[i]) { slot = i; break; }
      if (slot == slots.size()) {
        freed.wait_for(lk, std::chrono::milliseconds(accept_timeout_ms));
        continue;
      }
    }
    auto conn = listener.accept(accept_timeout_ms);
    if (!conn.ok()) {
      // Truncated = no client within the poll window: not an event. Anything else is a failed handshake
      // (wrong CA, revoked, no certificate, slow client), which is logged and never ends the loop.
      if (conn.error().code != ErrorCode::Truncated) {
        std::lock_guard<std::mutex> lk(mu);
        ++st.handshakes_failed;
        emit(std::string("event=handshake_failed code=") + to_string(conn.error().code));
      }
      continue;
    }
    ++handled;
    {
      std::lock_guard<std::mutex> lk(mu);
      busy[slot] = true;
      emit("event=connection_accepted peer=" + sanitize_for_log(conn.value()->peer_identity()) +
           " slot=" + std::to_string(slot));
    }
    if (slots.size() == 1) {
      serve(std::move(conn.value()), slot);  // one slot: serve inline, exactly one session at a time
    } else {
      threads.emplace_back(serve, std::move(conn.value()), slot);
    }
  }
  for (auto& t : threads) t.join();  // every session ends by its own deadlines (recv/send timeouts)
  st.steps = server.steps_served();
  return st;
}

}  // namespace p2pgpu
