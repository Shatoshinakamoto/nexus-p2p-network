// stage_worker.cpp -- implementation of stage_worker.hpp (tail and middle stage worker building blocks).
//
// Purpose: argument parsing, identity-seed and trust-file loading, and the accept loop that serves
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
#include <map>
#include <memory>
#include <mutex>
#include <optional>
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

bool parse_next_peer(const std::string& v, PeerAddressBook& book) {
  const auto eq = v.find('=');
  PeerAddress a;
  if (eq == std::string::npos || !valid_spiffe_peer_id(v.substr(0, eq)) ||
      !cli::parse_ipv4_port(v.substr(eq + 1), a.host, a.port) || book.size() >= kMaxNextPeers)
    return false;
  return book.emplace(v.substr(0, eq), a).second;  // SECURITY: an ambiguous address book is refused
}

bool parse_activation_codec(const std::string& v, ActivationCodec& out) {
  out = {};
  if (v == "none") return true;
  if (v == "lz4") { out.algorithm = CompressionAlgorithm::LZ4; return true; }
  if (v == "zstd") { out.algorithm = CompressionAlgorithm::ZSTD; return true; }
  if (v == "adaptive") { out.adaptive = true; return true; }
  if (v == "f16") { out.f16 = true; return true; }
  return false;
}

std::function<Result<Channel>(const ExecutionPlan&, const StageAssignment&)> make_mtls_next_connector(
    MtlsTransport::Config tls, PeerAddressBook book, StageLimits limits, int connect_timeout_ms) {
  return [=](const ExecutionPlan& plan, const StageAssignment& next) -> Result<Channel> {
    // SECURITY: only an address the operator configured, never one from the plan or a peer (CWE-918).
    auto it = book.find(next.peer_id);
    if (it == book.end()) return Err(ErrorCode::NotAssigned, "no --next address for the plan's next stage");
    MtlsTransport::Config c = tls;
    c.verify_peer = true;                // CWE-295
    c.expected_peer_id = next.peer_id;   // SECURITY: the certificate must name the plan's next peer (CWE-290)
    auto t = std::make_unique<MtlsTransport>();
    if (auto s = t->initialize(c); !s.ok()) return s.error();
    if (auto r = t->connect(it->second.host, it->second.port, connect_timeout_ms); !r.ok()) return r.error();
    return Channel(std::move(t), plan.session_id, stage_max_payload(limits));
  };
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
        return bad(flag, "expected BEGIN:END with 1 <= BEGIN < END <= 4096 (a worker never holds the first layer)");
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
    } else if (flag == "--next") {
      if (!parse_next_peer(v, o.next_peers)) return bad(flag, "expected PEER_ID=IPV4:PORT, each peer once, at most 64");
    } else if (flag == "--next-codec") {
      if (!parse_activation_codec(v, o.next_codec)) return bad(flag, "must be one of none, lz4, zstd, adaptive, f16");
    } else if (flag == "--accept-compressed") {
      if (v == "on") o.accept_compressed = true;
      else if (v == "off") o.accept_compressed = false;
      else return bad(flag, "must be on or off");
    } else if (flag == "--connect-timeout-ms") {
      if (!parse_uint(v, 100, 60000, n)) return bad(flag, "must be 100-60000");
      o.connect_timeout_ms = static_cast<int>(n);
    } else if (flag == "--queue") {
      // SECURITY: bounded (CWE-770): every waiting connection holds one socket and one TLS session.
      if (!parse_uint(v, 0, 256, n)) return bad(flag, "must be 0-256");
      o.queue = static_cast<uint32_t>(n);
    } else if (flag == "--queue-timeout-ms") {
      if (!parse_uint(v, 100, 600000, n)) return bad(flag, "must be 100-600000");
      o.queue_timeout_ms = static_cast<int>(n);
    } else if (flag == "--sessions-per-peer") {
      if (!parse_uint(v, 0, 16, n)) return bad(flag, "must be 0-16 (0 = no cap)");
      o.sessions_per_peer = static_cast<uint32_t>(n);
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
  if (o.sessions_per_peer != 0 && o.queue == 0) return bad("--sessions-per-peer", "needs --queue (a peer at its cap has to wait somewhere)");
  if (o.next_codec.f16 && o.protocol_max < kStageVersionF16) return bad("--next-codec", "f16 needs --protocol-range with a maximum of 2 or more");
  if (o.next_peers.count(o.peer_id)) return bad("--next", "names this node itself");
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
                                          const std::function<void(const std::string&)>& log,
                                          const SessionScheduler::Config& queue) {
  if (server_cfg.expected_session_id != 0)
    return Err(ErrorCode::InvalidArgument, "worker takes sessions from signed plans (expected_session_id must be 0)");
  if (server_cfg.allow_plaintext_dev_only)
    return Err(ErrorCode::InvalidArgument, "worker never allows plaintext sessions");  // CWE-319
  if (queue.max_waiting > 256) return Err(ErrorCode::InvalidArgument, "queue longer than 256");
  // SECURITY: a bounded number of distinct, non-null slots of one stage (CWE-20, CWE-770). A slot listed
  // twice would let two sessions share one KV cache and read each other's state (CWE-362, CWE-200).
  if (slots.empty() || slots.size() > 16) return Err(ErrorCode::InvalidArgument, "worker needs 1-16 session slots");
  for (size_t i = 0; i < slots.size(); ++i) {
    if (!slots[i] || slots[i]->is_head() || (!slots[i]->is_tail() && !server_cfg.connect_next))
      return Err(ErrorCode::InvalidArgument, "every session slot must be a tail stage, or a middle stage with a next stage");
    if (slots[i]->layer_begin() != slots[0]->layer_begin() || slots[i]->layer_end() != slots[0]->layer_end() ||
        slots[i]->n_layer() != slots[0]->n_layer())
      return Err(ErrorCode::InvalidArgument, "session slots must be the same stage");
    for (size_t k = 0; k < i; ++k)
      if (slots[k] == slots[i]) return Err(ErrorCode::InvalidArgument, "session slot listed twice");
  }
  std::mutex mu;  // guards st, sched, waiting, busy, quit and calls of `log`
  std::condition_variable wake;
  auto emit = [&](const std::string& msg) {  // caller holds mu
    if (log) log(utc_now() + " " + msg);
  };
  auto now_ms = [] {
    return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
  };
  StageWorkerStats st;
  // SECURITY: ONE server for the worker's lifetime, so its replay cache (and loaded ledger) spans every
  // session; a fresh server per connection would let a spent plan be replayed until the ledger is re-read.
  StageServerConfig cfg = server_cfg;
  if (!cfg.compute) cfg.compute = slots[0];
  StageServer server(cfg);
  struct Conn { std::unique_ptr<Transport> t; std::string id; };  // id = verified certificate identity
  std::map<uint64_t, Conn> waiting;  // by scheduler ticket
  SessionScheduler sched(queue);
  size_t busy = 0;
  bool quit = false;
  uint64_t handled = 0;
  {
    std::lock_guard<std::mutex> lk(mu);
    emit("event=listening port=" + std::to_string(listener.port()) + " slots=" + std::to_string(slots.size()));
  }
  // One thread per slot for the worker's lifetime: takes the session the scheduler picks, serves it, repeats.
  // SECURITY: the number of threads is fixed (CWE-770) and only thread `slot` ever touches slots[slot] (CWE-362).
  auto slot_loop = [&](size_t slot) {
    std::unique_lock<std::mutex> lk(mu);
    for (;;) {
      std::optional<uint64_t> ticket;
      wake.wait(lk, [&] { ticket = sched.next(); return ticket.has_value() || quit; });
      if (!ticket) return;
      Conn c = std::move(waiting.at(*ticket));
      waiting.erase(*ticket);
      ++busy;
      lk.unlock();
      const std::string peer = sanitize_for_log(c.id);
      // Unbound channel (session 0): StageServer binds it to the signed plan's session after verification.
      Channel ch(std::move(c.t), 0, stage_max_payload(server_cfg.limits));
      uint64_t steps = 0;
      const Status s = server.serve_session(ch, slots[slot], &steps);
      ch.close();
      lk.lock();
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
      --busy;
      sched.finished(c.id);
      wake.notify_all();
    }
  };
  std::vector<std::thread> threads;
  for (size_t i = 0; i < slots.size(); ++i) threads.emplace_back(slot_loop, i);
  while (!stop.load() && (max_sessions == 0 || handled < max_sessions)) {
    {
      // SECURITY: accept only when the connection can run or wait, so a busy worker never holds more connections
      // than slots + queue (CWE-400). The wait is bounded so `stop` is still seen.
      std::unique_lock<std::mutex> lk(mu);
      for (uint64_t t : sched.expire(now_ms())) {
        emit("event=queue_expired peer=" + sanitize_for_log(waiting.at(t).id));
        waiting.erase(t);  // closes the connection
        ++st.queue_expired;
      }
      if (busy + waiting.size() >= slots.size() + queue.max_waiting) {
        wake.wait_for(lk, std::chrono::milliseconds(accept_timeout_ms));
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
    std::lock_guard<std::mutex> lk(mu);
    const std::string id = conn.value()->peer_identity();
    const bool slot_free = busy + waiting.size() < slots.size();
    // A peer at its own cap must queue even when a slot is free.
    const bool direct = slot_free && (queue.max_per_peer == 0 || sched.active(id) < queue.max_per_peer);
    if (sched.admit(handled, id, now_ms(), direct) != SessionScheduler::Admission::Queued) {
      ++st.queue_refused;
      emit("event=queue_refused peer=" + sanitize_for_log(id));
      continue;  // the connection closes; the peer sees a dropped session and may retry with a new plan
    }
    waiting.emplace(handled, Conn{std::move(conn.value()), id});
    emit("event=connection_accepted peer=" + sanitize_for_log(id) + " waiting=" + std::to_string(waiting.size()));
    wake.notify_all();
  }
  {
    // Planned end (max_sessions): everything accepted is still served. On `stop` the waiting ones are closed.
    std::unique_lock<std::mutex> lk(mu);
    while (!waiting.empty() && !stop.load()) {
      for (uint64_t t : sched.expire(now_ms())) { waiting.erase(t); ++st.queue_expired; }
      wake.wait_for(lk, std::chrono::milliseconds(100));
    }
    for (uint64_t t : sched.expire(std::numeric_limits<int64_t>::max())) waiting.erase(t);
    quit = true;
  }
  wake.notify_all();
  for (auto& t : threads) t.join();  // every session ends by its own deadlines (recv/send timeouts)
  st.steps = server.steps_served();
  return st;
}

}  // namespace p2pgpu
