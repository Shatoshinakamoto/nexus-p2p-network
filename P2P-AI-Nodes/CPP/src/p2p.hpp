// P2P-AI node (C++17): implements spec/NODE-SPEC.md.
// Trust boundaries: gateway (signed envelopes, Ed25519), local Ollama (loopback HTTP), operator config file.
// SECURITY controls: CWE-345 (signed commands), CWE-409 (decompression cap), CWE-770 (size/rate caps), CWE-668 (loopback status).
// Transport: https to the gateway when built with OpenSSL (CMake P2PNODE_TLS, default ON except Windows):
// chain + hostname verification always on, optional CA file, client certificate (mTLS) and leaf pin
// (CWE-295, CWE-297, CWE-319; NIST SC-8). Without OpenSSL the build is plain HTTP and rejects https/tls.* (fail closed).
#pragma once
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <deque>
#include <vector>
#include <nlohmann/json.hpp>

namespace p2p {
using json = nlohmann::json;

constexpr const char* VERSION = "0.1.0";
constexpr size_t HARD_MAX_MODELS = 2;
constexpr int64_t MAX_TTL = 300;
constexpr int64_t MAX_SKEW = 30;

// ---- json helpers (never throw on missing/mistyped keys) ----
std::string st(const json& v, const char* k);
double num(const json& v, const char* k, double d = 0.0);
std::string dumps(const json& j);  // invalid UTF-8 is replaced, never thrown on

// ---- config ----
// Gateway TLS settings (NODE-SPEC section 10, tls{...}). Paths are resolved relative to the config file.
struct TlsConfig {
  std::string ca_file;           // PEM trust anchors; empty = system store
  std::string client_cert_file;  // PEM client certificate (mTLS); empty = none
  std::string client_key_file;   // PEM key; empty with a cert = key is inside client_cert_file
  std::string pin_sha256;        // lowercase hex SHA-256 of the leaf certificate DER, current pin plus up to 3
                                 // backups joined by ','; empty = no pin (normalize_pins)
  bool any() const { return !ca_file.empty() || !client_cert_file.empty() || !client_key_file.empty() || !pin_sha256.empty(); }
};
bool tls_supported();  // true when this binary was built with OpenSSL
constexpr size_t kMaxPins = 4;  // tls.pin_sha256: the current certificate's pin plus up to three backups
// Normalises tls.pin_sha256: one pin ("AB:CD:..." or "abcd...") or up to kMaxPins separated by commas, to 64
// lowercase hex characters each, joined by ','. Empty or blank = "" (no pin). SECURITY: throws std::runtime_error on
// an empty entry, a malformed digest or too many pins, so a typo never becomes "no pin" (fail closed, CWE-295).
std::string normalize_pins(const std::string& raw);

// ---- ollama_url policy (NODE-SPEC 10.1, SSRF defence CWE-918; netpolicy.cpp) ----
struct OllamaUrl {
  std::string scheme, host;  // host: lower case, no brackets, no trailing dot
  int port = 0;
  bool literal = false;      // host is an IP address
};
OllamaUrl parse_ollama_url(const std::string& url);                   // grammar only; throws runtime_error
OllamaUrl check_ollama_url(const std::string& url, bool allow_remote);  // config-time check; throws runtime_error
std::string classify_address(const std::string& ip);                  // "blocked" | "local" | "remote"
bool ollama_address_allowed(const std::string& ip, const std::string& scheme, bool allow_remote);
// Resolves host and returns the first address that passes the policy; throws when none does.
std::string resolve_allowed(const std::string& host, int port, const std::string& scheme, bool allow_remote);
// Connect-time policy for an HttpClient (disabled = no address filter, e.g. the remote gateway).
struct AddrPolicy {
  bool enabled = false, allow_remote = false;
};

// ---- idle-time self-training: config block (src/selftrain.cpp; NODE-SPEC section 10, ADR-023) ----
// The operator's opt-in for idle work. Every key is present with its default; enabled stays false unless the operator
// sets it. SECURITY: parsed by its own keys with strict types and closed ranges (CWE-1287, CWE-20); see parse_self_training.
struct SelfTraining {
  bool enabled = false;
  std::vector<std::string> kinds{"eval"};  // idle job kinds accepted: a subset of {"eval", "train"}, no repeats
  uint64_t idle_after_s = 600;             // every idle condition must hold this long (60-86400 s)
  std::vector<std::string> windows;        // local "HH:MM-HH:MM" ranges, at most 8, may wrap midnight; empty = always
  uint64_t max_minutes_per_day = 180;      // idle work per local day (1-1440)
  double max_disk_gb = 20;                 // idle-work files on disk (0-1048576; 0 = none)
  double max_gpu_util_pct = 10;            // GPU use above this is not idle (0-100)
  bool allow_gpu_with_loaded_models = false;  // without a GPU reading, idle only while no model is loaded unless true
  bool require_no_user_input = true;          // a person using the machine blocks idle work (Windows reports it)
  bool never_on_battery = true;               // on battery, or power source unknown, is never idle
  uint64_t preempt_s = 10;                    // how long an idle job may take to stop for real work (1-120 s)
};
constexpr size_t ST_MAX_WINDOWS = 8;
// Reads and checks the self_training block (raw: the block's value, or nullptr when absent or null). Throws
// std::runtime_error naming the key, never echoing a value. Checked whether or not it is enabled.
SelfTraining parse_self_training(const json* raw);

struct Config {
  std::string node_name, gateway_url, gateway_id, gateway_public_key_hex, identity_key_file, ollama_url, mode, status_listen;
  std::string enroll_token_file;  // file holding the gateway enrollment token (sent on hello); empty = none
  std::string platform_file;      // JSON file holding the capability record v1 (NODE-SPEC section 10); empty = none
  // Unix socket of the p2psandbox runner (docs/features/sandbox-runner.md); empty (default) refuses every run_job.
  // An absolute path of at most 100 bytes, normalised; Unix hosts only.
  std::string sandbox_socket;
  size_t max_loaded_models = 2;
  std::vector<std::string> allowed_models;
  bool allow_pull = false, compress_results = true;
  // Disk the installed models may use when allow_pull downloads one (NODE-SPEC 4.1); 0 = no quota, every pull refused.
  double max_model_disk_gb = 0;
  // Re-load one allowed, already-installed model when Ollama has none loaded (never pulls).
  bool auto_load = false;
  // Serve requests that came from the public network (command origin "public_network"). Default false: such
  // commands are refused with origin_denied (docs/features/decentralized-network-design.md section 4.1).
  bool serve_public_network = false;
  // Serve work sent by the P2P-AI master gateway (command origin "master", ADR-032 M5). Default true (opt-out): with
  // false such commands are refused with origin_denied.
  bool serve_master = false;
  // Discovery, suggest mode (discovery.cpp, NODE-SPEC 3.5): lists gateways, never connects.
  std::string discovery = "off";
  std::vector<std::string> discovery_directories, discovery_denylist, discovery_allow_regions;
  bool discovery_require_terms = false;
  int discovery_probes = 5;
  // Permit a public (non-local) Ollama, https only (NODE-SPEC 10.1). Default false.
  bool ollama_allow_remote = false;
  double max_context_tokens = 8192, max_gpu_util_pct = 95, max_cpu_util_pct = 95, max_temp_c = 85, heartbeat_interval_s = 5;
  double max_ram_util_pct = 95;  // NODE-SPEC 4 resource admission: RAM use above this refuses loads and jobs (1..100)
  uint32_t rate_limit_per_min = 60;
  size_t max_concurrent_jobs = 2, compress_min_bytes = 1024, max_decompressed_bytes = 16u << 20, max_prompt_bytes = 1u << 20;
  // Output-token cap per job (NODE-SPEC 7): 1..kMaxOutputTokensCap, default 4096.
  uint64_t max_output_tokens = 4096;
  size_t hw_cpu_cores = 0;
  double hw_ram_gb = 0;
  std::vector<double> hw_gpu_vram_gb;
  std::vector<std::string> hw_gpu_vendors;
  std::vector<std::string> hw_gpu_models;  // hardware.gpus[].model overrides, same order ("" when not given)
  TlsConfig tls;
  // Idle-time self-training (NODE-SPEC section 10): off by default.
  SelfTraining self_training;
};
void validate_discovery(const Config& c);  // throws std::runtime_error (discovery.cpp)
Config parse_config(const std::string& text);  // throws std::runtime_error
Config load_config(const std::string& file);
// Reads the enrollment token from path ("" when path is empty). Throws on an unreadable or malformed file.
std::string read_enroll_token(const std::string& path);
// Upper bound on the size of platform_file (NODE-SPEC section 10).
constexpr size_t MAX_PLATFORM_BYTES = 16384;
// Reads the capability record v1 from path (null when path is empty). Throws on an unreadable,
// oversized or malformed file, or one whose capabilities_version is not 1.
json read_platform(const std::string& path);

// ---- crypto ----
std::string hex_encode(const uint8_t* d, size_t n);
std::string hex_encode(const std::vector<uint8_t>& v);
bool hex_decode(const std::string& s, std::vector<uint8_t>& out);
std::string base64_encode(const std::vector<uint8_t>& b);
bool base64_decode(const std::string& s, std::vector<uint8_t>& out);
std::string sha256_hex(const std::vector<uint8_t>& b);
std::vector<uint8_t> random_bytes(size_t n);
std::vector<uint8_t> auth_bytes(const std::vector<uint8_t>& cn, const std::vector<uint8_t>& sn, const std::string& gid);
std::vector<uint8_t> envelope_bytes(const std::string& gid, int64_t issued, int64_t expires, const std::vector<uint8_t>& nonce,
                                    const std::vector<uint8_t>& payload);
bool verify_signature(const std::vector<uint8_t>& pub, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig);

class Identity {
 public:
  explicit Identity(const std::vector<uint8_t>& seed);  // throws on bad length
  ~Identity();                                          // wipes the signing key (CWE-226)
  Identity(const Identity&) = default;
  Identity& operator=(const Identity&) = default;
  // Loads the 32-byte seed (64 hex characters) from `path`, or creates it with the OS CSPRNG if the file does not
  // exist. POSIX: created 0600 with O_EXCL (never follows a planted symlink); on load it must be a regular file,
  // and a group/other-accessible file owned by this user is tightened to 0600 with a warning (one owned by
  // another user is refused). Throws std::runtime_error on any failure (fail closed).
  static Identity load_or_create(const std::string& path);
  std::vector<uint8_t> sign(const std::vector<uint8_t>& msg) const;
  std::vector<uint8_t> pub;
  std::string peer_id;

 private:
  uint8_t sk_[64];
};

class EnvelopeVerifier {
 public:
  EnvelopeVerifier(std::string gateway_id, std::vector<uint8_t> pub) : gid_(std::move(gateway_id)), pub_(std::move(pub)) {}
  // Returns "" on success (cmd filled) else an error code.
  std::string verify(const json& env, int64_t now, json& cmd);

 private:
  std::string gid_;
  std::vector<uint8_t> pub_;
  std::mutex mu_;
  std::unordered_set<std::string> seen_;
  std::deque<std::string> order_;
};

// PRC-H-02: structured job log fields (see src/joblog.cpp). Only called when JSON logs are on.
void joblog_set_json(bool on);
void joblog_set_peer_id(const std::string& peer_id);
// The allow-listed ids/digest/start of an accepted command, stored per job by the Node (CWE-400: bounded).
struct Note {
  std::string digest, stage, rid;
  long long start_ms = 0;
};
bool joblog_json_enabled();
Note joblog_parse_note(const json& body);
// The JSON objects of the job lines (PRC-H-02); used only under --log-json.
std::string job_accepted_json(const std::string& job, const json& body, const Note& n);
std::string job_ended_json(const std::string& job, const json& ev, const Note& n, long long duration_ms);

// ---- compression ----
std::string compress_b64(const std::vector<uint8_t>& b);
std::vector<uint8_t> decompress_b64(const std::string& s, size_t limit);  // throws std::runtime_error
inline std::vector<uint8_t> bytes(const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); }

// ---- policy ----
struct Policy {
  bool enabled = false;
  std::string mode;
  std::vector<std::string> trusted_gateways, allowed_digests;
  size_t max_loaded_models = 0;
  double max_context_tokens = 0, max_gpu_util_pct = 0, max_cpu_util_pct = 0, max_temp_c = 0, max_ram_util_pct = 0;
  static Policy from_json(const json& v);
};
// Live state, filled by the node itself. mem_free_bytes is -1 when RAM is unknown (NODE-SPEC section 4).
struct PState {
  std::vector<std::string> loaded;
  double gpu_util_pct = 0, cpu_util_pct = 0, temp_c = 0, ram_util_pct = 0;
  int64_t mem_free_bytes = -1;
  static PState from_json(const json& v);
};
// model_size_bytes comes from the node's own Ollama tags, never from the gateway; 0 when unknown.
struct PRequest {
  std::string gateway_id, op, model_digest, origin;
  double context_tokens = 0;
  int64_t model_size_bytes = 0;
  static PRequest from_json(const json& v);
};
bool is_hex_digest(const std::string& s);
std::string authorize(const Policy& p, const PRequest& r, const PState& s);

// ---- models / hardware ----
struct CatalogModel {
  std::string name;
  double params_b, size_gb;
};
struct Gpu {
  std::string vendor, model, backend, driver;
  double vram_gb = 0, free_gb = 0, util_pct = 0, temp_c = 0;
};
struct Hardware {
  size_t cpu_cores = 0;
  double ram_gb = 0;
  std::vector<Gpu> gpus;
};
extern const std::vector<CatalogModel> DEFAULT_CATALOG;
std::vector<std::string> select_models(const Hardware& hw, const std::vector<CatalogModel>& cat, size_t max_models);
std::vector<Gpu> parse_nvidia_smi(const std::string& text);
std::vector<Gpu> parse_rocm_smi(const std::string& text);
std::vector<Gpu> parse_wmi(const std::string& text);
std::vector<Gpu> apple_gpu(const std::string& os, const std::string& arch, double ram_gb);
std::string vendor_from_text(const std::string& s);
std::string default_backend(const std::string& vendor);  // cuda | rocm | metal | vulkan
// Local hardware tools (src/tool.cpp): argv list, no shell, at most kToolTimeoutMs (the other nodes' 5 s), at most
// kToolMaxOutput bytes kept. Returns stdout, or "" when the tool is missing, fails or is too slow (fail closed).
constexpr int kToolTimeoutMs = 5000;
constexpr size_t kToolMaxOutput = size_t{1} << 20;
std::string run_tool(const std::vector<std::string>& argv, int timeout_ms = kToolTimeoutMs);
std::vector<Gpu> query_gpus();
Hardware detect_hardware(const Config& c);
double total_ram_gb();
// RAM readings for resource admission (NODE-SPEC 8.2, vectors meminfo). -1 = unknown.
// /proc/meminfo text -> {MemTotal, MemAvailable} bytes.
std::pair<int64_t, int64_t> parse_meminfo(const std::string& text);
// macOS vm_stat text -> (free + inactive + speculative pages) x page size.
int64_t parse_vm_stat(const std::string& text);
// {total, available} -> {ram_util_pct, available}; {0, -1} when unknown; available clamped to total.
std::pair<double, int64_t> ram_reading(int64_t total, int64_t available);
// Live {ram_util_pct, available} for this host; total_hint (detected RAM) is the total on macOS.
std::pair<double, int64_t> ram_status(int64_t total_hint);
// Available RAM (capped at ram_cap, the reported RAM, when > 0) + live free VRAM of cuda/rocm GPUs (NODE-SPEC
// section 4); -1 when RAM is unknown.
int64_t mem_free_bytes(int64_t available, int64_t ram_cap, const std::vector<Gpu>& live);
double cpu_util_pct();
void prime_cpu_util();  // first CPU sample at start (Windows); no-op elsewhere
// Windows CPU math (NODE-SPEC 8.1, vectors cpu_util_windows): cumulative 100 ns ticks, kernel includes idle.
struct CpuTimes {
  uint64_t idle = 0, kernel = 0, user = 0;
};
// Busy percent between two samples, or -1 when the pair gives no valid reading.
double cpu_util_from_times(const CpuTimes& prev, const CpuTimes& cur);

// ---- http ----
struct HttpErr : std::runtime_error {
  int status;  // 0 = transport error
  HttpErr(int s, const std::string& m) : std::runtime_error(m), status(s) {}
};

// ---- backend circuit breaker (src/breaker.cpp) ----
// When the backend container dies its Compose name stops resolving, and on Docker Desktop each lookup then takes
// about 4 s before it fails, so jobs sent right after a backend crash waited 10-30 s before the gateway could fail
// over. The first provider-Ollama request that gets no answer opens the breaker: every backend request then fails at
// once with HttpErr(0, BACKEND_DOWN) until a background probe reaches the backend again.
// SECURITY: bounded, fail-fast reaction to an unreachable backend (NIST SC-5, CWE-400); an HTTP error status from a
// live backend never opens it; one prober thread at most (CWE-770). Thread-safe.
constexpr const char* BACKEND_DOWN = "backend unreachable";
// The error text of a read that timed out on a status-read client (HttpClient::set_status_read): the backend took the
// connection and did not answer in time, which is not a reason to open the breaker (NODE-SPEC 3 "Heartbeats while busy").
constexpr const char* READ_TIMEOUT = "status read timeout";
// The error text of a lookup whose every address the NODE-SPEC 10.1 policy refused (src/netpolicy.cpp). Such a
// refusal is a configuration or DNS rebinding problem, reported as itself; it never opens the breaker.
constexpr const char* POLICY_REFUSED = "ollama_url resolved only to addresses the node policy does not allow";
extern std::atomic<int> g_breaker_probe_ms;  // how often an open breaker probes (ms, default 1000); tests shorten it
class BackendBreaker : public std::enable_shared_from_this<BackendBreaker> {
 public:
  // probe: one request that bypasses the breaker; true when the backend answered. Create with std::make_shared.
  explicit BackendBreaker(std::function<bool()> probe) : probe_(std::move(probe)) {}
  bool is_open() const;  // true while backend requests must fail at once
  void ok();             // a request got an answer (any status)
  void trip();           // a request got no answer: open, and start the prober unless it runs already

 private:
  mutable std::mutex mu_;
  bool down_ = false, probing_ = false;
  std::function<bool()> probe_;
};
// Lets another thread end one streamed request at once (the idle eval worker, src/selftrain_eval.cpp). abort() sets a
// flag the stream checks on every chunk and stops the request's own httplib client, which shuts its socket down, so a
// read that waits for the backend's next token ends without waiting for it. Calling abort() again is harmless; the
// eval's watcher repeats it every 100 ms until the request is over, which also covers an abort that lands before the
// client has connected. Thread-safe.
class StreamAbort {
 public:
  void abort();
  bool aborted() const;

 private:
  friend class HttpClient;
  friend struct StreamAbortTestAccess;  // tests only: sets the flag without waking the socket (tests/integration.cpp)
  mutable std::mutex mu_;
  bool aborted_ = false;
  std::function<void()> stop_;  // stops the client of the request in flight; empty when none
};

class HttpClient {
 public:
  // base: http://host:port or https://host:port. tls applies to https only.
  // SECURITY: https always verifies chain and hostname; tls.pin_sha256 adds a leaf pin. Throws on bad TLS files.
  // policy.enabled: every request resolves the host itself and connects only to a policy-allowed address.
  // connect_timeout_s: 0 means the same as timeout_s (read and write).
  HttpClient(const std::string& base, int timeout_s, const TlsConfig& tls = {}, AddrPolicy policy = {}, int connect_timeout_s = 0);
  ~HttpClient();
  // limit: the largest answer accepted in bytes (default MAX_RESPONSE, 64 MiB); a larger one throws (CWE-400).
  json call(const std::string& method, const std::string& path, const json* body, const std::string& bearer = "",
            size_t limit = 0);
  // One JSON POST with a bearer token that another thread can end with ab.abort() (HttpErr(0, "aborted")): the held
  // heartbeat of instant pickup (NODE-SPEC 4), which shutdown cuts short. Same TLS, pin and limits as call().
  json call_abortable(const std::string& path, const json& body, const std::string& bearer, StreamAbort& ab, size_t limit = 0);
  // f returns false to stop early. With `ab`, ab->abort() from another thread ends the request (HttpErr(0, "aborted")).
  void stream(const std::string& path, const json& body, const std::function<bool(const json&)>& f, StreamAbort* ab = nullptr);
  // One raw-bytes GET (run inputs by reference, NODE-SPEC 3.2): status, body (empty unless 200) and Retry-After.
  struct Download {
    int status = 0;
    std::string body, retry_after;
  };
  // headers: extra request headers (session token, grant). The body is read up to limit + 1 bytes, so a caller that
  // gets more than `limit` knows the server sent too much; the whole request must end within timeout_s.
  // SECURITY: bounded read and deadline (CWE-400, CWE-770); no decompression (CWE-409); redirects not followed
  // (CWE-601); same TLS and pin as every gateway request. Throws HttpErr(0, ...) on a transport error.
  Download download(const std::string& path, const std::vector<std::pair<std::string, std::string>>& headers, size_t limit,
                    double timeout_s);
  // Provider-Ollama clients only: call() and stream() fail at once while `b` is open, and report each outcome to it.
  void set_breaker(std::shared_ptr<BackendBreaker> b);
  // Status reads only (Ollama::status_read): connect, read and the whole request are bounded by `ms` milliseconds,
  // and a read that times out after the connect leaves the breaker as it is and throws HttpErr(0, READ_TIMEOUT).
  // SECURITY: a busy backend is not a dead one; a lookup or connect failure still opens the breaker (CWE-400).
  void set_status_read(int ms);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// ---- ollama ----
constexpr int kPullIdleS = 1800;  // NODE-SPEC 4.1: longest a pull may go without data
// The idle eval's own client (ADR-023): a short connect limit, so an unreachable backend cannot hold the one eval
// slot for the 600 s of the normal client (a connect in progress is the one step stop() cannot end); reads and
// writes get the per-prompt deadline.
constexpr int kEvalConnectS = 5, kEvalIoS = 120;
struct Tag {
  std::string name, digest;
  int64_t size = 0;  // /api/tags size in bytes; 0 when missing or not a positive whole number
};
struct Running {
  std::string name, digest;
  int64_t vram_bytes = 0, size = 0;
};
// ---- embed command (NODE-SPEC 3.2 "Embeddings"; src/embed.cpp) ----
constexpr const char* EMBED_FEATURE = "embed_v1";  // listed in capabilities "features"
constexpr size_t EMBED_MAX_INPUTS = 256;
constexpr size_t EMBED_MAX_INPUT_BYTES = size_t(8) << 20;
constexpr size_t EMBED_MAX_DIMS = 65536;
constexpr size_t EMBED_MAX_OUT_BYTES = size_t(32) << 20;  // inputs x dims x 4 bytes of float32
constexpr int kEmbedTimeoutS = 120;                        // backend timeout of one embed request
constexpr const char* EMBED_JOB_PREFIX = "embed:";         // executor job id of an embed (never sent anywhere)
// A refused embed: code is the NODE-SPEC error code, what() is fixed text.
struct EmbedError : std::runtime_error {
  std::string code;
  EmbedError(const char* c, const char* msg) : std::runtime_error(msg), code(c) {}
};
// Checks an embed body; returns the request id and the Ollama /api/embed fields (without the model name).
// Throws EmbedError("invalid_argument"). SECURITY: allow-list of fields and bounds (CWE-20, CWE-400).
std::pair<std::string, json> parse_embed(const json& body);
// The common length of `want` vectors of 1-EMBED_MAX_DIMS finite numbers that fit a float32, or 0 (CWE-20).
size_t check_embed_vectors(const json& vecs, size_t want);
// The backend's /api/embed answer as the embed result object; throws EmbedError internal / resource_exhausted.
json pack_embed(const json& answer, size_t want);

// ---- model_info command (NODE-SPEC 3.2 "Model metadata"; src/model_info.cpp) ----
constexpr const char* MODEL_INFO_FEATURE = "model_info_v1";  // listed in capabilities "features"
constexpr size_t MODEL_INFO_MAX_BYTES = size_t(4) << 20;       // backend /api/show answer bound (CWE-400)
constexpr int kModelInfoTimeoutS = 10;                          // backend timeout of one model_info request
constexpr int MODEL_INFO_MAX_RUNNING = 2;                       // concurrent model_info commands (CWE-770)
// True when body.request_id is the gateway's request id pattern ^[A-Za-z0-9_-]{1,64}$.
bool model_info_valid_id(const json& body);
// The allow-listed parts of a backend /api/show answer: {details, model_info, capabilities}.
// SECURITY: untrusted backend output (CWE-20, CWE-116).
json reduce_model_info(const json& answer);

// Bounded status reads (NODE-SPEC 3 "Heartbeats while busy", the same values as the Go, Python, TypeScript and Rust
// nodes). /api/tags and /api/ps run on the heartbeat loop and before a job is acknowledged, so one read may wait at
// most timeout_ms; when it times out, the last good answer is used when it is at most stale_ms old, and for retry_ms
// after that time-out it is used without asking the backend again. While no usable answer exists (first read, or
// older than stale_ms) a read gets cold_ms, since there is nothing to fall back on (the PC, 2026-11-21: 2.3 s to list
// 54 models). The first real-model load runs of 2026-11-17 saw busy nodes heartbeat about 20 s late.
struct StatusBounds {
  int timeout_ms = 2000, cold_ms = 30000, stale_ms = 60000, retry_ms = 2000;
};

class Ollama {
 public:
  // SECURITY: the provider-Ollama client always applies the NODE-SPEC 10.1 connect-time address policy (CWE-918).
  // bounds: the status-read limits (tests use short ones).
  explicit Ollama(const std::string& base, bool allow_remote = false, StatusBounds bounds = {})
      : c_(base, 600, {}, AddrPolicy{true, allow_remote}), pc_(base, kPullIdleS, {}, AddrPolicy{true, allow_remote}),
        ec_(base, kEvalIoS, {}, AddrPolicy{true, allow_remote}, kEvalConnectS),
        // SECURITY: the same connect-time address policy (CWE-918); only the timeout differs.
        mc_(base, kEmbedTimeoutS, {}, AddrPolicy{true, allow_remote}),
        sc_(base, kModelInfoTimeoutS, {}, AddrPolicy{true, allow_remote}),
        // SECURITY: status reads are bounded so a busy backend cannot hold up the heartbeat or a job acknowledgement
        // (CWE-400); same address policy and breaker, and a read time-out leaves the breaker closed.
        qc_(base, 1, {}, AddrPolicy{true, allow_remote}), qcold_(base, 1, {}, AddrPolicy{true, allow_remote}),
        bounds_(bounds) {
    check_ollama_url(base, allow_remote);
    qc_.set_status_read(bounds.timeout_ms);
    qcold_.set_status_read(bounds.cold_ms);
    wire_breaker(base, allow_remote);
  }
  // True while the backend breaker is open: the last backend request got no answer and no probe reached it since.
  bool down() const { return br_ && br_->is_open(); }
  std::vector<Tag> tags();
  std::vector<Running> ps();
  void load(const std::string& name) { keep(name, -1); }
  void unload(const std::string& name) { keep(name, 0); }
  // POST /api/pull with stream=true; f gets each progress object and returns false to stop (closes the stream, which
  // cancels the download). Throws HttpErr on a transport error, bad status or a line that is not JSON.
  void pull_stream(const std::string& name, const std::function<bool(const json&)>& f);
  void remove(const std::string& name);  // DELETE /api/delete
  bool alive();
  // num_predict: the output-token cap from output_token_limit (>= 1); always sent, because Ollama's own default is
  // to generate until the model stops (CWE-770). f returning false stops reading.
  void stream(const std::string& name, const json& cmd, uint64_t num_predict, const std::function<bool(const json&)>& f);
  // One idle-eval generation (src/selftrain_eval.cpp): /api/generate at temperature 0 with a fixed seed, num_predict
  // tokens at most, keep_alive -1 (the model was already loaded: an eval never changes what stays loaded). `ab` ends it.
  void generate(const std::string& name, const std::string& prompt, uint64_t num_predict, const std::function<bool(const json&)>& f,
                StreamAbort* ab);
  // POST /api/embed with the checked fields of parse_embed plus the node's model name (NODE-SPEC 3.2). The answer is
  // read up to the client's 64 MiB bound and returned unchecked; the caller checks it (pack_embed, CWE-20).
  json embed(const std::string& name, const json& req);
  // POST /api/show {"model": name} (NODE-SPEC 3.2 "Model metadata"); an answer above 4 MiB is refused (CWE-400). The
  // answer is returned unchecked; the caller reduces it to the allow-list (reduce_model_info).
  json show(const std::string& name);

 private:
  void keep(const std::string& name, int ka);
  // One breaker for all seven clients, probing GET /api/version through its own client (src/ollama.cpp).
  void wire_breaker(const std::string& base, bool allow_remote);
  std::shared_ptr<BackendBreaker> br_;
  HttpClient c_, pc_, ec_;
  // mc_: embeds only, a 120 s timeout so one embed cannot hold an executor slot for long (CWE-400).
  HttpClient mc_;  // sc_: model_info only, a 10 s timeout so a stalled backend frees the slot (CWE-400)
  HttpClient sc_;  // pc_: pulls only, read timeout = idle limit (no whole-request timeout); ec_: idle evals only
  // Status reads (status_read): qc_ with a cached answer to fall back on, qcold_ with nothing usable cached.
  HttpClient qc_, qcold_;
  StatusBounds bounds_;
  // GET path (/api/tags or /api/ps) within the status bound, remembering the answer (src/ollama.cpp).
  json status_read(const std::string& path);
  std::mutex status_mu_;  // guards the two maps below; never held during a request
  std::map<std::string, std::pair<std::chrono::steady_clock::time_point, json>> status_good_;
  std::map<std::string, std::chrono::steady_clock::time_point> status_timed_out_;
};

// ---- model disk quota (NODE-SPEC 4.1; src/pull_quota.cpp) ----
constexpr double MAX_MODEL_DISK_GB = 1048576.0;   // config upper bound (2^50 bytes)
constexpr int64_t PQ_TOTAL_CAP = int64_t(1) << 51;  // above every quota
constexpr int64_t PQ_USED_CAP = int64_t(1) << 62;   // where used_bytes stops adding
constexpr size_t PQ_MAX_LAYERS = 64;
extern const char* const PQ_UNSET;     // "disk_quota_unset"
extern const char* const PQ_EXCEEDED;  // "disk_quota_exceeded"
extern const char* const PQ_FAILED;    // "pull_failed"
// Verdict -> {code, message} of the command result.
std::pair<std::string, std::string> pull_result(const std::string& verdict);
int64_t quota_bytes(double gb);                  // floor(gb * 2^30), 0 when gb is not positive
int64_t used_bytes(const std::vector<Tag>& tags);  // saturating sum of the (already capped) sizes
// The quota steps for one pull: start(), feed() per progress object, finish() after the stream. Each returns "" to
// go on, or PQ_UNSET / PQ_EXCEEDED / PQ_FAILED.
class PullQuota {
 public:
  PullQuota(int64_t quota, int64_t used) : quota_(quota), used_(used) {}
  std::string start();
  std::string feed(const json& ev);
  std::string finish(int64_t used_after);

 private:
  int64_t quota_, used_;
  std::map<std::string, int64_t> layers_;
  bool success_ = false;
};

// ---- executor ----
class RateLimiter {
 public:
  explicit RateLimiter(uint32_t per_min, std::function<double()> clock = nullptr);
  bool allow();

 private:
  double per_min_, tokens_, last_;
  std::function<double()> clock_;
  std::mutex mu_;
};
std::string prepare_prompt(const json& body, size_t max_dec, size_t max_prompt);  // throws std::runtime_error
// Highest accepted max_output_tokens: far above any model's context, low enough to stop typos.
constexpr uint64_t kMaxOutputTokensCap = 1048576;
// Output-token cap (NODE-SPEC 7, vectors "max_tokens"): limit when options.max_tokens is absent/null, else
// min(max_tokens, limit). Throws std::invalid_argument when options is not an object or max_tokens is not a whole
// number >= 1. SECURITY: bounds GPU time per job whatever the gateway asks for (CWE-770); strict types (CWE-1287).
uint64_t output_token_limit(const json& options, uint64_t limit);
// 2^53-1: the largest whole number every node and gateway language holds exactly.
constexpr uint64_t kMaxTimingNs = (1ULL << 53) - 1;
// Backend timings of Ollama's final (done) chunk (NODE-SPEC 3.3): load_duration, prompt_eval_duration and
// eval_duration in nanoseconds, as an object of unsigned integers holding only the fields that passed the check (it
// may be empty). SECURITY: a field is kept only when it is a whole JSON number in [0, 2^53-1]; anything else is left
// out rather than clamped or guessed (CWE-20).
json backend_timings(const json& final_chunk);

// ---- lifecycle (NODE-SPEC section 11, vectors "backoff"; src/lifecycle.cpp) ----
constexpr double MAX_BACKOFF_S = 60.0;     // longest reconnect backoff
constexpr int RETRY_ATTEMPTS = 3;          // attempts for a terminal event or command result
constexpr double RETRY_DELAYS_S[2] = {0.5, 1.0};  // waits before the second and the third attempt
constexpr double SHUTDOWN_GRACE_S = 5.0;   // how long shutdown waits for running jobs
// Instant pickup (NODE-SPEC 4): the longest hold a node asks for; the Go gateway caps it at the same value and at a
// third of its heartbeat timeout, so a held node never looks offline.
constexpr int MAX_WAIT_MS = 10000;
// The hold run() asks the gateway for: the heartbeat interval in whole milliseconds, at most MAX_WAIT_MS.
inline int wait_ms_for(double interval_s) {
  double ms = interval_s * 1000.0;
  if (!(ms > 0)) return 0;
  return ms >= MAX_WAIT_MS ? MAX_WAIT_MS : (int)(ms + 0.5);
}
// b * (0.5 + r / 2) for r in [0, 1): between half and all of the backoff ("equal jitter").
double backoff_delay(double backoff_s, double r);
// min(MAX_BACKOFF_S, 2 * b).
double next_backoff(double backoff_s);
// True for 0 (network error), 429 and 500-599.
bool retryable(int status);
// backoff_delay with a fresh non-secret random r.
double jittered(double backoff_s);
// True for "completed" and "error" events (the only ones that are retried).
bool is_terminal(const json& ev);
// Calls send() up to RETRY_ATTEMPTS times while the failure (an HttpErr status, 0 for any other exception) is
// retryable and stopping() is false; rethrows the last exception. SECURITY: bounded (CWE-400).
void send_with_retry(const std::function<void()>& send, const std::function<bool()>& stopping);

class Executor {
 public:
  using Emit = std::function<void(const std::string&, const json&)>;
  Executor(const Config& cfg, std::shared_ptr<Ollama> ol, Emit emit);
  std::string admit(const std::string& id);  // "" = admitted else error code ("unavailable" after shutdown)
  void cancel(const std::string& id);
  bool is_cancelled(const std::string& id);
  // NODE-SPEC 11 shutdown step 2: refuse new jobs and stop every admitted one with "unavailable".
  void shutdown();
  // Waits until no job is active, at most `seconds`; true when idle.
  bool wait_idle(double seconds);
  // Why the job was stopped ("cancelled" or "unavailable"), or "" while it may run.
  std::string stop_code(const std::string& id);
  size_t active_jobs();
  // Frees the slot of a job that did not go through run() (an embed request, src/embed.cpp).
  void release(const std::string& id);
  void count(const std::string& k);
  json counters();
  void run(const std::string& id, const std::string& model, json body);

 private:
  void fail(const std::string& id, const std::string& code, const std::string& msg);
  void run_inner(const std::string& id, const std::string& model, json& body);
  Config cfg_;
  std::shared_ptr<Ollama> ol_;
  Emit emit_;
  RateLimiter limiter_;
  std::mutex mu_;
  std::map<std::string, std::string> active_;  // job id -> "" while running, else why it was stopped
  bool closing_ = false;                       // set by shutdown(); guarded by mu_
  std::map<std::string, uint64_t> counters_;
};

// ---- p2psandbox runner client (sandbox.cpp; docs/features/sandbox-runner.md) ----
// The runner's answer: evidence plus a base64 zip (default limits give about 20 MiB; room for raised limits).
constexpr size_t MAX_RUN_RESPONSE = 96u << 20;
// GET /v1/sandbox/info and POST /v1/sandbox/cancel answers are small.
constexpr size_t MAX_SMALL_RESPONSE = 64u << 10;
// A forwarded call failed: code is a NODE-SPEC error code and what() a fixed text (CWE-209).
struct SandboxError : std::runtime_error {
  std::string code;
  SandboxError(std::string c, const std::string& m) : std::runtime_error(m), code(std::move(c)) {}
};
// Calls a p2psandbox runner on the Unix socket `path` (config sandbox_socket). Each call opens its own connection, so
// one client is safe from several threads.
class SandboxClient {
 public:
  explicit SandboxClient(std::string p) : path(std::move(p)) {}
  std::string path;
  size_t max_run = MAX_RUN_RESPONSE;  // bound on a run answer; tests lower it
  // The runner's GET /v1/sandbox/info record, or null when it does not answer.
  json info();
  // Forwards a signed run_job envelope; returns {evidence, artifact_zip_b64}. Throws SandboxError. input_data: the
  // downloaded inputs in base64, in the signed order; sent only when not empty.
  json run(const json& envelope, double timeout_s, const std::vector<std::string>& input_data = {});
  // Forwards a signed cancel_run envelope; true when the job was running and is being stopped. Throws SandboxError.
  bool cancel(const json& envelope);

 private:
  int call(const std::string& method, const std::string& route, const json* body, double timeout_s, size_t limit, json& out);
};
// The node's own checks of a run_job body before it is forwarded: {"", ""} or {code, message}.
std::pair<std::string, std::string> run_job_refusal(const std::string& socket, const std::string& mode, const json& body);
// ---- run inputs by reference (sandbox.cpp) ----
// node_features entry (same name as the runner's feature and the Go node's).
inline constexpr const char* RUN_INPUTS_FEATURE = "inputs_v1";
// Limits applied before any download, as in the Go and Python nodes: at most 256 files and 64 MiB in total. A download
// may take 60 s plus one second per 64 KiB; 429/503 is retried at most 5 times, waiting at most 30 s.
constexpr size_t MAX_RUN_INPUTS = 256;
constexpr uint64_t MAX_RUN_INPUT_BYTES = 64ull << 20;
constexpr uint64_t MIN_FETCH_RATE = 64u << 10;
constexpr int MAX_FETCH_ATTEMPTS = 5;
constexpr double MAX_RETRY_WAIT_S = 30;
// One checked input: the signed digest, size and the gateway's file id (the path is the runner's business).
struct RunInput {
  std::string sha256;
  uint64_t bytes = 0;
  std::string file_id;
};
// Validates the optional inputs / input_grant of a run_job body; returns the inputs in the signed order (empty when
// there are none) and the grant ("" then). Throws SandboxError("invalid_argument", fixed text).
std::pair<std::vector<RunInput>, std::string> parse_run_inputs(const json& body);
// One GET of `path` (/v1/node/files/{id}) with the session token and grant, at most `limit` + 1 bytes, within
// timeout_s. Throws HttpErr on a transport error.
using InputFetch = std::function<HttpClient::Download(const std::string& path, size_t limit, double timeout_s)>;
// Downloads every input; returns their content in base64, in the signed order. `stopped` ends a retry wait (shutdown);
// max_wait_s caps one wait. Throws SandboxError: "aborted" for a changed, revoked or missing input; "unavailable"
// otherwise (fixed texts).
std::vector<std::string> fetch_run_inputs(const std::vector<RunInput>& inputs, const std::function<bool()>& stopped,
                                          double max_wait_s, const InputFetch& fetch);
// Seconds from a Retry-After header: whole seconds 1-30, else 1; at most cap_s.
double retry_after_s(const std::string& v, double cap_s);
// Seconds to wait for the runner: wall_s (1-3600, default 3600) plus 30.
double wall_timeout_s(const json& body);

// ---- idle-time self-training: idle detector and eval jobs (src/selftrain.cpp, src/selftrain_eval.cpp) ----
// NODE-SPEC sections 3.2 and 10, ADR-023 level A: the node measures when it is idle and, while idle, answers a few
// short fixed questions for a model it already holds. Nothing is trained, loaded or downloaded. The Go, Python,
// TypeScript, Rust and C++ nodes run the same shared cases (spec/vectors.json, "self_training").
// Parses "HH:MM-HH:MM" into minutes after local midnight; false (and *err set) on anything else.
// SECURITY: only ASCII digits in fixed places (CWE-20).
bool parse_window(const std::string& w, int& start, int& end, std::string* err = nullptr);
// Whether local minute-of-day `minute` is inside any range (start inside, end not; end < start wraps midnight).
bool in_windows(const std::vector<std::string>& windows, int minute);
extern const char* const BATTERY_YES;      // "yes"
extern const char* const BATTERY_NO;       // "no"
extern const char* const BATTERY_UNKNOWN;  // "unknown"
// One set of readings the idle detector judges. Every value is the node's own measurement.
struct IdleProbe {
  size_t active_jobs = 0;
  bool sandbox_busy = false, auto_load_busy = false;
  bool idle_work_busy = false;  // an idle job runs right now: its own load must not look like idleness
  double cpu_util_pct = 0, ram_util_pct = 0, gpu_util_pct = 0;  // ram 0 when unknown
  bool gpu_known = false;  // false without a GPU reading (CPU node, or the vendor tool is missing)
  size_t loaded_models = 0;
  double temp_c = 0;  // 0 when unknown
  std::string on_battery = BATTERY_UNKNOWN;
  double user_input_age_s = 0;
  bool user_input_known = false;  // false when the host cannot report user input
  double minutes_used = 0, disk_used_gb = 0;
  int minute = 0;     // local minutes after midnight
  std::string day;    // local date YYYY-MM-DD (the daily budget)
  double mono = 0;    // monotonic seconds (settling period; immune to clock changes)
};
// The node limits the idle detector also applies (NODE-SPEC section 4 caps).
struct IdleLimits {
  double max_cpu_util_pct = 95, max_ram_util_pct = 95, max_temp_c = 85;
  static IdleLimits of(const Config& c) { return {c.max_cpu_util_pct, c.max_ram_util_pct, c.max_temp_c}; }
};
// Why the node is not idle: fixed tokens in a fixed order; empty = every idle condition holds now.
// SECURITY: fails closed on an unknown power source; tokens are constants (CWE-117, CWE-636).
std::vector<std::string> idle_blockers(const SelfTraining& s, const IdleLimits& lim, const IdleProbe& p);
// Remembers since when every condition has held and the idle minutes spent today. Thread-safe.
class IdleTracker {
 public:
  // (ready, blockers): ready once nothing blocks for idle_after_s; ["settling"] while it holds but not long enough.
  // Sets p.minutes_used from the tracker before judging.
  std::pair<bool, std::vector<std::string>> observe(const SelfTraining& s, const IdleLimits& lim, IdleProbe& p);
  void spend(const std::string& day, double minutes);  // books idle work on local date `day`
  double minutes();
  // The operator view of the last observation.
  void snapshot(bool& ready, std::vector<std::string>& blockers, double& minutes);

 private:
  void roll_day(const std::string& day);
  std::mutex mu_;
  bool have_quiet_ = false, ready_ = false;
  double quiet_since_ = 0, minutes_ = 0;
  std::string day_;
  std::vector<std::string> blockers_;
};
double mono_seconds();
// {year, month, day, hour, minute} of Unix time `secs` in UTC (proleptic Gregorian).
std::array<int64_t, 5> utc_parts(int64_t secs);
// {minute of day, "YYYY-MM-DD"} of calendar parts.
std::pair<int, std::string> clock_of(const std::array<int64_t, 5>& parts);
// Local {minute of day, date} from the operating system (localtime_r / GetLocalTime), UTC when it gives none.
std::pair<int, std::string> local_clock();
// The self_training summary of the capabilities message ({"enabled": false} when not opted in).
json self_training_caps(const SelfTraining& s);
// The kind an idle-work command type needs ("eval" for eval_job, "train" for train_job), "" for other types.
std::string idle_work_kind(const std::string& typ);
// The refusal gate: false for an idle-work type the operator did not enable and list. SECURITY: CWE-636, NIST AC-6.
bool idle_work_allowed(const SelfTraining& s, const std::string& typ);
constexpr const char* POWER_SUPPLY_ROOT = "/sys/class/power_supply";
// Linux power source from sysfs under `root`: BATTERY_YES, BATTERY_NO or BATTERY_UNKNOWN.
std::string linux_on_battery(const std::string& root);
// This host's power source and the time since the last user input.
struct HostIdle {
  std::string on_battery = BATTERY_UNKNOWN;
  double input_age_s = 0;
  bool input_known = false;
};
HostIdle host_idle_readings();

constexpr size_t EVAL_MAX_TASKS = 16, EVAL_MAX_PROMPT_BYTES = 1000, EVAL_MAX_ANSWER_BYTES = 400;
constexpr uint64_t EVAL_MAX_TOKENS = 256;
constexpr double EVAL_TASK_TIMEOUT_S = 120;  // longest one generation may take
constexpr int EVAL_PREEMPT_POLL_MS = 100;    // how often a running eval looks for real work or shutdown
// A validated eval_job.
struct EvalJob {
  std::string digest;
  std::vector<std::pair<std::string, std::string>> tasks;  // (id, prompt) in the gateway's order
  uint64_t max_tokens = 0;
};
// Validates the eval_job object of a command; false when invalid. SECURITY: allow-list validation (CWE-20, CWE-1287).
bool parse_eval_job(const json& body, EvalJob& out);
// Trimmed answer of at most 400 bytes; a character the cut would split is dropped whole (CWE-770).
std::string cap_answer(const std::string& text);
// Why a running eval must stop given fresh blockers: "" (go on), "preempted" (real work) or "idle_lost".
std::string stop_reason(const std::vector<std::string>& blockers);
// Seconds between full idle probes of a running eval: preempt_s / 2 clamped to 0.5-2.
double probe_every_s(double preempt_s);

// ---- node ----
// ---- activity list (NODE-SPEC 9.1; activity.cpp) ----
// The last commands the gateway sent this node and how each ended, for the volunteer's desktop app, served read-only
// by the loopback status server as GET /activity?limit=N. Metadata only (CWE-200, CWE-532); every kept string is valid
// UTF-8, cut to a fixed number of code points and stripped of control (Cc) and format (Cf) characters (CWE-117); a ring
// of ACTIVITY_CAP entries and at most ACTIVITY_WAIT commands waiting for a result (CWE-400, CWE-770).
constexpr size_t ACTIVITY_CAP = 500;
constexpr size_t ACTIVITY_WAIT = 256;
constexpr int64_t ACTIVITY_DEFAULT_LIMIT = 100;
// At most n code points of s (UTF-8) without Cc or Cf characters; invalid UTF-8 bytes are dropped.
std::string activity_text(const std::string& s, size_t n);
// (outcome, kept code): "ok"; "failed" for internal, unavailable, deadline_exceeded; else "refused".
std::pair<std::string, std::string> activity_outcome(bool ok, const std::string& code);
// The limit of a GET /activity query string, parsed like Go's strconv.Atoi; anything unusable means the default.
int64_t activity_parse_limit(const std::string& query);

// Opt-in JSON logs (src/logjson.cpp, PRC-B-17): --log-json or P2P_NODE_LOG_JSON=1. log_line/log_printf write to stderr
// as text (default) or one JSON object per line {ts, level, msg}; control characters are escaped (CWE-117).
void set_json_logs(bool on);
bool json_logs_wanted(bool flag_on, const char* env);
std::string json_escape(const std::string& s);
std::string json_log_line(const char* level, const std::string& msg, int64_t secs, int millis);
// PRC-H-02: JSON log line with allow-listed extra string and integer fields (see logjson.cpp).
std::string json_log_line_ext(const char* level, const std::string& msg,
                             const std::vector<std::pair<std::string, std::string>>& str_fields,
                             const std::vector<std::pair<std::string, long long>>& num_fields);
void log_line(const std::string& msg);
void log_printf(const char* fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 1, 2)))
#endif
    ;

// NODE-SPEC 12 job log lines (src/joblog.cpp): the gateway_request_id when it matches ^[A-Za-z0-9._:-]{1,64}$, else
// "" (CWE-117, CWE-113); the lines hold ids and outcome codes only (CWE-532).
std::string gateway_request_id(const json& v);
std::string job_accepted_line(const std::string& job, const json& body);
std::string job_ended_line(const std::string& job, const json& ev);
class Activity {
 public:
  void begin(const std::string& cid, const std::string& type, const json& body);
  void end(const std::string& cid, bool ok, const std::string& code);
  void settle(const std::string& cid);
  void refused(const std::string& type, const std::string& code);
  // At most limit entries newest first; a limit outside 1..ACTIVITY_CAP means ACTIVITY_DEFAULT_LIMIT. total = recorded.
  json list(int64_t limit, uint64_t& total) const;

 private:
  struct Pending { json e; std::chrono::steady_clock::time_point start; uint64_t seq; };
  void add_locked(json e);
  void finish(const std::string& cid, const std::string* outcome, bool ok, const std::string& code);
  mutable std::mutex mu_;
  std::deque<json> ring_;
  uint64_t total_ = 0, seq_ = 0;
  std::unordered_map<std::string, Pending> pending_;
};

class Node {
 public:
  explicit Node(const Config& cfg);
  ~Node();
  bool registered() const { return registered_; }
  void register_node();  // throws
  // One round; throws on failure. wait_ms > 0 asks the gateway to hold the heartbeat (instant pickup, NODE-SPEC 4).
  // Returns whether the gateway held it and how many commands came back.
  std::pair<bool, size_t> cycle(int wait_ms = 0);
  int run(bool once);
  // Asks the node to stop. Only a lock-free atomic store, so it is safe from a signal handler.
  void stop() { stop_ = true; }
  void wait_jobs();
  // Waits for every run_job / cancel_run forwarding thread (tests and --once).
  void wait_sandbox();
  // False after a shutdown that had to abandon jobs still waiting for Ollama (NODE-SPEC 11).
  bool drained() const { return drained_; }
  // Shutdown grace period in seconds (SHUTDOWN_GRACE_S; tests shorten it).
  void set_shutdown_grace(double s) { grace_s_ = s; }
  // Longest wait between retries of a run-input download (MAX_RETRY_WAIT_S; tests lower it). Set before cycle().
  double input_retry_wait_s = MAX_RETRY_WAIT_S;
  json capabilities();
  json status();
  std::vector<std::string> recommended();
  // Starts a background load when auto_load is on and Ollama has no model loaded.
  void auto_load();
  // Model commands (NODE-SPEC 3.2): from now on load_model/unload_model run on one background model worker thread, in
  // the order received, so a long pull never stops the heartbeat loop (the CLI calls this; without it they run inline).
  void start_model_worker() { model_worker_on_ = true; }
  // Queues a verified load_model/unload_model for the model worker (public for tests).
  void enqueue_model(const json& cmd);
  // True while a model command is queued or running; wait_model_idle waits up to `s` seconds for that to end.
  bool model_busy() const { return model_busy_; }
  bool wait_model_idle(double s);
  void reconcile();
  // Idle-time self-training (src/selftrain_eval.cpp). Tests only: may overwrite host readings of an idle probe.
  std::function<void(IdleProbe&)> probe_hook;
  double eval_task_timeout_s = EVAL_TASK_TIMEOUT_S;  // per-prompt deadline of an idle eval (tests shorten it)
  bool eval_busy() const { return eval_busy_; }
  IdleTracker& idle() { return idle_; }
  // The node's own idle readings right now (a GPU vendor tool may run).
  IdleProbe idle_probe();
  Config cfg;
  std::unique_ptr<Identity> ident;
  std::shared_ptr<Ollama> ollama;
  std::shared_ptr<Executor> exec;
  Hardware hw;
  // Activity list for the desktop app (NODE-SPEC 9.1): every verified command, ended by result(); loopback only.
  Activity act;

 private:
  json authed(const std::string& path, const json& body);
  json held_heartbeat(const json& body);
  void result(const std::string& id, bool ok, const std::string& code, const std::string& msg, const char* extra_key = nullptr,
              const json& extra = json());
  void post_event(const std::string& job, const json& ev);
  void handle_envelope(const json& env);
  void handle_command(const json& cmd);
  void handle_run_job(const json& env, const std::string& cid, const json& body);
  void handle_embed(const std::string& cid, const json& body, const std::string& name);
  void handle_model_info(const std::string& cid, const json& body, const std::string& name);
  void handle_cancel_run(const json& env, const std::string& cid);
  // eval_job (NODE-SPEC 3.2): validates in the spec's order and starts the worker on a thread in jobs_.
  void handle_eval(const std::string& cid, const json& body);
  void eval_run(const std::string& cid, const EvalJob& job, const std::string& name);
  json eval_work(const EvalJob& job, const std::string& name, double start, std::string& code, std::string& msg);
  // One prompt; returns "" with `text` set, a stop reason, or "failed" (backend fault or deadline).
  std::string eval_one(const std::string& name, const std::string& prompt, uint64_t max_tokens, double started, std::string& text);
  // Why idle work must stop now ("" = go on): shutdown, real work and, with full, a fresh idle probe.
  std::string eval_stop_now(bool full, double started);
  bool real_work_busy();
  bool sandbox_busy();  // a forwarded run_job is in flight (node.cpp)
  bool model_loaded(const std::string& digest);
  json self_training_status();
  void refresh_sandbox();  // re-sends capabilities when the runner appeared or went (at most every 30 s)
  void load_model(const std::string& cid, const json& model, const std::vector<Tag>& tags);
  // Quota-checked pull (NODE-SPEC 4.1); returns a verdict ("" = pulled and kept) and refreshes `tags`.
  std::string pull(const std::string& name, std::vector<Tag>& tags);
  void serve_model_commands();  // the model worker's loop
  json loaded_wire(const std::vector<Running>& l);
  std::vector<Running> loaded();
  std::vector<std::string> allowed_names();
  void live_gpu(double& util, double& temp, double& free_gb, std::vector<Gpu>* live = nullptr);
  bool sleep_s(double s);
  void start_status();
  std::unique_ptr<HttpClient> gw_;
  EnvelopeVerifier verifier_;
  std::mutex token_mu_, model_mu_, jobs_mu_;
  std::string token_;
  std::string enroll_;  // enrollment token, sent only on hello (never logged)
  json platform_;       // capability record v1 from platform_file (routing hint), or null
  std::atomic<bool> registered_{false}, stop_{false}, drained_{true};
  std::atomic<double> grace_s_{SHUTDOWN_GRACE_S};
  bool drain();        // NODE-SPEC 11 shutdown steps 1-3
  void stop_status();  // stops and joins the status server; idempotent
  std::atomic<bool> autoload_busy_{false};  // at most one background auto-load
  // Model worker (NODE-SPEC 3.2). model_busy_ and the thread change only under model_q_mu_, so no command is queued
  // without a worker to run it. ~Node joins the thread, which ends once stop_ is set and the queue is empty.
  std::atomic<bool> model_worker_on_{false}, model_busy_{false};
  std::mutex model_q_mu_;
  std::condition_variable model_cv_;
  std::deque<json> model_q_;
  std::thread model_thread_;
  std::atomic<int> model_info_running_{0};  // model_info commands running now (at most MODEL_INFO_MAX_RUNNING)
  std::atomic<bool> eval_busy_{false};      // at most one idle eval (CWE-770)
  IdleTracker idle_;
  std::vector<std::thread> jobs_;
  // PRC-H-02: per-job context (stage id, model digest, gateway request id, start ms) so the ended line can echo
  // them. Bounded to JOB_CTX_MAX entries and never holds a prompt or answer. Job ids are untrusted input, so the key
  // is kept as given but the values come from the allow-listed fields of the accepted command.
  std::mutex jobs_ctx_mu_;
  std::unordered_map<std::string, Note> jobs_ctx_;
  struct StatusSrv;
  std::unique_ptr<StatusSrv> status_;
  // Sandbox forwarding. The threads hold `sandbox_` and `sbx_` by shared_ptr and post their result through sbx_->node
  // only while sbx_->alive (under sbx_->mu), so ~Node can detach a job that runs for up to an hour without leaving it a
  // dangling pointer.
  struct SandboxShared;
  std::shared_ptr<SandboxClient> sandbox_;  // null without sandbox_socket: every run_job is refused
  std::shared_ptr<SandboxShared> sbx_;
  std::mutex sandbox_jobs_mu_;
  std::vector<std::thread> sandbox_jobs_;
  std::atomic<bool> sandbox_up_{false};  // whether the last capabilities carried a sandbox record
  std::chrono::steady_clock::time_point sandbox_check_{};
  // Instant pickup: when housekeeping (reconcile, auto_load, sandbox refresh) last ran; held heartbeats come back to
  // back, so it runs at most once per heartbeat interval. Only the run loop's thread touches it.
  std::chrono::steady_clock::time_point last_housekeeping_{};
  bool housekept_ = false;
  bool sandbox_checked_ = false;  // refresh_sandbox state; touched only by the cycle thread
};

// ---- Discovery, suggest mode (discovery.cpp; NODE-SPEC 3.5, ADR-021) ----
struct Advert {
  std::string gateway_id, public_key, enrollment, region, terms_url, api, attach, probe;
  std::string node_gateway_id, node_public_key, hub_url, hub_public_key;
  std::vector<std::string> models;
  std::vector<std::string> relays, rendezvous;  // ADR-026: empty unless the advert carries reach
  bool client_access = false;  // ADR-028 client side: the advert lists the gateway for users
  bool offers_sandbox = false;  // ADR-037 P3c: signed offers.sandbox (the gateway runs its own sandbox); a hint only
  int64_t seq = 0;
  std::vector<uint8_t> key;
};
// Fetches url (GET) and returns false on any failure; the body is capped at max bytes.
using Fetch = std::function<bool(const std::string& url, size_t max, std::string& body)>;
std::string canon_json(const json& v, int depth = 0);  // throws runtime_error
json parse_strict(const std::string& text);            // throws runtime_error (duplicate keys, floats, depth)
bool valid_ad_url(const std::string& raw, bool allow_private);
bool private_ipv4(const std::string& ip);
// Returns "" on success (adv filled) or an error code.
std::string verify_advert(const std::string& text, int64_t now, bool allow_private, Advert& adv);
bool verify_probe_reply(const std::string& body, const std::string& nonce, const Advert& a, int64_t now);
Fetch real_fetch(bool allow_private);
json discover(const Config& cfg, int64_t now, const Fetch& fetch);  // {"gateways": [...], "rejected": {...}}
// The gateway to use from a ranked list (entries with gateway_id and median_ms), "" for none.
std::string select_gateway(const std::string& current, const json& ranked);
// Reputation for re-selection (docs/features/node-discovery.md, "Reputation"): probe outcomes ("1" answered, "0" probe failed) of the last 4 discovery
// rounds per gateway, at most 256 gateways (oldest-touched dropped first, CWE-770). Measured by this node, never read from an
// advert (CWE-345). Not thread-safe by itself; resolve_auto guards its default store with a mutex.
class GatewayHistory {
 public:
  static constexpr size_t kRounds = 4, kMaxGateways = 256;
  // Appends this round: "1" for each entry of open (gateway_id), "0" for each rejected id whose reason is "probe failed".
  void record(const json& open, const json& rejected);
  std::string get(const std::string& id) const;
  // True when the gateway answered in at least the last 2 recorded rounds and failed none of them.
  bool proven(const std::string& id) const;
  size_t size() const { return entries_.size(); }

 private:
  std::vector<std::pair<std::string, std::string>> entries_;
};
// The open gateways re-selection may choose from, best first: with the current gateway still listed, it plus the proven
// others; without it, the proven ones, or every open one when none is proven yet. Pure.
json switch_candidates(const std::string& current, const json& open, const GatewayHistory& h);
// discovery="auto": fills out (a copy of cfg with gateway_url, gateway_id, gateway_public_key_hex) from the fastest verified
// open-enrollment gateway; returns "" or an error text.
std::string resolve_auto(const Config& cfg, int64_t now, const Fetch& fetch, Config& out, std::string& chosen_id, double& chosen_ms,
                         const std::string& current = "", bool* changed = nullptr, GatewayHistory* history = nullptr);
}  // namespace p2p
