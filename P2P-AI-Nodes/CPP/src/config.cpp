// Config parsing/validation (NODE-SPEC section 10).
// SECURITY: fail closed on every TLS misconfiguration (CWE-295): https and tls.* need an OpenSSL build;
// tls.* without an https gateway_url is rejected (a pin or CA that is silently unused would give false
// assurance); pin_sha256 must be one to four 64-hex-char digests (comma-separated); a client key needs its certificate.
#include <fstream>
#include <sstream>
#include <cmath>
#include <cstdio>
#include <tuple>
#include "p2p.hpp"

namespace p2p {

std::string st(const json& v, const char* k) {
  if (!v.is_object()) return "";
  auto it = v.find(k);
  return it != v.end() && it->is_string() ? it->get<std::string>() : "";
}
double num(const json& v, const char* k, double d) {
  if (!v.is_object()) return d;
  auto it = v.find(k);
  return it != v.end() && it->is_number() ? it->get<double>() : d;
}
std::string dumps(const json& j) { return j.dump(-1, ' ', false, json::error_handler_t::replace); }

std::string normalize_pins(const std::string& raw) {
  if (raw.find_first_not_of(" \t") == std::string::npos) return "";
  std::vector<std::string> pins;
  std::string cur;
  auto finish = [&] {
    std::vector<uint8_t> bytes;
    if (cur.size() != 64 || !hex_decode(cur, bytes))
      throw std::runtime_error("tls.pin_sha256 must be a 32-byte SHA-256 hex digest (64 hex chars), or several separated by commas");
    pins.push_back(cur);
    cur.clear();
  };
  for (char ch : raw) {
    if (ch == ',') {
      finish();
      if (pins.size() >= kMaxPins) throw std::runtime_error("tls.pin_sha256 holds at most 4 pins (comma-separated)");
    } else if (ch != ':' && ch != ' ' && ch != '\t') {
      cur.push_back((char)tolower((unsigned char)ch));
    }
  }
  finish();
  std::string out;
  for (size_t i = 0; i < pins.size(); ++i) out += (i ? "," : "") + pins[i];
  return out;
}

namespace {
using std::runtime_error;
const json* get(const json& v, const char* k) {
  auto it = v.find(k);
  return it == v.end() || it->is_null() ? nullptr : &*it;
}
std::string S(const json& v, const char* k, const std::string& d) {
  auto p = get(v, k);
  if (!p) return d;
  if (!p->is_string()) throw runtime_error(std::string(k) + " must be a string");
  return p->get<std::string>();
}
double F(const json& v, const char* k, double d) {
  auto p = get(v, k);
  if (!p) return d;
  if (!p->is_number()) throw runtime_error(std::string(k) + " must be a number");
  return p->get<double>();
}
bool B(const json& v, const char* k, bool d) {
  auto p = get(v, k);
  if (!p) return d;
  if (!p->is_boolean()) throw runtime_error(std::string(k) + " must be a boolean");
  return p->get<bool>();
}
}  // namespace

Config parse_config(const std::string& text) {
  json v = json::parse(text, nullptr, false);
  if (v.is_discarded()) throw runtime_error("invalid json");
  if (!v.is_object()) throw runtime_error("config must be an object");
  json hw = get(v, "hardware") ? *get(v, "hardware") : json::object();
  Config c;
  if (auto t = get(v, "tls")) {
    if (!t->is_object()) throw runtime_error("tls must be an object");
    c.tls.ca_file = S(*t, "ca_file", "");
    c.tls.client_cert_file = S(*t, "client_cert_file", "");
    c.tls.client_key_file = S(*t, "client_key_file", "");
    // Accept "AB:CD:..." and "abcd...", and backups after commas, like the other nodes; store canonical form.
    c.tls.pin_sha256 = normalize_pins(S(*t, "pin_sha256", ""));
  }
  // Idle-time self-training (NODE-SPEC section 10): checked whether or not it is enabled, so turning it on later never
  // meets a surprise; a bad block stops the node at start-up (fail closed).
  c.self_training = parse_self_training(get(v, "self_training"));
  c.node_name = S(v, "node_name", "");
  c.gateway_url = S(v, "gateway_url", "");
  c.gateway_id = S(v, "gateway_id", "");
  c.gateway_public_key_hex = S(v, "gateway_public_key_hex", "");
  for (auto& ch : c.gateway_public_key_hex) ch = (char)tolower((unsigned char)ch);
  c.identity_key_file = S(v, "identity_key_file", "node.key");
  c.enroll_token_file = S(v, "enroll_token_file", "");
  c.platform_file = S(v, "platform_file", "");
  {
    // SECURITY: the p2psandbox runner's Unix socket. Empty (default) refuses every run_job (NIST CM-7). Otherwise an
    // absolute path of at most 100 bytes (the sun_path limit) without NUL, lexically normalised like Python's
    // os.path.normpath, so a relative path cannot resolve against an unexpected working directory (CWE-73). Refused on
    // Windows, where no runner can be reached, instead of being silently ignored (fail closed).
    std::string s = S(v, "sandbox_socket", "");
    if (!s.empty()) {
      if (s[0] != '/' || s.size() > 100 || s.find('\0') != std::string::npos)
        throw runtime_error("sandbox_socket must be an absolute path of at most 100 bytes");
#ifdef _WIN32
      throw runtime_error("sandbox_socket needs a Unix host");
#endif
      std::vector<std::string> parts;
      size_t i = 0;
      while (i <= s.size()) {
        size_t j = s.find('/', i);
        if (j == std::string::npos) j = s.size();
        std::string seg = s.substr(i, j - i);
        if (seg == "..") { if (!parts.empty()) parts.pop_back(); }
        else if (!seg.empty() && seg != ".") parts.push_back(seg);
        i = j + 1;
      }
      std::string n;
      for (auto& p : parts) n += "/" + p;
      c.sandbox_socket = n.empty() ? "/" : n;
    }
  }
  c.ollama_url = S(v, "ollama_url", "http://127.0.0.1:11434");
  c.ollama_allow_remote = B(v, "ollama_allow_remote", false);
  c.mode = S(v, "mode", "PUBLIC");
  double mlm = F(v, "max_loaded_models", 2);
  if (mlm < 0) throw runtime_error("max_loaded_models must be >= 0");
  c.max_loaded_models = (size_t)mlm;
  if (auto a = get(v, "allowed_models")) {
    if (!a->is_array()) throw runtime_error("allowed_models must be a list");
    for (auto& x : *a)
      if (x.is_string()) c.allowed_models.push_back(x.get<std::string>());
  }
  c.allow_pull = B(v, "allow_pull", false);
  c.auto_load = B(v, "auto_load", false);
  // SECURITY: B() accepts only a JSON boolean, so "true" as a string cannot turn the opt-in on (CWE-20).
  c.serve_public_network = B(v, "serve_public_network", false);
  c.serve_master = B(v, "serve_master", false);  // ADR-032: strict boolean, opt-in like the Go node
  c.discovery = S(v, "discovery", "off");
  for (const char* k : {"discovery_directories", "discovery_denylist", "discovery_allow_regions"}) {
    auto& dst = std::string(k) == "discovery_directories" ? c.discovery_directories : std::string(k) == "discovery_denylist" ? c.discovery_denylist : c.discovery_allow_regions;
    if (auto a = get(v, k)) {
      if (!a->is_array()) throw runtime_error(std::string(k) + " must be a list");
      for (auto& x : *a) {
        if (!x.is_string()) throw runtime_error(std::string(k) + " must list strings");
        dst.push_back(x.get<std::string>());
      }
    }
  }
  c.discovery_require_terms = B(v, "discovery_require_terms", false);
  {
    double pr = F(v, "discovery_probes", 5);
    c.discovery_probes = (pr == std::floor(pr) && pr >= 0 && pr <= 1000) ? (int)pr : 0;
  }
  validate_discovery(c);  // SECURITY: strict discovery keys
  // SECURITY: a number from 0 to MAX_MODEL_DISK_GB only; a boolean, string or out-of-range value could silently lift
  // the disk bound (NODE-SPEC 4.1; CWE-770, CWE-1287). 0 = no quota, every pull refused.
  c.max_model_disk_gb = F(v, "max_model_disk_gb", 0);
  if (!(c.max_model_disk_gb >= 0 && c.max_model_disk_gb <= MAX_MODEL_DISK_GB))
    throw runtime_error("max_model_disk_gb must be a number from 0 to 1048576");
  c.max_context_tokens = F(v, "max_context_tokens", 8192);
  c.max_gpu_util_pct = F(v, "max_gpu_util_pct", 95);
  c.max_cpu_util_pct = F(v, "max_cpu_util_pct", 95);
  c.max_temp_c = F(v, "max_temp_c", 85);
  c.max_ram_util_pct = F(v, "max_ram_util_pct", 95);
  // SECURITY: 1..100 only; 0 would refuse every load and job, and above 100 would silently disable the RAM check that
  // refuses gateway overcommit (NODE-SPEC section 4; CWE-1287, CWE-770). 100 turns it off on purpose.
  if (!(c.max_ram_util_pct >= 1 && c.max_ram_util_pct <= 100)) throw runtime_error("max_ram_util_pct must be a number from 1 to 100");
  // SECURITY: never negative. A value no reading reaches (above 100 %, above 110 degrees C) used to switch the check off
  // without a word (CWE-1284, CWE-770); it becomes the bound and is reported, so a node with such a file still starts
  // after an update. 100 % stays the way to switch a check off.
  for (auto [k, val, top] : {std::tuple<const char*, double*, int>{"max_cpu_util_pct", &c.max_cpu_util_pct, 100},
                             {"max_gpu_util_pct", &c.max_gpu_util_pct, 100}, {"max_temp_c", &c.max_temp_c, 110}}) {
    if (!(*val >= 0)) throw runtime_error(std::string(k) + " must be a number from 0 to " + std::to_string(top));
    if (*val > top) {
      std::fprintf(stderr, "config: %s is above %d, which no reading reaches; using %d. Please correct the config file.\n", k, top, top);
      *val = top;
    }
  }
  c.heartbeat_interval_s = F(v, "heartbeat_interval_s", 5);
  c.rate_limit_per_min = (uint32_t)F(v, "rate_limit_per_min", 60);
  c.max_concurrent_jobs = (size_t)F(v, "max_concurrent_jobs", 2);
  c.compress_min_bytes = (size_t)F(v, "compress_min_bytes", 1024);
  c.compress_results = B(v, "compress_results", true);
  c.max_decompressed_bytes = (size_t)F(v, "max_decompressed_bytes", 16.0 * 1024 * 1024);
  c.max_prompt_bytes = (size_t)F(v, "max_prompt_bytes", 1024.0 * 1024);
  {
    // SECURITY: a whole number in range only, so a typo ("4096", true, 0, 1.5) cannot lift or disable the output
    // cap (CWE-770, CWE-1287). Checked as a double before the cast so 1e30 cannot overflow.
    double mot = F(v, "max_output_tokens", 4096);
    if (!(mot >= 1 && mot <= (double)kMaxOutputTokensCap) || std::floor(mot) != mot)
      throw runtime_error("max_output_tokens must be a whole number from 1 to " + std::to_string(kMaxOutputTokensCap));
    c.max_output_tokens = (uint64_t)mot;
  }
  c.status_listen = S(v, "status_listen", "127.0.0.1:8081");
  c.hw_cpu_cores = (size_t)F(hw, "cpu_cores", 0);
  c.hw_ram_gb = F(hw, "ram_gb", 0);
  if (auto g = get(hw, "gpus"))
    if (g->is_array())
      for (auto& x : *g) {
        c.hw_gpu_vram_gb.push_back(num(x, "vram_gb"));
        c.hw_gpu_vendors.push_back(x.is_object() && x.contains("vendor") && x["vendor"].is_string() ? x["vendor"].get<std::string>() : "");
        c.hw_gpu_models.push_back(x.is_object() && x.contains("model") && x["model"].is_string() ? x["model"].get<std::string>() : "");
      }

  const bool auto_mode = c.discovery == "auto";
  auto plain = [](const std::string& u) { return u.rfind("http://", 0) == 0; };
  const bool https = c.gateway_url.rfind("https://", 0) == 0;
  if (auto_mode) {
    // SECURITY: auto mode joins discovered open gateways tokenless; a fixed gateway or token must not be set, so no
    // credential can reach a gateway the operator did not name (CWE-522).
    if (c.node_name.empty()) throw runtime_error("node_name is required");
    if (!c.gateway_url.empty() || !c.gateway_id.empty() || !c.gateway_public_key_hex.empty() || !c.enroll_token_file.empty())
      throw runtime_error("gateway_url, gateway_id, gateway_public_key_hex and enroll_token_file must be empty when discovery is auto");
    if (!tls_supported()) throw runtime_error("discovery auto needs a build with OpenSSL (-DP2PNODE_TLS=ON): discovered gateways are https://");
  } else {
    if (c.node_name.empty() || c.gateway_url.empty() || c.gateway_id.empty()) throw runtime_error("node_name, gateway_url and gateway_id are required");
    if (!plain(c.gateway_url) && !https) throw runtime_error("gateway_url must be http:// or https://");
    if (https && !tls_supported()) throw runtime_error("gateway_url is https:// but this build has no TLS (rebuild with OpenSSL, -DP2PNODE_TLS=ON)");
  }
  if (c.tls.any()) {
    if (!tls_supported()) throw runtime_error("tls.* needs a build with OpenSSL (-DP2PNODE_TLS=ON)");
    // SECURITY: TLS settings on a plain-HTTP gateway would be silently ignored; refuse instead.
    if (!auto_mode && !https) throw runtime_error("tls.* is set but gateway_url is not https://");
  }
  if (!c.tls.client_key_file.empty() && c.tls.client_cert_file.empty()) throw runtime_error("tls.client_key_file needs tls.client_cert_file");
  // Ollama is a local loopback service; TLS to it is out of scope (NODE-SPEC).
  if (!plain(c.ollama_url)) throw runtime_error("ollama_url must be http://");
  // SECURITY: NODE-SPEC 10.1 ollama_url policy; refuse metadata/remote endpoints at startup (CWE-918).
  check_ollama_url(c.ollama_url, c.ollama_allow_remote);
  std::vector<uint8_t> k;
  if (!auto_mode && (c.gateway_public_key_hex.size() != 64 || !hex_decode(c.gateway_public_key_hex, k))) throw runtime_error("gateway_public_key_hex must be 64 hex chars");
  if (c.mode != "PUBLIC" && c.mode != "PRIVATE" && c.mode != "TRUSTED" && c.mode != "ADMIN_ONLY" && c.mode != "DISABLED") throw runtime_error("mode invalid");
  struct { const char* n; double v; } pos[] = {{"max_context_tokens", c.max_context_tokens}, {"rate_limit_per_min", (double)c.rate_limit_per_min},
      {"max_concurrent_jobs", (double)c.max_concurrent_jobs}, {"compress_min_bytes", (double)c.compress_min_bytes},
      {"max_decompressed_bytes", (double)c.max_decompressed_bytes}, {"max_prompt_bytes", (double)c.max_prompt_bytes},
      {"heartbeat_interval_s", c.heartbeat_interval_s}};
  for (auto& p : pos)
    if (p.v <= 0) throw runtime_error(std::string(p.n) + " must be > 0");
  return c;
}

// Security: the enrollment token is a secret, so it lives in its own file (e.g. a Docker secret),
// never in the JSON config (CWE-798). It must be 16-512 visible ASCII characters, which also keeps
// it out of header injection (CWE-113). Fails closed.
std::string read_enroll_token(const std::string& path) {
  if (path.empty()) return "";
  std::ifstream f(path, std::ios::binary);
  if (!f) throw runtime_error("cannot read enroll_token_file");
  std::stringstream ss;
  ss << f.rdbuf();
  std::string t = ss.str();
  auto ws = [](char ch) { return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'; };
  while (!t.empty() && ws(t.back())) t.pop_back();
  size_t b = 0;
  while (b < t.size() && ws(t[b])) b++;
  t = t.substr(b);
  bool ok = t.size() >= 16 && t.size() <= 512;
  for (unsigned char ch : t) ok = ok && ch >= 0x21 && ch <= 0x7e;
  if (!ok) throw runtime_error("enroll_token_file must contain a 16-512 character token");
  return t;
}

// Capability record v1 (NODE-SPEC section 10). Only the shape is checked here: an object whose
// capabilities_version is 1. The gateway validates every field, because the record is a routing
// hint it does not trust. Security: at most MAX_PLATFORM_BYTES are read (CWE-770) and every
// problem throws, so the node fails closed at start-up (CWE-20).
json read_platform(const std::string& path) {
  if (path.empty()) return nullptr;
  std::ifstream f(path, std::ios::binary);
  if (!f) throw runtime_error("cannot read platform_file");
  // SECURITY: read one byte past the limit so an oversized file is detected without reading all
  // of it into memory (CWE-770).
  std::string data(MAX_PLATFORM_BYTES + 1, '\0');
  f.read(&data[0], static_cast<std::streamsize>(data.size()));
  data.resize(static_cast<size_t>(f.gcount()));
  if (data.size() > MAX_PLATFORM_BYTES) throw runtime_error("platform_file is larger than 16384 bytes");
  // parse(..., nullptr, false) returns a discarded value instead of throwing on bad JSON.
  json rec = json::parse(data, nullptr, false);
  if (rec.is_discarded() || !rec.is_object()) throw runtime_error("platform_file must hold a JSON object");
  auto it = rec.find("capabilities_version");
  if (it == rec.end() || !it->is_number() || it->get<double>() != 1.0)
    throw runtime_error("platform_file capabilities_version must be 1");
  return rec;
}

Config load_config(const std::string& file) {
  std::string p = file;
  if (p.empty()) {
    const char* e = std::getenv("P2P_NODE_CONFIG");
    if (!e) throw std::runtime_error("--config or P2P_NODE_CONFIG required");
    p = e;
  }
  std::ifstream f(p, std::ios::binary);
  if (!f) throw std::runtime_error("cannot read config");
  std::stringstream ss;
  ss << f.rdbuf();
  Config c = parse_config(ss.str());
  // Relative key path is resolved next to the config file.
  auto isabs = [](const std::string& s) { return !s.empty() && (s[0] == '/' || s[0] == '\\' || (s.size() > 1 && s[1] == ':')); };
  const size_t dir = p.find_last_of("/\\");
  auto resolve = [&](std::string& f) {
    if (!f.empty() && !isabs(f) && dir != std::string::npos) f = p.substr(0, dir + 1) + f;
  };
  resolve(c.identity_key_file);
  resolve(c.enroll_token_file);
  resolve(c.platform_file);
  // TLS files follow the same rule so a config directory can be moved as a unit.
  resolve(c.tls.ca_file);
  resolve(c.tls.client_cert_file);
  resolve(c.tls.client_key_file);
  return c;
}
}  // namespace p2p
