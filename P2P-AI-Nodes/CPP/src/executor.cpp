// Job executor: validation, decompression, rate limiting, streaming from Ollama (NODE-SPEC 3.2, 3.3, 6, 7).
//
// Security controls: job admission limits (token bucket, concurrency), prompt size caps, and the output-token cap
// (output_token_limit; NODE-SPEC 7, vectors "max_tokens"), which bounds how long one job can hold the GPU no matter
// what the gateway asks for (CWE-770, NIST SP 800-53 SC-6).
#include <algorithm>
#include <chrono>
#include <cmath>
#include <stdexcept>
#include "p2p.hpp"

namespace p2p {
using clk = std::chrono::steady_clock;

RateLimiter::RateLimiter(uint32_t per_min, std::function<double()> clock) : per_min_(per_min), tokens_(per_min), clock_(clock) {
  if (!clock_) {
    auto start = clk::now();
    clock_ = [start] { return std::chrono::duration<double>(clk::now() - start).count(); };
  }
  last_ = clock_();
}
bool RateLimiter::allow() {
  std::lock_guard<std::mutex> g(mu_);
  double now = clock_();
  tokens_ = std::min(per_min_, tokens_ + (now - last_) * (per_min_ / 60.0));
  last_ = now;
  if (tokens_ >= 1.0) { tokens_ -= 1.0; return true; }
  return false;
}

// Decompresses prompt + files (hash-verified, size-capped) into one prompt string.
std::string prepare_prompt(const json& body, size_t max_dec, size_t max_prompt) {
  std::string out = st(body, "prompt");
  std::string z = st(body, "prompt_gzip_b64");
  if (!z.empty()) {
    auto d = decompress_b64(z, max_dec);
    out.assign(d.begin(), d.end());
  }
  if (body.contains("files") && body["files"].is_array()) {
    for (auto& f : body["files"]) {
      auto data = decompress_b64(st(f, "gzip_b64"), max_dec);
      std::string h = st(f, "sha256");
      if (!h.empty() && sha256_hex(data) != h) throw std::runtime_error("file hash mismatch");
      out += "\n\n[file: " + st(f, "name").substr(0, 128) + "]\n" + std::string(data.begin(), data.end());
    }
  }
  if (out.size() > max_prompt) throw std::runtime_error("prompt too large");
  bool has_msgs = body.contains("messages") && body["messages"].is_array() && !body["messages"].empty();
  bool blank = out.find_first_not_of(" \t\r\n") == std::string::npos;
  if (!has_msgs && blank) throw std::runtime_error("empty prompt");
  return out;
}

Executor::Executor(const Config& cfg, std::shared_ptr<Ollama> ol, Emit emit)
    : cfg_(cfg), ol_(std::move(ol)), emit_(std::move(emit)), limiter_(cfg.rate_limit_per_min) {
  counters_ = {{"jobs_ok", 0}, {"jobs_failed", 0}, {"jobs_rejected", 0}};
}
void Executor::count(const std::string& k) {
  std::lock_guard<std::mutex> g(mu_);
  counters_[k]++;
}
json Executor::counters() {
  std::lock_guard<std::mutex> g(mu_);
  return json(counters_);
}
void Executor::release(const std::string& id) {
  std::lock_guard<std::mutex> g(mu_);
  active_.erase(id);
}

std::string Executor::admit(const std::string& id) {
  bool ok;
  {
    std::lock_guard<std::mutex> g(mu_);
    if (closing_) {
      ok = false;
    } else {
      ok = active_.size() < cfg_.max_concurrent_jobs && !active_.count(id) && limiter_.allow();
      if (ok) active_[id] = "";
    }
  }
  if (!ok) {
    count("jobs_rejected");
    std::lock_guard<std::mutex> g(mu_);
    return closing_ ? "unavailable" : "resource_exhausted";
  }
  return "";
}
void Executor::cancel(const std::string& id) {
  std::lock_guard<std::mutex> g(mu_);
  auto it = active_.find(id);
  if (it != active_.end()) it->second = "cancelled";
}
void Executor::shutdown() {
  std::lock_guard<std::mutex> g(mu_);
  closing_ = true;
  for (auto& kv : active_) kv.second = "unavailable";
}
bool Executor::wait_idle(double seconds) {
  auto end = clk::now() + std::chrono::duration_cast<clk::duration>(std::chrono::duration<double>(seconds));
  while (active_jobs() > 0) {
    if (clk::now() >= end) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return true;
}
std::string Executor::stop_code(const std::string& id) {
  std::lock_guard<std::mutex> g(mu_);
  auto it = active_.find(id);
  return it != active_.end() ? it->second : std::string();
}
bool Executor::is_cancelled(const std::string& id) { return !stop_code(id).empty(); }
size_t Executor::active_jobs() {
  std::lock_guard<std::mutex> g(mu_);
  return active_.size();
}
void Executor::fail(const std::string& id, const std::string& code, const std::string& msg) {
  count("jobs_failed");
  emit_(id, {{"type", "error"}, {"error", {{"code", code}, {"message", msg}}}});
}

uint64_t output_token_limit(const json& options, uint64_t limit) {
  if (options.is_null()) return limit;
  if (!options.is_object()) throw std::invalid_argument("options must be an object");
  auto it = options.find("max_tokens");
  if (it == options.end() || it->is_null()) return limit;
  // SECURITY: nlohmann::json keeps booleans and strings out of is_number(), so true and "100" are refused here.
  if (!it->is_number()) throw std::invalid_argument("options.max_tokens must be a whole number");
  double v = it->get<double>();
  if (!std::isfinite(v) || std::floor(v) != v) throw std::invalid_argument("options.max_tokens must be a whole number");
  if (v < 1) throw std::invalid_argument("options.max_tokens must be at least 1");
  // Compared as double before the cast so 1e30 cannot overflow uint64_t.
  return v >= (double)limit ? limit : (uint64_t)v;
}

// Backend timings a completed event may carry (NODE-SPEC 3.3): Ollama's model load, prompt evaluation and generation
// times, in nanoseconds, and its prompt token count (the Go gateway bills with it), each with the largest value passed on.
struct BackendField { const char* name; uint64_t max; };
static const BackendField kBackendTimingFields[] = {
    {"load_duration", kMaxTimingNs}, {"prompt_eval_duration", kMaxTimingNs}, {"eval_duration", kMaxTimingNs}, {"prompt_eval_count", 1000000000}};

json backend_timings(const json& final_chunk) {
  json out = json::object();
  if (!final_chunk.is_object()) return out;
  for (const auto& field : kBackendTimingFields) {
    const char* f = field.name;
    const uint64_t max = field.max;
    auto it = final_chunk.find(f);
    if (it == final_chunk.end()) continue;
    // SECURITY: the backend's answer is input. nlohmann::json keeps booleans and strings out of is_number(). The
    // parser stores a non-negative integer unsigned; a signed one must not be negative; a float must be finite, whole
    // and in range. Anything else is left out (CWE-20).
    if (it->is_number_unsigned()) {
      uint64_t v = it->get<uint64_t>();
      if (v <= max) out[f] = v;
    } else if (it->is_number_integer()) {
      int64_t v = it->get<int64_t>();
      if (v >= 0 && (uint64_t)v <= max) out[f] = (uint64_t)v;
    } else if (it->is_number_float()) {
      double v = it->get<double>();
      if (std::isfinite(v) && std::floor(v) == v && v >= 0 && v <= (double)max) out[f] = (uint64_t)v;
    }
  }
  // SECURITY: of the backend's stop reasons only the allow-listed word "length" is passed on (CWE-20).
  auto why = final_chunk.find("done_reason");
  if (why != final_chunk.end() && why->is_string() && why->get_ref<const std::string&>() == "length") out["done_reason"] = "length";
  return out;
}

// Runs an admitted job to completion and always releases its slot.
void Executor::run(const std::string& id, const std::string& model, json body) {
  try { run_inner(id, model, body); } catch (...) { fail(id, "internal", "job failed"); }
  std::lock_guard<std::mutex> g(mu_);
  active_.erase(id);
}

// Fixed message for each way a running job is stopped (NODE-SPEC 11; no internals, ASVS V7.4).
static const char* stop_message(const std::string& code) { return code == "unavailable" ? "node shutting down" : "job cancelled"; }

void Executor::run_inner(const std::string& id, const std::string& model, json& body) {
  // Cancelled or shutting down before it started: never call Ollama (NODE-SPEC 11).
  std::string early = stop_code(id);
  if (!early.empty()) return fail(id, early, stop_message(early));
  emit_(id, {{"type", "scheduled"}});
  uint64_t limit = 0;
  try {
    body["prompt"] = prepare_prompt(body, cfg_.max_decompressed_bytes, cfg_.max_prompt_bytes);
    // SECURITY: checked before Ollama is called; the result is always sent as num_predict (CWE-770).
    limit = output_token_limit(body.contains("options") ? body["options"] : json(), cfg_.max_output_tokens);
  } catch (const std::exception& e) {
    return fail(id, "invalid_argument", e.what());
  }
  std::string text;
  std::vector<std::string> pending;
  uint64_t tokens = 0;
  auto last = clk::now();
  std::string stopped;
  json timings = json::object();  // read from Ollama's done chunk (NODE-SPEC 3.3); empty when the stream ends without one
  auto flush = [&] {
    std::string j;
    for (auto& p : pending) j += p;
    emit_(id, {{"type", "token"}, {"token", j}});
    pending.clear();
    last = clk::now();
  };
  try {
    ol_->stream(model, body, limit, [&](const json& ch) {
      stopped = stop_code(id);
      if (!stopped.empty()) return false;
      json msg = ch.contains("message") && ch["message"].is_object() ? ch["message"] : json::object();
      std::string tok = st(ch, "response");
      if (tok.empty()) tok = st(msg, "content");
      if (msg.contains("tool_calls") && msg["tool_calls"].is_array() && !msg["tool_calls"].empty())
        emit_(id, {{"type", "token"}, {"token", ""}, {"tool_calls", msg["tool_calls"]}});
      if (!tok.empty()) { text += tok; pending.push_back(tok); tokens++; }
      bool done = ch.contains("done") && ch["done"].is_boolean() && ch["done"].get<bool>();
      if (pending.size() >= 8 || (!pending.empty() && (clk::now() - last > std::chrono::milliseconds(200) || done))) flush();
      if (done) {
        if (ch.contains("eval_count") && ch["eval_count"].is_number_unsigned()) tokens = ch["eval_count"].get<uint64_t>();
        timings = backend_timings(ch);
        return false;
      }
      // SECURITY: the backend ignored num_predict; stop reading (the request is aborted) so the cap holds.
      if (tokens >= limit) timings["done_reason"] = "length";  // the node itself ends the answer here
      return tokens < limit;
    });
  } catch (...) {
    return fail(id, "internal", "inference backend error");  // SECURITY: no internals leaked
  }
  if (!stopped.empty()) return fail(id, stopped, stop_message(stopped));
  if (!pending.empty()) flush();
  auto raw = bytes(text);
  json ev = {{"type", "completed"}, {"tokens", tokens}, {"result_sha256", sha256_hex(raw)}};
  ev.update(timings);
  if (cfg_.compress_results && raw.size() >= cfg_.compress_min_bytes) ev["result_gzip_b64"] = compress_b64(raw);
  emit_(id, ev);
  count("jobs_ok");
}
}  // namespace p2p
