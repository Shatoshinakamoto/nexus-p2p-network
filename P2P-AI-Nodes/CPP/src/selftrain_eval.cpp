// The eval_job worker of idle-time self-training (ADR-023 slice S2b, NODE-SPEC section 3.2).
//
// Purpose: while the node is idle, run a few short fixed prompts the gateway sends against one model the node holds,
// at temperature 0, and return the answers. The gateway scores them; the node never judges itself. The C++ port of
// the Go node's selftrain_eval.go and of the Python, TypeScript and Rust ports; all five run the shared cases in
// spec/vectors.json ("self_training").
//
// Inputs: a signed eval_job{job_id, model_digest, tasks[{id, prompt}], max_tokens} (gateway-signed, still validated
// here). Outputs: command_result{ok: true, eval: {model_digest, outputs[{id, text}], duration_ms}} or an error.
// Trust boundaries: the prompts are gateway data; the answers are model output (untrusted text: capped, returned as
// data, never executed or logged).
//
// Security controls:
// - refused before any handler unless the operator enabled self_training with kind eval (the gate in
//   Node::handle_envelope, node.cpp);
// - the node must itself be idle_ready when the job arrives: every idle condition of selftrain.cpp has held for
//   idle_after_s and the daily minute budget is not spent. The gateway's belief is never enough (NIST AC-3);
// - one eval at a time; it honours allowed_models and mode DISABLED and evaluates only a model that is already loaded:
//   an eval never loads or unloads anything and stops if the model is unloaded meanwhile (NIST AC-6, CM-7; CWE-636);
// - bounded work: at most 16 tasks, 1000-byte prompts, 256 tokens per answer, 400 bytes of each answer returned, the
//   node stops reading after 3200 bytes, and the daily minute budget is charged whatever the outcome (CWE-400,
//   CWE-770);
// - preempted at once by real work: an inference job, a sandbox job, a background model load or shutdown ends the
//   running request within about 100 ms (aborted / preempted or shutdown), well inside preempt_s;
// - stopped when the machine stops being idle: a fresh probe every 0.5 to 2 s ends the job with aborted / idle_lost
//   when the laptop is unplugged, the time window closes, the temperature cap or the daily budget is reached. CPU and
//   GPU use are not judged while the job runs, because the job is that load;
// - each prompt has a 120 s deadline, so a stalled backend cannot hold the worker (NODE-SPEC 11);
// - no files, no tools, no network beyond the provider Ollama, no sandbox: a plain generation (ADR-004);
// - the log names the model (written as a JSON string, CWE-117) and a fixed outcome token, never a prompt or an
//   answer (CWE-532; NIST AU-2, AU-3).
//
// Threads: the worker runs on a thread in Node::jobs_ (joined at shutdown or by ~Node). Each prompt has one watcher
// thread (100 ms checks) and at most one full-probe thread at a time; both are joined before the prompt returns, so no
// thread outlives the Node it reads.
//
// Dependencies: the C++17 standard library and nlohmann/json; the backend request is HttpClient::stream with a
// StreamAbort (http.cpp).
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include "p2p.hpp"

namespace p2p {
namespace {
constexpr double GB = (double)(1ull << 30);
// Idle blockers a running eval causes itself; they do not end it.
const char* const OWN_LOAD[] = {"idle_work", "cpu_util", "gpu_util", "gpu_unknown_model_loaded"};
// Idle blockers that mean real work arrived.
const char* const REAL_WORK[] = {"active_jobs", "sandbox_busy", "auto_load"};

bool in_list(const char* const* b, size_t n, const std::string& s) {
  for (size_t i = 0; i < n; i++)
    if (s == b[i]) return true;
  return false;
}

bool id_ok(const std::string& id) {
  if (id.empty() || id.size() > 32) return false;
  for (unsigned char c : id)
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
  return true;
}

// Whether s is well-formed UTF-8 (no overlong forms, no surrogates, at most U+10FFFF). The JSON decoder already
// refuses ill-formed text; this keeps the worker safe on its own (CWE-20).
bool valid_utf8(const std::string& s) {
  size_t i = 0, n = s.size();
  while (i < n) {
    unsigned char c = (unsigned char)s[i];
    size_t len = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xe ? 3 : (c >> 3) == 0x1e ? 4 : 0;
    if (!len || i + len > n) return false;
    uint32_t cp = len == 1 ? c : len == 2 ? (c & 0x1f) : len == 3 ? (c & 0x0f) : (c & 0x07);
    for (size_t k = 1; k < len; k++) {
      unsigned char d = (unsigned char)s[i + k];
      if ((d >> 6) != 0x2) return false;
      cp = (cp << 6) | (d & 0x3f);
    }
    if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) || cp > 0x10ffff ||
        (cp >= 0xd800 && cp <= 0xdfff))
      return false;
    i += len;
  }
  return true;
}

// Length of the white space (Unicode White_Space, as Go's strings.TrimSpace) that starts at byte i, or 0.
size_t space_at(const std::string& s, size_t i) {
  unsigned char c = (unsigned char)s[i];
  if (c == ' ' || (c >= '\t' && c <= '\r')) return 1;
  auto at = [&](const char* u, size_t len) { return s.compare(i, len, u) == 0 ? len : 0; };
  if (size_t k = at("\xc2\x85", 2) + at("\xc2\xa0", 2)) return k;
  if (size_t k = at("\xe1\x9a\x80", 3) + at("\xe2\x80\xa8", 3) + at("\xe2\x80\xa9", 3) + at("\xe2\x80\xaf", 3) + at("\xe2\x81\x9f", 3) +
                 at("\xe3\x80\x80", 3))
    return k;
  if (i + 2 < s.size() && c == 0xe2 && (unsigned char)s[i + 1] == 0x80 && (unsigned char)s[i + 2] >= 0x80 &&
      (unsigned char)s[i + 2] <= 0x8a)
    return 3;  // U+2000 to U+200A
  return 0;
}
// Whether the text ends with white space of `len` bytes.
size_t space_before(const std::string& s, size_t end) {
  for (size_t len : {1, 2, 3})
    if (end >= len && space_at(s, end - len) == len) return len;
  return 0;
}
}  // namespace

bool parse_eval_job(const json& body, EvalJob& out) {
  if (!body.is_object()) return false;
  auto dg = body.find("model_digest");
  if (dg == body.end() || !dg->is_string()) return false;
  std::string digest = dg->get<std::string>();
  if (digest.size() != 64) return false;
  for (unsigned char c : digest)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  auto ts = body.find("tasks");
  if (ts == body.end() || !ts->is_array() || ts->empty() || ts->size() > EVAL_MAX_TASKS) return false;
  // SECURITY: a whole number from 1 to 256 (an integral float counts); strings, booleans and null are refused (CWE-1287).
  auto mt = body.find("max_tokens");
  if (mt == body.end() || !mt->is_number()) return false;
  double m = mt->get<double>();
  if (!std::isfinite(m) || std::floor(m) != m || m < 1 || m > (double)EVAL_MAX_TOKENS) return false;
  EvalJob j;
  j.digest = digest;
  j.max_tokens = (uint64_t)m;
  for (auto& t : *ts) {
    if (!t.is_object()) return false;
    auto id = t.find("id"), pr = t.find("prompt");
    if (id == t.end() || !id->is_string() || pr == t.end() || !pr->is_string()) return false;
    std::string i = id->get<std::string>(), p = pr->get<std::string>();
    if (!id_ok(i)) return false;
    for (auto& x : j.tasks)
      if (x.first == i) return false;  // ids are unique within a job
    // Sizes are counted in UTF-8 bytes, like every other node.
    if (p.empty() || p.size() > EVAL_MAX_PROMPT_BYTES || !valid_utf8(p)) return false;
    j.tasks.emplace_back(i, p);
  }
  out = std::move(j);
  return true;
}

std::string cap_answer(const std::string& text) {
  size_t b = 0, e = text.size();
  while (b < e) {
    size_t k = space_at(text, b);
    if (!k) break;
    b += k;
  }
  while (e > b) {
    size_t k = space_before(text, e);
    if (!k) break;
    e -= k;
  }
  std::string t = text.substr(b, e - b);
  if (t.size() <= EVAL_MAX_ANSWER_BYTES) return t;
  // A character the cut would split is dropped whole (the byte at the cut is a continuation byte 10xxxxxx); the
  // result is not trimmed again.
  size_t cut = EVAL_MAX_ANSWER_BYTES;
  while (cut > 0 && ((unsigned char)t[cut] & 0xc0) == 0x80) cut--;
  return t.substr(0, cut);
}

std::string stop_reason(const std::vector<std::string>& blockers) {
  for (auto& b : blockers) {
    if (in_list(OWN_LOAD, 4, b)) continue;
    return in_list(REAL_WORK, 3, b) ? "preempted" : "idle_lost";
  }
  return "";
}

double probe_every_s(double preempt_s) { return std::min(2.0, std::max(0.5, preempt_s / 2)); }

IdleProbe Node::idle_probe() {
  IdleProbe p;
  // GPU figures come from the vendor tools already used for admission; none without GPUs.
  std::vector<Gpu> gpus;
  if (!hw.gpus.empty()) gpus = query_gpus();
  for (auto& g : gpus) {
    p.gpu_util_pct = std::max(p.gpu_util_pct, g.util_pct);
    p.temp_c = std::max(p.temp_c, g.temp_c);
  }
  p.gpu_known = !gpus.empty();
  p.ram_util_pct = ram_status((int64_t)(hw.ram_gb * GB)).first;
  HostIdle h = host_idle_readings();
  p.on_battery = h.on_battery;
  p.user_input_age_s = h.input_age_s;
  p.user_input_known = h.input_known;
  auto clk = local_clock();
  p.minute = clk.first;
  p.day = clk.second;
  p.mono = mono_seconds();
  p.active_jobs = exec->active_jobs();
  p.sandbox_busy = sandbox_busy();
  p.auto_load_busy = autoload_busy_.load() || model_busy_.load();  // a model command is real work too
  p.idle_work_busy = eval_busy_.load();
  p.cpu_util_pct = cpu_util_pct();
  p.loaded_models = loaded().size();
  if (probe_hook) probe_hook(p);  // tests only: replaces host readings with fixed values
  return p;
}

// True while an inference job, a sandbox job or a background model load is in flight.
bool Node::real_work_busy() { return exec->active_jobs() > 0 || sandbox_busy() || autoload_busy_.load() || model_busy_.load(); }

// Whether the model with this digest is loaded right now (the node's own /api/ps reading; false when unreadable).
bool Node::model_loaded(const std::string& digest) {
  for (auto& m : loaded())
    if (m.digest == digest) return true;
  return false;
}

std::string Node::eval_stop_now(bool full, double started) {
  if (stop_) return "shutdown";
  if (real_work_busy()) return "preempted";
  if (!full) return "";
  IdleProbe p = idle_probe();
  // The probe took time: other work may have started or the node may be stopping; look again before judging.
  if (stop_) return "shutdown";
  if (real_work_busy()) return "preempted";
  // The minutes this job has used so far count against the daily budget before they are booked.
  p.minutes_used = idle_.minutes() + (mono_seconds() - started) / 60.0;
  return stop_reason(idle_blockers(cfg.self_training, IdleLimits::of(cfg), p));
}

json Node::self_training_status() {
  bool ready;
  std::vector<std::string> blocked;
  double minutes;
  idle_.snapshot(ready, blocked, minutes);
  return {{"enabled", cfg.self_training.enabled}, {"idle_ready", ready}, {"idle_blocked_by", blocked}, {"minutes_used_today", minutes}};
}

// Validates an eval_job and starts the worker, or answers with a refusal. The checks run in the order NODE-SPEC
// section 3.2 fixes; every refusal is a fixed code and message.
void Node::handle_eval(const std::string& cid, const json& body) {
  EvalJob job;
  if (!parse_eval_job(body, job)) return result(cid, false, "invalid_argument", "invalid eval_job");
  if (cfg.mode == "DISABLED") return result(cid, false, "permission_denied", "disabled");
  // The model is resolved from the node's own tag list by digest; the gateway's name is never trusted.
  std::vector<Tag> tags;
  try {
    tags = ollama->tags();
  } catch (...) {
    return result(cid, false, "unavailable", "backend unavailable");
  }
  std::string name;
  for (auto& t : tags)
    if (t.digest == job.digest && !t.name.empty()) { name = t.name; break; }
  if (name.empty()) return result(cid, false, "not_found", "model not found");
  if (!cfg.allowed_models.empty() && std::find(cfg.allowed_models.begin(), cfg.allowed_models.end(), name) == cfg.allowed_models.end())
    return result(cid, false, "permission_denied", "model_not_allowed");
  // SECURITY: only a model that is loaded right now is evaluated. An eval never loads a model: loading goes through
  // load_model and its resource admission (NODE-SPEC section 4), and idle work must not change what the node serves.
  if (!model_loaded(job.digest)) return result(cid, false, "failed_precondition", "model_not_loaded");
  if (eval_busy_) return result(cid, false, "resource_exhausted", "busy");
  // SECURITY: the node must itself be idle_ready right now: its own readings, held for idle_after_s, with the daily
  // minute budget not spent. A gateway that sends early, or too often, is refused here (NIST AC-3, CWE-400).
  IdleProbe p = idle_probe();
  if (!idle_.observe(cfg.self_training, IdleLimits::of(cfg), p).first) return result(cid, false, "resource_exhausted", "not_idle");
  bool expected = false;
  // SECURITY: single-flight flag (CWE-770); a second eval while one runs is refused, not queued.
  if (!eval_busy_.compare_exchange_strong(expected, true)) return result(cid, false, "resource_exhausted", "busy");
  std::lock_guard<std::mutex> g(jobs_mu_);
  jobs_.emplace_back([this, cid, job, name] { eval_run(cid, job, name); });
}

// The worker thread: one prompt after another, checking before each that the node may go on.
void Node::eval_run(const std::string& cid, const EvalJob& job, const std::string& name) {
  double start = mono_seconds();
  // The model name is the node's own tag, written as a JSON string so control characters cannot forge a log line
  // (CWE-117); outcomes are fixed tokens; no prompt or answer text is logged (CWE-532).
  std::string tag = dumps(json(name));
  log_printf( "self-training: eval of %s started (%zu tasks)\n", tag.c_str(), job.tasks.size());
  std::string code, msg;
  json out;
  try {
    out = eval_work(job, name, start, code, msg);
  } catch (...) {
    code = "internal";
    msg = "command failed";
  }
  // Whatever the outcome, the time spent counts against the operator's daily budget. The slot is free and the time
  // booked before the gateway hears the outcome, so its next eval is not refused as busy.
  double took = mono_seconds() - start;
  idle_.spend(local_clock().second, took / 60.0);
  eval_busy_ = false;
  std::string summary = code.empty() ? "completed" : code + " / " + msg;
  log_printf( "self-training: eval of %s ended after %.3f s: %s\n", tag.c_str(), took, summary.c_str());
  if (code.empty()) result(cid, true, "", "", "eval", out);
  else result(cid, false, code, msg);
}

json Node::eval_work(const EvalJob& job, const std::string& name, double start, std::string& code, std::string& msg) {
  json outs = json::array();
  for (auto& t : job.tasks) {
    std::string why = eval_stop_now(true, start);
    if (!why.empty()) {
      code = "aborted";
      msg = why;
      return nullptr;
    }
    // SECURITY: a generate call on an unloaded model would make Ollama load it. If the model was unloaded since the
    // job started (unload_model, an operator, memory pressure) the eval stops instead. The check and the call are
    // not atomic; the window is one request, and the load would still be of an allowed model.
    if (!model_loaded(job.digest)) {
      code = "aborted";
      msg = "model_unloaded";
      return nullptr;
    }
    std::string text;
    std::string r = eval_one(name, t.second, job.max_tokens, start, text);
    if (r == "failed") {
      code = "unavailable";
      msg = "backend unavailable";
      return nullptr;
    }
    if (!r.empty()) {
      code = "aborted";
      msg = r;
      return nullptr;
    }
    outs.push_back({{"id", t.first}, {"text", text}});
  }
  return {{"model_digest", job.digest}, {"outputs", outs}, {"duration_ms", (int64_t)((mono_seconds() - start) * 1000)}};
}

// Runs one prompt. A watcher thread looks every 100 ms for shutdown, real work and the deadline, and every
// probe_every_s(preempt_s) starts a full idle probe on a thread of its own (a GPU vendor tool that is slow must not
// delay the cheap checks). Any reason to stop aborts the request itself, so stopping never waits for the model's next
// token; the watcher repeats the abort every 100 ms until the request has ended.
std::string Node::eval_one(const std::string& name, const std::string& prompt, uint64_t max_tokens, double started, std::string& text) {
  StreamAbort ab;
  std::mutex mu;
  std::string why;  // guarded by mu: the first reason to stop
  std::atomic<bool> over{false}, timed_out{false}, probing{false};
  const double deadline = mono_seconds() + eval_task_timeout_s;
  const double every = probe_every_s((double)cfg.self_training.preempt_s);
  auto set = [&](const std::string& w) {
    std::lock_guard<std::mutex> g(mu);
    if (why.empty() && !over) why = w;
  };
  std::thread watcher([&] {
    double last_full = mono_seconds();
    bool stopping = false;
    std::thread prober;
    while (!over) {
      std::this_thread::sleep_for(std::chrono::milliseconds(EVAL_PREEMPT_POLL_MS));
      if (over) break;
      if (stopping) {
        ab.abort();  // again: covers an abort that landed before the request was in flight
        continue;
      }
      double now = mono_seconds();
      if (now >= deadline) {
        timed_out = true;
        stopping = true;
        ab.abort();
        continue;
      }
      std::string w = eval_stop_now(false, started);
      if (!w.empty()) {
        set(w);
        stopping = true;
        ab.abort();
        continue;
      }
      if (now - last_full >= every && !probing.exchange(true)) {
        last_full = now;
        if (prober.joinable()) prober.join();  // finished: probing was false
        prober = std::thread([&] {
          std::string w2 = eval_stop_now(true, started);
          if (!w2.empty()) {
            set(w2);
            ab.abort();
          }
          probing = false;
        });
      }
      // A reason found by the prober is acted on here too, so the abort is repeated until the request ends.
      std::lock_guard<std::mutex> g(mu);
      if (!why.empty()) stopping = true;
    }
    if (prober.joinable()) prober.join();
  });
  bool failed = false;
  try {
    ollama->generate(name, prompt, max_tokens, [&](const json& v) {
      if (!v.is_object()) { failed = true; return false; }  // a line that is not an object is a backend fault
      auto r = v.find("response");
      if (r != v.end() && r->is_string()) text += r->get<std::string>();
      // SECURITY: stop reading once far more than the returned 400 bytes arrived (a backend ignoring num_predict);
      // ending the stream closes the connection, which ends the generation.
      auto d = v.find("done");
      if ((d != v.end() && d->is_boolean() && d->get<bool>()) || text.size() >= 8 * EVAL_MAX_ANSWER_BYTES) return false;
      return true;
    }, &ab);
  } catch (...) {
    failed = true;  // which error is not interesting to the gateway; `why` holds the cause we made
  }
  {
    std::lock_guard<std::mutex> g(mu);
    over = true;
  }
  watcher.join();
  if (!why.empty()) return why;
  if (failed || timed_out) return "failed";
  text = cap_answer(text);
  return "";
}
}  // namespace p2p
