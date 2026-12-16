// Node orchestrator: registration, heartbeat/command loop, model manager, policy enforcement, loopback status server.
//
// Lifecycle (NODE-SPEC section 11, src/lifecycle.cpp): jittered reconnect backoff, bounded retries for terminal events
// and command results, and a bounded graceful shutdown that ends every running job with "unavailable" so the gateway
// can fail over at once instead of waiting for the heartbeat timeout.
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <httplib.h>
#include "p2p.hpp"

namespace p2p {
namespace {
constexpr double GB = (double)(1ull << 30);
int64_t now_unix() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
std::string op_name(const std::string& t) {
  if (t == "load_model") return "LOAD_MODEL";
  if (t == "unload_model") return "UNLOAD_MODEL";
  if (t == "run_inference") return "RUN_INFERENCE";
  if (t == "embed") return "RUN_INFERENCE";  // NODE-SPEC 3.2: an embed is authorized exactly like a chat
  if (t == "model_info") return "RUN_INFERENCE";  // NODE-SPEC 3.2 "Model metadata": the same policy as a chat
  if (t == "cancel_job") return "CANCEL_JOB";
  if (t == "health_check") return "HEALTH_CHECK";
  return "";
}
std::vector<uint8_t> must_hex(const std::string& s) {
  std::vector<uint8_t> v;
  if (!hex_decode(s, v)) throw std::runtime_error("bad hex");
  return v;
}
bool contains(const std::vector<std::string>& v, const std::string& s) { return std::find(v.begin(), v.end(), s) != v.end(); }
}  // namespace

struct Node::StatusSrv {
  httplib::Server srv;
  std::thread th;
};
// State shared with the sandbox forwarding threads (see p2p.hpp). `busy` is the one-job-at-a-time flag (CWE-770).
struct Node::SandboxShared {
  std::mutex mu;
  Node* node = nullptr;
  bool alive = true;  // guarded by mu; false once ~Node runs
  std::atomic<bool> busy{false};
};

Node::Node(const Config& c)
    : cfg(c), ident(new Identity(Identity::load_or_create(c.identity_key_file))), ollama(std::make_shared<Ollama>(c.ollama_url, c.ollama_allow_remote)),
      gw_(new HttpClient(c.gateway_url, 30, c.tls)), verifier_(c.gateway_id, must_hex(c.gateway_public_key_hex)) {
  enroll_ = read_enroll_token(cfg.enroll_token_file);  // fail closed on a bad token file
  platform_ = read_platform(cfg.platform_file);        // fail closed on a bad platform file
  hw = detect_hardware(cfg);
  if (cfg.allow_pull && quota_bytes(cfg.max_model_disk_gb) == 0)
    log_printf("warning: allow_pull is on but max_model_disk_gb is 0: every model pull is refused until a quota is set\n");
  exec = std::make_shared<Executor>(cfg, ollama, [this](const std::string& job, const json& ev) { post_event(job, ev); });
  if (!cfg.sandbox_socket.empty()) sandbox_ = std::make_shared<SandboxClient>(cfg.sandbox_socket);
  sbx_ = std::make_shared<SandboxShared>();
  sbx_->node = this;
}
Node::~Node() {
  stop_ = true;
  // The model worker sees stop_ within 100 ms; a running pull stops at its next progress line.
  model_cv_.notify_all();
  if (model_thread_.joinable()) model_thread_.join();
  // A forwarded job can run for an hour: it is not joined. Once `alive` is false it no longer touches this Node (a
  // result being posted right now finishes first, under the lock); the runner ends the job by its own wall_s.
  { std::lock_guard<std::mutex> g(sbx_->mu); sbx_->alive = false; }
  { std::lock_guard<std::mutex> g(sandbox_jobs_mu_); for (auto& h : sandbox_jobs_) if (h.joinable()) h.detach(); sandbox_jobs_.clear(); }
  stop_status();  // idempotent: drain() may have stopped it already
  wait_jobs();
}

void Node::stop_status() {
  if (!status_) return;
  status_->srv.stop();
  if (status_->th.joinable()) status_->th.join();
  status_.reset();
}

json Node::authed(const std::string& path, const json& body) {
  std::string t;
  { std::lock_guard<std::mutex> g(token_mu_); t = token_; }
  try {
    return gw_->call("POST", path, &body, t);
  } catch (const HttpErr& e) {
    if (e.status == 401) registered_ = false;
    throw;
  }
}
void Node::post_event(const std::string& job, const json& ev) {
  json body = {{"job_id", job}, {"event", ev}};
  // NODE-SPEC 12: one line per terminal event, ids and the outcome only (src/joblog.cpp).
  // PRC-H-02: under --log-json the ended line is a JSON object echoing the accepted ids plus the terminal timing
  // numbers and the elapsed duration.
  if (is_terminal(ev)) {
    Note n;
    long long dur = 0;
    {
      std::lock_guard<std::mutex> g(jobs_ctx_mu_);
      auto it = jobs_ctx_.find(job);
      if (it != jobs_ctx_.end()) {
        n = it->second;
        jobs_ctx_.erase(it);  // one record per job
      }
    }
    if (n.start_ms > 0) {
      long long now_epoch = (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
      dur = now_epoch - n.start_ms;
      if (dur < 0) dur = 0;
    }
    if (joblog_json_enabled())
      log_line(job_ended_json(job, ev, n, dur));
    else
      log_printf("%s\n", job_ended_line(job, ev).c_str());
  }
  auto send = [&] { authed("/v1/node/events", body); };
  try {
    // NODE-SPEC 11: a terminal event is retried (bounded, never during shutdown), because a lost "completed" would
    // leave the user waiting for the job timeout. Progress events stay best effort.
    if (is_terminal(ev)) send_with_retry(send, [this] { return stop_.load(); });
    else send();
  } catch (...) {}  // best effort; the job's end is also visible in the heartbeat's active_jobs
}
// The loaded models of the local Ollama that this node serves (allowed_names), for every caller.
// SECURITY: on a shared Ollama (the host Ollama behind ollama-guard) the owner's own models are neither advertised to
// the gateway (CWE-200) nor counted, unloaded or treated as "something is loaded" by auto_load and the limits
// (NIST AC-3), as in the Go node (NODE-SPEC section 10).
std::vector<Running> Node::loaded() {
  std::vector<Running> l;
  try { l = ollama->ps(); } catch (...) { return {}; }
  auto names = allowed_names();
  l.erase(std::remove_if(l.begin(), l.end(), [&](const Running& m) { return std::find(names.begin(), names.end(), m.name) == names.end(); }), l.end());
  return l;
}
json Node::loaded_wire(const std::vector<Running>& l) {
  json a = json::array();
  for (auto& m : l) a.push_back({{"digest", m.digest}, {"name", m.name}, {"vram_bytes", m.vram_bytes}});
  return a;
}
std::vector<std::string> Node::recommended() { return select_models(hw, DEFAULT_CATALOG, cfg.max_loaded_models); }

void Node::register_node() {
  auto cn = random_bytes(32);
  json hb = {{"protocol_version", 1}, {"protocol_min", 1}, {"protocol_max", 1}, {"client_nonce_hex", hex_encode(cn)},
             {"identity", {{"peer_id", ident->peer_id}, {"public_key_hex", hex_encode(ident->pub)}, {"key_algorithm", "ed25519"}}}};
  json hello = gw_->call("POST", "/v1/node/hello", &hb, enroll_);
  if (st(hello, "gateway_id") != cfg.gateway_id) throw std::runtime_error("gateway identity mismatch");  // SECURITY: CWE-345
  // PRC-F-32: the node announced protocol_min..protocol_max (1..1 above, NODE-SPEC 1.1); the gateway picks the
  // version. SECURITY: a node refuses an answer outside its own range (no downgrade or invented version, CWE-757).
  // A gateway that predates negotiation sends no protocol_version, which is v1 and accepted.
  if (hello.contains("protocol_version")) {
    const auto& pv = hello["protocol_version"];
    if (!pv.is_number_integer() || pv.get<int64_t>() < 1 || pv.get<int64_t>() > 1)
      throw std::runtime_error("gateway chose a protocol version this node does not speak");
  }
  std::vector<uint8_t> sn;
  if (!hex_decode(st(hello, "server_nonce_hex"), sn)) throw std::runtime_error("bad server nonce");
  auto sig = ident->sign(auth_bytes(cn, sn, cfg.gateway_id));
  json ab = {{"peer_id", ident->peer_id}, {"signature_hex", hex_encode(sig)}};
  json auth = gw_->call("POST", "/v1/node/auth", &ab);
  { std::lock_guard<std::mutex> g(token_mu_); token_ = st(auth, "session_token"); }
  authed("/v1/node/capabilities", capabilities());
  registered_ = true;
}

json Node::capabilities() {
  std::vector<std::string> model_names;
  // SECURITY: only installed models this node serves are listed (CWE-200; see loaded()).
  auto allowed = allowed_names();
  try {
    for (const auto& t : ollama->tags())
      if (std::find(allowed.begin(), allowed.end(), t.name) != allowed.end()) model_names.push_back(t.name);
  } catch (...) {}
  json devices = json::array();
  for (size_t i = 0; i < hw.gpus.size(); i++) {
    auto& g = hw.gpus[i];
    double fr = g.free_gb > 0 ? g.free_gb : g.vram_gb;
    devices.push_back({{"index", i}, {"vendor", g.vendor}, {"model", g.model}, {"vram_total_bytes", (int64_t)(g.vram_gb * GB)},
                       {"vram_free_bytes", (int64_t)(fr * GB)}, {"backend", g.backend.empty() ? default_backend(g.vendor) : g.backend}, {"driver", g.driver}});
  }
  if (devices.empty()) devices.push_back({{"index", 0}, {"vendor", ""}, {"model", "cpu"}, {"vram_total_bytes", 0}, {"vram_free_bytes", 0}, {"backend", "cpu"}, {"driver", ""}});
  json caps = {{"peer_id", ident->peer_id}, {"node_name", cfg.node_name}, {"cpu_cores", hw.cpu_cores}, {"system_ram_bytes", (int64_t)(hw.ram_gb * GB)},
          {"devices", devices}, {"max_loaded_models", std::min(cfg.max_loaded_models, HARD_MAX_MODELS)}, {"serve_public_network", cfg.serve_public_network}, {"serve_master", cfg.serve_master}, {"loaded", loaded_wire(loaded())},
          {"mode", cfg.mode}, {"recommended_models", recommended()}, {"models", model_names}, {"compression", json::array({"gzip"})}, {"version", VERSION},
          // NODE-SPEC 7: the node's own job limits, so a gateway sends no more work than it would accept.
          {"limits", {{"max_concurrent_jobs", cfg.max_concurrent_jobs}, {"rate_limit_per_min", cfg.rate_limit_per_min}}}};
  if (!platform_.is_null()) caps["platform"] = platform_;  // routing hint; the gateway validates it
  // NODE-SPEC 3.2: this node answers `embed` and `model_info`; a gateway sends them only to nodes listing the feature.
  caps["features"] = json::array({EMBED_FEATURE, MODEL_INFO_FEATURE});
  // SECURITY: engine lanes (NR-9, NODE-SPEC 3.2 `engines`): this node serves inference only through Ollama, so it
  // advertises exactly that lane and never a NEXUS lane it cannot serve (honest adverts, CWE-345). The gateway uses
  // the list only to order or narrow nodes that passed its own filters (NIST AC-6).
  caps["engines"] = json::array({json{{"kind", "ollama"}}});
  // The gateway sends idle work only to a node that reports enabled: true and lists the kind (ADR-023).
  caps["self_training"] = self_training_caps(cfg.self_training);
  json sb = sandbox_ ? sandbox_->info() : json();
  sandbox_up_ = sb.is_object();
  if (sb.is_object()) {
    // The runner's own limits and platform record: the gateway routes run_job by these. This node supports inputs by
    // reference (fetch_run_inputs) but not workspace snapshots, so the gateway sends no workspace. The gateway also
    // needs the runner's own `features` to list inputs_v1 before it sends inputs.
    sb["node_features"] = json::array({RUN_INPUTS_FEATURE});
    caps["sandbox"] = sb;
  }
  return caps;
}

void Node::refresh_sandbox() {
  if (!sandbox_) return;
  auto now = std::chrono::steady_clock::now();
  if (sandbox_checked_ && now - sandbox_check_ < std::chrono::seconds(30)) return;
  sandbox_checked_ = true;
  sandbox_check_ = now;
  if (sandbox_->info().is_object() != sandbox_up_.load()) {
    try { authed("/v1/node/capabilities", capabilities()); } catch (...) { log_printf("capabilities refresh failed\n"); }  // retried at the next check
  }
}

// Applies the node's own policy to a verified run_job, then forwards the original envelope to the runner on a
// background thread; the runner's evidence becomes the command result.
// Security: deny by default without a runner, mode and origin rules as for run_inference (run_job_refusal; NIST CM-7,
// AC-3); one job at a time (CWE-770); no job starts once shutdown has begun (NODE-SPEC 11). The envelope is passed
// unchanged so the runner verifies the signature itself (CWE-345). Inputs by reference are checked before anything is
// downloaded and by size and SHA-256 after (parse_run_inputs / fetch_run_inputs; CWE-20, CWE-345).
void Node::handle_run_job(const json& env, const std::string& cid, const json& body) {
  auto refusal = run_job_refusal(cfg.sandbox_socket, cfg.mode, body);
  if (!refusal.first.empty()) return result(cid, false, refusal.first, refusal.second);
  std::vector<RunInput> inputs;
  std::string grant;
  try {
    std::tie(inputs, grant) = parse_run_inputs(body);
  } catch (const SandboxError& e) {
    return result(cid, false, e.code, e.what());
  }
  if (!sandbox_) return result(cid, false, "permission_denied", "sandbox_disabled");
  if (stop_) return result(cid, false, "unavailable", "shutting down");
  bool expected = false;
  // SECURITY: single-flight flag; a second job while one runs is refused, not queued (CWE-770).
  if (!sbx_->busy.compare_exchange_strong(expected, true)) return result(cid, false, "resource_exhausted", "sandbox busy");
  auto sh = sbx_;
  auto sb = sandbox_;
  double timeout = wall_timeout_s(body);
  // The download thread may outlive this Node (see ~Node), so it gets its own gateway client (same URL, TLS and pin)
  // and a copy of the session token, and reaches the Node only under sh->mu while sh->alive.
  std::shared_ptr<HttpClient> dl;
  std::string token;
  if (!inputs.empty()) {
    try {
      dl = std::make_shared<HttpClient>(cfg.gateway_url, 30, cfg.tls);
    } catch (...) {
      sbx_->busy = false;
      return result(cid, false, "unavailable", "run inputs could not be downloaded");
    }
    std::lock_guard<std::mutex> g(token_mu_);
    token = token_;
  }
  double max_wait = input_retry_wait_s;
  std::lock_guard<std::mutex> g(sandbox_jobs_mu_);
  sandbox_jobs_.emplace_back([sh, sb, env, cid, timeout, inputs, grant, dl, token, max_wait] {
    bool ok = false;
    std::string code, msg;
    json out;
    try {
      std::vector<std::string> data;
      if (!inputs.empty()) {
        auto stopped = [sh] {
          std::lock_guard<std::mutex> lk(sh->mu);
          return !sh->alive || sh->node->stop_.load();
        };
        // SECURITY: the inputs come only from this node's own gateway, with the session token and the job's grant,
        // both in headers (never in a URL or a log).
        data = fetch_run_inputs(inputs, stopped, max_wait, [&](const std::string& path, size_t limit, double t) {
          auto d = dl->download(path, {{"Authorization", "Bearer " + token}, {"X-P2P-Grant", grant}}, limit, t);
          if (d.status == 401) {
            std::lock_guard<std::mutex> lk(sh->mu);
            if (sh->alive) sh->node->registered_ = false;  // registers again at the next cycle
          }
          return d;
        });
      }
      out = sb->run(env, timeout, data);
      ok = true;
    } catch (const SandboxError& e) {
      code = e.code;
      msg = e.what();
    } catch (...) {
      code = "internal";
      msg = "sandbox call failed";
    }
    {
      std::lock_guard<std::mutex> lk(sh->mu);
      if (sh->alive) {
        if (ok) sh->node->result(cid, true, "", "", "result", out);
        else sh->node->result(cid, false, code, msg);
      }
    }
    sh->busy = false;
  });
}

// Forwards a verified cancel_run to the runner on a background thread; reports {"cancelled": bool}. Accepted in every
// mode: stopping a job never starts work. Security: the runner decides which job stops from the signed envelope
// (CWE-345); deny by default without a runner (NIST CM-7).
void Node::handle_cancel_run(const json& env, const std::string& cid) {
  if (!sandbox_) return result(cid, false, "permission_denied", "sandbox_disabled");
  auto sh = sbx_;
  auto sb = sandbox_;
  std::lock_guard<std::mutex> g(sandbox_jobs_mu_);
  sandbox_jobs_.emplace_back([sh, sb, env, cid] {
    bool ok = false, cancelled = false;
    std::string code, msg;
    try {
      cancelled = sb->cancel(env);
      ok = true;
    } catch (const SandboxError& e) {
      code = e.code;
      msg = e.what();
    } catch (...) {
      code = "internal";
      msg = "sandbox call failed";
    }
    std::lock_guard<std::mutex> lk(sh->mu);
    if (!sh->alive) return;
    if (ok) sh->node->result(cid, true, "", "", "result", json{{"cancelled", cancelled}});
    else sh->node->result(cid, false, code, msg);
  });
}

bool Node::sandbox_busy() { return sbx_->busy.load(); }

void Node::wait_sandbox() {
  std::vector<std::thread> hs;
  { std::lock_guard<std::mutex> g(sandbox_jobs_mu_); hs.swap(sandbox_jobs_); }
  for (auto& h : hs) if (h.joinable()) h.join();
}

void Node::live_gpu(double& util, double& temp, double& free_gb, std::vector<Gpu>* live) {
  util = temp = free_gb = 0;
  if (hw.gpus.empty()) return;
  auto gpus = query_gpus();
  for (auto& g : gpus) { util = std::max(util, g.util_pct); temp = std::max(temp, g.temp_c); free_gb += g.free_gb; }
  if (live) *live = std::move(gpus);
}

// The model names this node serves: allowed_models, or the default catalog when that list is empty (as the policy).
std::vector<std::string> Node::allowed_names() {
  if (!cfg.allowed_models.empty()) return cfg.allowed_models;
  std::vector<std::string> o;
  for (auto& m : DEFAULT_CATALOG) o.push_back(m.name);
  return o;
}

void Node::result(const std::string& id, bool ok, const std::string& code, const std::string& msg, const char* extra_key, const json& extra) {
  json b = {{"command_id", id}, {"ok", ok}};
  if (extra_key) b[extra_key] = extra;
  if (!ok) b["error"] = {{"code", code}, {"message", msg}};
  // NODE-SPEC 9.1: the local activity list records the outcome (metadata only, never the message text).
  act.end(id, ok, code);
  // NODE-SPEC 11: command results are retried like terminal events (bounded, never during shutdown).
  try { send_with_retry([&] { authed("/v1/node/command_result", b); }, [this] { return stop_.load(); }); } catch (...) {}
}

// Model commands waiting behind the running one (NODE-SPEC 3.2 "Model commands"): room for an unload-then-load pair
// per model slot. SECURITY: bounds the queue (CWE-770).
static const size_t MAX_MODEL_QUEUE = 8;
// pull()'s verdict when shutdown began during the download (not a quota verdict).
static const char* const PULL_STOPPED = "shutting_down";

// Queues a verified load_model/unload_model for the model worker, starting its thread on first use.
// SECURITY: refuses with resource_exhausted / "model queue full" past MAX_MODEL_QUEUE waiting commands (CWE-770,
// CWE-400) and with unavailable once shutdown began (NODE-SPEC 11). The command's own policy check runs in
// handle_command when its turn comes, so it sees what the commands ahead of it loaded or unloaded.
void Node::enqueue_model(const json& cmd) {
  std::string cid = st(cmd, "command_id");
  bool full = false;
  {
    std::unique_lock<std::mutex> g(model_q_mu_);
    if (!stop_ && model_q_.size() < MAX_MODEL_QUEUE) {
      model_q_.push_back(cmd);
      model_busy_ = true;
      if (!model_thread_.joinable()) model_thread_ = std::thread([this] { serve_model_commands(); });
      g.unlock();
      model_cv_.notify_one();
      return;
    }
    full = !stop_;
  }
  if (full) return result(cid, false, "resource_exhausted", "model queue full");
  result(cid, false, "unavailable", "shutting down");
}

// The model worker: runs queued model commands one at a time, in order, until shutdown with an empty queue.
void Node::serve_model_commands() {
  for (;;) {
    json cmd;
    {
      std::unique_lock<std::mutex> g(model_q_mu_);
      while (model_q_.empty()) {
        model_busy_ = false;
        if (stop_) return;
        // A timed wait, so the stop flag (a lock-free store, safe from a signal handler) is seen within 100 ms.
        model_cv_.wait_for(g, std::chrono::milliseconds(100));
      }
      cmd = std::move(model_q_.front());
      model_q_.pop_front();
    }
    try {
      // NODE-SPEC 11: once shutdown has begun no model change starts.
      if (stop_) result(st(cmd, "command_id"), false, "unavailable", "shutting down");
      else handle_command(cmd);
    } catch (...) {
      log_printf("model command failed\n");  // never stop the worker with work queued
    }
  }
}

bool Node::wait_model_idle(double s) {
  auto end = std::chrono::steady_clock::now() + std::chrono::duration<double>(s);
  while (model_busy_) {
    if (std::chrono::steady_clock::now() >= end) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return true;
}

void Node::handle_envelope(const json& env) {
  std::string id = st(env, "command_id");
  json cmd;
  std::string code = verifier_.verify(env, now_unix(), cmd);
  if (code.empty()) {
    // SECURITY: a node that did not opt in never runs public-network work (serve_public_network, default false).
    // One gate for every command type, before any handler; the gateway filters too, this is the node's own
    // enforcement (CWE-636, NIST AC-6). Health checks and cancels carry no user data; cancel_run only stops a job.
    std::string typ = st(cmd, "type");
    json body = cmd.contains(typ) && cmd[typ].is_object() ? cmd[typ] : json::object();
    // NODE-SPEC 9.1: record the verified command before any gate, so refusals show in the activity list too.
    // SECURITY: Activity keeps an allow-listed set of metadata fields only, cleaned and cut (CWE-532, CWE-117).
    act.begin(st(cmd, "command_id"), typ, body);
    // ADR-032: the same gate for the master gateway's origin "master" and serve_master (opt-out).
    const std::string origin = st(body, "origin");
    const bool refused = (origin == "public_network" && !cfg.serve_public_network) || (origin == "master" && !cfg.serve_master);
    if (refused && typ != "health_check" && typ != "cancel_job" && typ != "cancel_run") {
      if (typ == "run_inference") {
        exec->count("jobs_rejected");
        post_event(st(body, "job_id"), {{"type", "error"}, {"error", {{"code", "permission_denied"}, {"message", "origin_denied"}}}});
      }
      return result(st(cmd, "command_id"), false, "permission_denied", "origin_denied");
    }
    // SECURITY: idle work (eval_job, train_job) runs only when the operator enabled self_training and listed the kind.
    // Checked before any handler, after the public-network gate, on the same type string the dispatch uses, so a
    // gateway that ignores the capabilities report cannot bypass the opt-in (CWE-636, NIST AC-6; NODE-SPEC 3.2).
    if (!idle_work_allowed(cfg.self_training, typ)) return result(st(cmd, "command_id"), false, "permission_denied", "self_training_disabled");
    if (typ == "eval_job") return handle_eval(st(cmd, "command_id"), body);
    // Forwarded with the original signed envelope, so the runner can verify it itself.
    if (typ == "run_job") return handle_run_job(env, st(cmd, "command_id"), body);
    if (typ == "cancel_run") return handle_cancel_run(env, st(cmd, "command_id"));
    // A pull or a large load can take minutes: run it on the model worker so heartbeats go on.
    if (model_worker_on_ && (typ == "load_model" || typ == "unload_model")) return enqueue_model(cmd);
    return handle_command(cmd);
  }
  std::string wire = code == "untrusted_gateway" ? "permission_denied" : code == "expired" ? "expired" : code == "replay" ? "replay" : "unauthenticated";
  // SECURITY: an unverified envelope's type and ids are untrusted, so the list records only "unverified" and the
  // wire code (NODE-SPEC 9.1; CWE-345). It is never begun, so no pending slot is taken by forged commands.
  act.refused("unverified", wire);
  result(id, false, wire, code);
}

void Node::handle_command(const json& cmd) {
  std::string cid = st(cmd, "command_id"), typ = st(cmd, "type");
  json body = cmd.contains(typ) && cmd[typ].is_object() ? cmd[typ] : json::object();
  std::string op = op_name(typ);
  std::string digest = typ == "load_model" ? st(body.contains("model") ? body["model"] : json::object(), "digest")
                       : typ == "unload_model" ? st(body, "digest") : st(body, "model_digest");
  json model = body.contains("model") && body["model"].is_object() ? body["model"] : json::object();

  std::vector<std::string> names = allowed_names();
  std::vector<Tag> tags;
  try { tags = ollama->tags(); } catch (...) {}
  Policy pol;
  pol.enabled = true;
  pol.mode = cfg.mode;
  pol.trusted_gateways = {cfg.gateway_id};
  if (typ == "load_model" && cfg.allow_pull && !digest.empty() && contains(names, st(model, "name"))) pol.allowed_digests.push_back(digest);
  for (auto& t : tags)
    if (contains(names, t.name)) pol.allowed_digests.push_back(t.digest);
  pol.max_loaded_models = cfg.max_loaded_models;
  pol.max_context_tokens = cfg.max_context_tokens;
  pol.max_gpu_util_pct = cfg.max_gpu_util_pct;
  pol.max_cpu_util_pct = cfg.max_cpu_util_pct;
  pol.max_temp_c = cfg.max_temp_c;
  pol.max_ram_util_pct = cfg.max_ram_util_pct;

  auto ld = loaded();
  double u, t, fg;
  std::vector<Gpu> live;
  live_gpu(u, t, fg, &live);
  PRequest rq;
  rq.gateway_id = cfg.gateway_id; rq.op = op; rq.model_digest = digest; rq.origin = st(body, "origin");
  if (body.contains("options") && body["options"].is_object()) rq.context_tokens = num(body["options"], "context_tokens");
  if (typ == "load_model")
    for (auto& tg : tags)
      if (tg.digest == digest) { rq.model_size_bytes = tg.size; break; }
  PState ps;
  for (auto& m : ld) ps.loaded.push_back(m.digest);
  ps.gpu_util_pct = u; ps.cpu_util_pct = cpu_util_pct(); ps.temp_c = t;
  // SECURITY: resource readings and the model size are the node's own, never the gateway's (NODE-SPEC section 4).
  auto ram = ram_status((int64_t)(hw.ram_gb * GB));
  ps.ram_util_pct = ram.first;
  ps.mem_free_bytes = mem_free_bytes(ram.second, (int64_t)(hw.ram_gb * GB), live);
  std::string verdict = authorize(pol, rq, ps);
  // The backend is unreachable (src/breaker.cpp), so no model looks loaded: say why at once, with a code the gateway
  // fails over on, instead of a misleading not_loaded.
  if (verdict != "ok" && typ == "run_inference" && ollama->down()) verdict = BACKEND_DOWN;
  if (verdict != "ok") {
    std::string code = (verdict == "too_many_models" || verdict == "overloaded" || verdict == "insufficient_memory") ? "resource_exhausted"
                       : (verdict == "bad_digest" || verdict == "unknown_op" || verdict == "context_too_large") ? "invalid_argument"
                       : verdict == BACKEND_DOWN ? "unavailable" : "permission_denied";
    if (typ == "run_inference") {
      exec->count("jobs_rejected");
      post_event(st(body, "job_id"), {{"type", "error"}, {"error", {{"code", code}, {"message", verdict}}}});
    }
    return result(cid, false, code, verdict);
  }
  if (typ == "health_check") return result(cid, true, "", "", "capabilities", capabilities());
  if (typ == "cancel_job") { exec->cancel(st(body, "job_id")); return result(cid, true, "", ""); }
  if (typ == "load_model") return load_model(cid, model, tags);
  if (typ == "unload_model") {
    for (auto& m : ld)
      if (m.digest == digest) {
        std::lock_guard<std::mutex> g(model_mu_);
        try { ollama->unload(m.name); } catch (...) { return result(cid, false, "internal", "command failed"); }
        break;
      }
    return result(cid, true, "", "");
  }
  if (typ == "run_inference") {
    std::string job = st(body, "job_id");
    auto it = std::find_if(ld.begin(), ld.end(), [&](const Running& m) { return m.digest == digest; });
    if (it == ld.end()) return;
    if (job.empty()) return result(cid, false, "invalid_argument", "bad job");
    // NODE-SPEC 11: once shutdown has begun no job starts, even from the last heartbeat's commands.
    std::string code = stop_ ? "unavailable" : exec->admit(job);
    if (!code.empty()) {
      post_event(job, {{"type", "error"}, {"error", {{"code", code}, {"message", "busy"}}}});
      return result(cid, false, code, "busy");
    }
    // NODE-SPEC 12: ties this job to the gateway's request id (src/joblog.cpp).
    // PRC-H-02: under --log-json the accepted line is a JSON object with the structured fields; the allow-listed
    // ids are also remembered so the ended line can echo them (CWE-400: bounded to JOB_CTX_MAX in joblog.cpp).
    Note n = joblog_parse_note(body);
    {
      std::lock_guard<std::mutex> g(jobs_ctx_mu_);
      if (jobs_ctx_.size() < 4096) jobs_ctx_[job] = n;
    }
    if (joblog_json_enabled())
      log_line(job_accepted_json(job, body, n));
    else
      log_printf("%s\n", job_accepted_line(job, body).c_str());
    post_event(job, {{"type", "queued"}});
    auto ex = exec;
    std::string name = it->name;
    std::lock_guard<std::mutex> g(jobs_mu_);
    jobs_.emplace_back([ex, job, name, body] { ex->run(job, name, body); });
    result(cid, true, "", "");
  }
  if (typ == "embed") {
    auto it = std::find_if(ld.begin(), ld.end(), [&](const Running& m) { return m.digest == digest; });
    if (it == ld.end()) return result(cid, false, "invalid_argument", "model not loaded");
    handle_embed(cid, body, it->name);
  }
  if (typ == "model_info") {
    auto it = std::find_if(ld.begin(), ld.end(), [&](const Running& m) { return m.digest == digest; });
    if (it == ld.end()) return result(cid, false, "invalid_argument", "model not loaded");
    handle_model_info(cid, body, it->name);
  }
}

// The model_info command (NODE-SPEC 3.2 "Model metadata"); the policy has already passed it as RUN_INFERENCE. Checks
// the request id, takes one of MODEL_INFO_MAX_RUNNING slots and answers on a job thread, which always frees the slot.
// SECURITY: bounded concurrency (CWE-770), allow-listed output (reduce_model_info), fixed messages (CWE-209).
void Node::handle_model_info(const std::string& cid, const json& body, const std::string& name) {
  if (!model_info_valid_id(body)) return result(cid, false, "invalid_argument", "bad request_id");
  if (stop_) return result(cid, false, "unavailable", "shutting down");
  int n = model_info_running_.load();
  do {
    if (n >= MODEL_INFO_MAX_RUNNING) return result(cid, false, "resource_exhausted", "busy");
  } while (!model_info_running_.compare_exchange_weak(n, n + 1));
  std::lock_guard<std::mutex> g(jobs_mu_);
  jobs_.emplace_back([this, cid, name] {
    json out;
    bool ok = true;
    try {
      out = reduce_model_info(ollama->show(name));
    } catch (...) {
      ok = false;  // SECURITY: the backend's error text is never passed on (CWE-209).
    }
    model_info_running_--;
    if (ok) result(cid, true, "", "", "model_info", out);
    else result(cid, false, "unavailable", "backend unavailable");
  });
}

// The embed command (NODE-SPEC 3.2); the policy has already passed it as RUN_INFERENCE. Checks the body, takes an
// executor slot (so embeds count against max_concurrent_jobs and the rate limit) and answers on a job thread, which
// always frees the slot. SECURITY: bounded input (parse_embed), a job slot (CWE-400), fixed messages (CWE-209).
void Node::handle_embed(const std::string& cid, const json& body, const std::string& name) {
  std::pair<std::string, json> pr;
  try { pr = parse_embed(body); } catch (const EmbedError& e) { return result(cid, false, e.code, e.what()); }
  std::string job = EMBED_JOB_PREFIX + pr.first;
  // NODE-SPEC 11: no new work once shutdown has begun.
  std::string code = stop_ ? "unavailable" : exec->admit(job);
  if (!code.empty()) return result(cid, false, code, "busy");
  json req = pr.second;
  std::lock_guard<std::mutex> g(jobs_mu_);
  jobs_.emplace_back([this, cid, job, name, req] {
    std::string ecode, emsg;
    json out;
    try {
      out = pack_embed(ollama->embed(name, req), req["input"].size());
    } catch (const EmbedError& e) {
      ecode = e.code; emsg = e.what();
    } catch (...) {
      // SECURITY: the backend's error text is never passed on (CWE-209).
      ecode = "unavailable"; emsg = "backend unavailable";
    }
    exec->release(job);
    if (ecode.empty()) result(cid, true, "", "", "embed", out);
    else result(cid, false, ecode, emsg);
  });
}

void Node::load_model(const std::string& cid, const json& model, const std::vector<Tag>& tags) {
  std::string digest = st(model, "digest"), name = st(model, "name");
  std::lock_guard<std::mutex> g(model_mu_);
  std::string local;
  for (auto& t : tags) if (t.digest == digest) { local = t.name; break; }
  if (local.empty()) {
    if (!cfg.allow_pull || name.empty()) return result(cid, false, "invalid_argument", "model not installed");
    // SECURITY: disk-quota-checked pull (NODE-SPEC 4.1; CWE-400, CWE-770). Returns "" when pulled and kept.
    auto tg = tags;
    std::string verdict = pull(name, tg);
    if (verdict == PULL_STOPPED) return result(cid, false, "unavailable", "shutting down");
    if (!verdict.empty()) { auto r = pull_result(verdict); return result(cid, false, r.first, r.second); }
    for (auto& t : tg) if (t.name == name && t.digest == digest) local = t.name;
    if (local.empty()) return result(cid, false, "invalid_argument", "digest mismatch");  // SECURITY: CWE-494
  }
  try { ollama->load(local); } catch (...) { return result(cid, false, "internal", "command failed"); }
  result(cid, true, "", "", "capabilities", capabilities());
}

std::string Node::pull(const std::string& name, std::vector<Tag>& tags) {
  PullQuota q(quota_bytes(cfg.max_model_disk_gb), used_bytes(tags));
  std::string verdict = q.start();
  if (!verdict.empty()) return verdict;
  try {
    ollama->pull_stream(name, [&](const json& ev) {
      // NODE-SPEC 11: shutdown stops the download at its next progress line.
      if (stop_) { verdict = PULL_STOPPED; return false; }
      verdict = q.feed(ev);
      return verdict.empty();  // false closes the stream = cancels
    });
  } catch (...) {
    if (verdict.empty()) { log_printf("model pull failed\n"); return PQ_FAILED; }
  }
  if (!verdict.empty()) return verdict;
  std::vector<Tag> after;
  try { after = ollama->tags(); } catch (...) { return PQ_FAILED; }
  verdict = q.finish(used_bytes(after));
  if (verdict == PQ_EXCEEDED) {
    try { ollama->remove(name); } catch (...) { log_printf("could not delete a pulled model that exceeds the disk quota\n"); }
  }
  tags = after;
  return verdict;
}

void Node::reconcile() {
  size_t cap = std::min(cfg.max_loaded_models, HARD_MAX_MODELS);
  auto l = loaded();
  if (l.size() <= cap) return;
  std::sort(l.begin(), l.end(), [](const Running& a, const Running& b) { return a.size > b.size; });
  // reconcile runs on the heartbeat loop: while a model command holds the lock (a pull can take minutes) skip this
  // round instead of waiting; a later cycle enforces the cap (NODE-SPEC 3.2, model commands).
  std::unique_lock<std::mutex> g(model_mu_, std::try_to_lock);
  if (!g.owns_lock()) return;
  for (size_t i = 0; i < l.size() - cap; i++) try { ollama->unload(l[i].name); } catch (...) {}
}

// Loads one installed, allowed model when Ollama reports none loaded (config auto_load).
//
// The bridge only routes to models a node reports as loaded (/api/ps). After the provider's
// Ollama restarts nothing is loaded, so without this the node stays online but unusable.
// Candidates are allowed_models in order, or the recommended models when that list is empty;
// the first one in /api/tags is loaded on a background thread (a CPU load can take minutes),
// at most one at a time. The thread is tracked in jobs_, so ~Node joins it.
//
// Security: never pulls and only loads a model the operator both allowed and installed, so a
// gateway cannot use it to make the node fetch or run anything new (NIST SP 800-53 CM-7).
// Skipped when max_loaded_models is 0 so it never fights reconcile().
void Node::auto_load() {
  if (!cfg.auto_load || std::min(cfg.max_loaded_models, HARD_MAX_MODELS) < 1) return;
  bool expected = false;
  // SECURITY: single-flight guard bounds the work a slow Ollama can cause (CWE-400).
  if (!autoload_busy_.compare_exchange_strong(expected, true)) return;
  std::string name;
  try {
    if (loaded().empty()) {
      std::vector<std::string> installed;
      for (auto& t : ollama->tags()) installed.push_back(t.name);
      auto candidates = cfg.allowed_models.empty() ? recommended() : cfg.allowed_models;
      for (auto& c : candidates)
        if (std::find(installed.begin(), installed.end(), c) != installed.end()) { name = c; break; }
    }
  } catch (...) {
    name.clear();  // Ollama unreachable: try again on a later cycle
  }
  if (name.empty()) { autoload_busy_ = false; return; }
  std::lock_guard<std::mutex> g(jobs_mu_);
  jobs_.emplace_back([this, name] {
    {
      std::lock_guard<std::mutex> lk(model_mu_);
      // The name comes from the operator's config, not the network (CWE-117).
      try { ollama->load(name); log_printf("auto-loaded %s\n", name.c_str()); }
      catch (...) { log_printf("auto-load failed: %s\n", name.c_str()); }
    }
    autoload_busy_ = false;
  });
}

// One registration-if-needed + reconcile + heartbeat + command round. With wait_ms > 0 the heartbeat carries wait_ms
// (instant pickup, NODE-SPEC 4, added to this node 2026-11-15): a gateway that supports it answers as soon as a command
// is queued, or after wait_ms, and says held: true. Housekeeping then runs at most once per heartbeat interval.
// Security: a held request ends within 100 ms of shutdown (a watcher aborts it), so a gateway cannot keep the node from
// stopping; the client's own timeout still bounds it (CWE-400). Every command is verified as before (at most 32).
std::pair<bool, size_t> Node::cycle(int wait_ms) {
  if (!registered_) register_node();
  auto now = std::chrono::steady_clock::now();
  if (wait_ms <= 0 || !housekept_ ||
      now - last_housekeeping_ >= std::chrono::duration<double>(cfg.heartbeat_interval_s)) {
    reconcile();
    auto_load();
    refresh_sandbox();
    last_housekeeping_ = now;
    housekept_ = true;
  }
  double u, t, fg;
  live_gpu(u, t, fg);
  json status = {{"cpu_util_pct", cpu_util_pct()}, {"gpu_util_pct", u}, {"temperature_c", t}, {"vram_free_bytes", (int64_t)(fg * GB)},
                 {"loaded", loaded_wire(loaded())}, {"active_jobs", exec->active_jobs()}};
  if (cfg.self_training.enabled) {
    // Idle-time self-training (ADR-023): the node, not the gateway, decides when it is idle; the gateway may send idle
    // work only after idle_ready and only of a kind the capabilities listed. A node that did not opt in sends neither.
    IdleProbe p = idle_probe();
    auto r = idle_.observe(cfg.self_training, IdleLimits::of(cfg), p);
    status["idle_ready"] = r.first;
    status["idle_blocked_by"] = r.second;
  }
  json resp;
  if (wait_ms > 0) {
    resp = held_heartbeat({{"status", status}, {"wait_ms", wait_ms}});
    if (resp.is_null()) return {false, 0};  // shutdown cut the held request short
  } else {
    resp = authed("/v1/node/heartbeat", {{"status", status}});
  }
  size_t n = 0;
  if (resp.contains("commands") && resp["commands"].is_array()) {
    for (auto& env : resp["commands"]) {
      if (n >= 32) break;
      ++n;
      handle_envelope(env);
    }
  }
  bool held = resp.contains("held") && resp["held"].is_boolean() && resp["held"].get<bool>();
  return {held, n};
}

// POSTs a heartbeat the gateway may hold; returns null when shutdown began while it was held. A 401 drops the session
// as authed() does (CWE-613).
json Node::held_heartbeat(const json& body) {
  std::string t;
  { std::lock_guard<std::mutex> g(token_mu_); t = token_; }
  StreamAbort ab;
  // The watcher aborts the request when shutdown begins (stop_ is polled every 50 ms: setting it notifies nothing)
  // and ends at once when the request ends (`done` is signalled), so a held heartbeat costs no extra wait.
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  std::thread watch([&] {
    std::unique_lock<std::mutex> lk(mu);
    while (!done) {
      if (stop_) { ab.abort(); return; }
      cv.wait_for(lk, std::chrono::milliseconds(50));
    }
  });
  auto finish = [&] {
    { std::lock_guard<std::mutex> g(mu); done = true; }
    cv.notify_all();
    watch.join();
  };
  json out;
  try {
    out = gw_->call_abortable("/v1/node/heartbeat", body, t, ab);
  } catch (const HttpErr& e) {
    finish();
    if (stop_) return json();
    if (e.status == 401) registered_ = false;
    throw;
  } catch (...) {
    finish();
    throw;
  }
  finish();
  return out;
}

bool Node::sleep_s(double s) {
  auto end = std::chrono::steady_clock::now() + std::chrono::duration<double>(s);
  while (std::chrono::steady_clock::now() < end) {
    if (stop_) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  return !stop_;
}

void Node::wait_jobs() {
  std::vector<std::thread> hs;
  { std::lock_guard<std::mutex> g(jobs_mu_); hs.swap(jobs_); }
  for (auto& h : hs) if (h.joinable()) h.join();
}

// Loops until shutdown. With once: 0 after a successful cycle, 1 otherwise.
int Node::run(bool once) {
  prime_cpu_util();  // first CPU sample now, so the first heartbeat has a Windows reading (NODE-SPEC 8.1)
  if (!cfg.status_listen.empty()) {
    try { start_status(); } catch (...) { return 1; }
  }
  double backoff = 1;
  const double interval = cfg.heartbeat_interval_s;
  const int wait = once ? 0 : wait_ms_for(interval);  // --once is one quick round: no hold
  while (!stop_) {
    auto start = std::chrono::steady_clock::now();
    std::pair<bool, size_t> r{false, 0};
    try {
      r = cycle(wait);
    } catch (...) {
      if (stop_) break;  // shutdown cut a held heartbeat short: not a failure to back off from
      if (once) return 1;
      // NODE-SPEC 11: jittered exponential backoff, 1 s doubling to 60 s.
      if (!sleep_s(jittered(backoff))) break;
      backoff = next_backoff(backoff);
      continue;
    }
    backoff = 1;
    if (once) {  // --once also waits for a forwarded run_job's result and for the model commands it received
      wait_jobs();
      wait_sandbox();
      while (model_busy_) std::this_thread::sleep_for(std::chrono::milliseconds(20));
      return 0;
    }
    if (stop_) break;
    // The gateway held the heartbeat (it did the waiting), so the next one goes out at once. A gateway that claims a
    // hold but answers early with no command is treated as not holding: the node sleeps the rest of the interval, so a
    // faulty or hostile gateway cannot make it spin (CWE-400, CWE-835).
    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    if (r.first && (r.second > 0 || elapsed >= interval / 2)) continue;
    if (!sleep_s(std::max(0.0, interval - elapsed))) break;
  }
  drained_ = drain();
  return 0;
}

// NODE-SPEC 11 shutdown steps 1-3: no further heartbeat (the loop has ended), close the status server, stop every
// job with "unavailable" and wait at most the grace period for them (and for a background auto-load) to end.
// Returns true when nothing is left running, so the job threads can be joined.
// SECURITY: a job or auto-load stuck waiting for Ollama is abandoned, never waited for past the grace period
// (CWE-400); the caller then exits without joining it.
bool Node::drain() {
  stop_status();
  exec->shutdown();
  double grace = grace_s_.load();
  auto end = std::chrono::steady_clock::now() + std::chrono::duration<double>(grace);
  bool idle = exec->wait_idle(grace);
  // A running idle eval sees the stop flag within 100 ms and ends its request itself (selftrain_eval.cpp); one stuck in
  // a slow GPU vendor tool is abandoned like a job stuck in Ollama.
  // A running pull stops at its next progress line and answers unavailable (the model worker, same bound).
  auto background = [this] { return autoload_busy_.load() || eval_busy_.load() || model_busy_.load(); };
  while (background() && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(std::chrono::milliseconds(20));
  idle = idle && !background();
  if (idle) wait_jobs();
  else log_printf("shutdown: %lu job(s), a model load or an idle eval still waiting, abandoning them\n", (unsigned long)exec->active_jobs());
  log_printf("stopped\n");
  return idle;
}

// Node status for the loopback status server (same keys as the other four nodes). hardware.gpus lists each GPU's
// vendor, model, VRAM and backend; nothing secret is included.
json Node::status() {
  json l = json::array();
  for (auto& m : loaded()) l.push_back(m.name);
  json gpus = json::array();
  for (auto& g : hw.gpus) gpus.push_back({{"vendor", g.vendor}, {"model", g.model}, {"vram_gb", g.vram_gb}, {"backend", g.backend}});
  return {{"peer_id", ident->peer_id}, {"mode", cfg.mode}, {"registered", registered_.load()}, {"version", VERSION},
          {"hardware", {{"cpu_cores", hw.cpu_cores}, {"ram_gb", hw.ram_gb}, {"gpus", gpus}}}, {"loaded", l},
          {"counters", exec->counters()}, {"active_jobs", exec->active_jobs()},
          // Operator view of the idle detector (loopback only): why the node is or is not idle right now.
          {"self_training", self_training_status()}};
}

// Loopback-only status endpoint (GET /healthz, GET /status). SECURITY: CWE-668.
void Node::start_status() {
  size_t i = cfg.status_listen.rfind(':');
  if (i == std::string::npos) throw std::runtime_error("bad status_listen");
  std::string host = cfg.status_listen.substr(0, i);
  int port = std::stoi(cfg.status_listen.substr(i + 1));
  if (host != "127.0.0.1" && host != "localhost" && host != "::1" && host != "[::1]") throw std::runtime_error("status_listen must be loopback");
  status_.reset(new StatusSrv);
  status_->srv.Get("/healthz", [](const httplib::Request&, httplib::Response& r) { r.set_content("{\"ok\":true}", "application/json"); });
  status_->srv.Get("/status", [this](const httplib::Request&, httplib::Response& r) { r.set_content(dumps(status()), "application/json"); });
  // NODE-SPEC 9.1: recent commands, newest first. The raw query string is parsed by activity_parse_limit (the same
  // rules as the other nodes and spec/vectors.json "activity.limit"), not by httplib's params, so all nodes agree.
  // SECURITY: loopback only (checked above), read-only, bounded to ACTIVITY_CAP entries (CWE-400).
  status_->srv.Get("/activity", [this](const httplib::Request& req, httplib::Response& r) {
    std::string target = req.target;
    size_t q = target.find('?');
    std::string query = q == std::string::npos ? "" : target.substr(q + 1);
    uint64_t total = 0;
    json data = act.list(activity_parse_limit(query), total);
    r.set_content(dumps(json{{"object", "list"}, {"data", data}, {"total", total}}), "application/json");
  });
  // SECURITY: the status server is read-only; other methods answer 405 rather than 404 (NODE-SPEC 9.1).
  auto not_allowed = [](const httplib::Request&, httplib::Response& r) {
    r.status = 405;
    r.set_header("Allow", "GET");
  };
  for (const char* path : {"/healthz", "/status", "/activity"}) {
    status_->srv.Post(path, not_allowed);
    status_->srv.Put(path, not_allowed);
    status_->srv.Patch(path, not_allowed);
    status_->srv.Delete(path, not_allowed);
  }
  if (!status_->srv.bind_to_port(host, port)) throw std::runtime_error("cannot bind status port");
  status_->th = std::thread([this] { status_->srv.listen_after_bind(); });
}
}  // namespace p2p
