// Integration tests: node under test talks over loopback HTTP to a mock gateway and a mock Ollama.
#include <httplib.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <cstdlib>
#include <cstring>
#include <tuple>
#include <filesystem>
#include <sstream>
#include <thread>
#include "../src/p2p.hpp"
#include "test.hpp"

using namespace p2p;

namespace {
const std::string D1(64, 'a'), D2(64, 'b'), D3(64, 'c');

int64_t unix_now() { return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

// Runs an httplib server on an ephemeral loopback port.
struct Srv {
  httplib::Server s;
  std::thread th;
  int port = 0;
  void start() {
    port = s.bind_to_any_port("127.0.0.1");
    th = std::thread([this] { s.listen_after_bind(); });
    s.wait_until_ready();
  }
  ~Srv() { s.stop(); if (th.joinable()) th.join(); }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port); }
};

struct MockOllama : Srv {
  std::mutex mu;
  std::vector<Running> loaded;
  std::vector<Tag> tags{{"llama3.2:1b", D1}, {"llama3.2:3b", D2}, {"qwen2.5:7b", D3}};
  std::vector<json> chats, gens;  // gens: /api/generate bodies with a prompt (inference requests)
  // Lifecycle knobs (NODE-SPEC 11): chunk_delay_ms streams one line at a time with a pause between lines; hang_ms
  // waits before the first line (a job stuck inside Ollama).
  std::atomic<int> chunk_delay_ms{0}, hang_ms{0};
  // Streamed /api/pull (NODE-SPEC 4.1): pull_events are sent one line at a time; the model pull_name is installed
  // (size pull_size) when the "success" line goes out. pull_silence_ms pauses before "success" (a checksum phase).
  std::vector<json> pull_events;
  std::string pull_name = "llama3.1:8b", pull_digest = std::string(64, 'e');
  int64_t pull_size = 1000;
  std::atomic<int> pull_silence_ms{0}, pulls{0}, deletes{0};
  // Added to the final /api/generate chunk (Ollama's backend timings; NODE-SPEC 3.3 tests). Guarded by mu.
  json timings = json::object();
  // Idle-eval knobs: gen_status answers every /api/generate with a prompt with this HTTP status (0 = normal); endless
  // streams response lines until the node hangs up (a backend that ignores num_predict), counting the bytes it sent.
  std::atomic<int> gen_status{0};
  std::atomic<bool> endless{false}, endless_ended{false};
  std::atomic<size_t> endless_sent{0};
  // /api/embed (NODE-SPEC 3.2 embed tests): by default vector i is [len(input_i), 0.5, -1] padded to `dimensions` and
  // prompt_eval_count is the number of inputs; embed_reply (when not null) replaces the answer, a non-zero
  // embed_status fails with that status and a body the node must not echo. Guarded by mu, like embeds.
  json embed_reply;
  int embed_status = 0;
  std::vector<json> embeds;
  // /api/show (NODE-SPEC 3.2 model_info tests): a llama-like record with parts the node must drop (modelfile,
  // template, licence, tokenizer data, a path); a non-zero show_status fails with that status. Guarded by mu.
  int show_status = 0;
  std::vector<json> shows;
  MockOllama() {
    s.Post("/api/show", [this](const httplib::Request& q, httplib::Response& r) {
      json b = json::parse(q.body);
      std::lock_guard<std::mutex> g(mu);
      shows.push_back(b);
      if (show_status) { r.status = show_status; r.set_content(R"({"error":"backend failure"})", "application/json"); return; }
      json a = {{"modelfile", "FROM /home/user/.ollama/blobs/x"}, {"template", "{{ .Prompt }}"}, {"parameters", "stop x"},
                {"license", "text"},
                {"details", {{"format", "gguf"}, {"family", "llama"}, {"families", {"llama"}}, {"parameter_size", "1.2B"},
                             {"quantization_level", "Q8_0"}, {"parent_model", "/tmp/x"}}},
                {"model_info", {{"general.architecture", "llama"}, {"general.parameter_count", 1235814432},
                                {"llama.context_length", 131072}, {"llama.embedding_length", 2048},
                                {"tokenizer.ggml.tokens", {"a", "b"}}, {"general.basename", "<b>x</b>"}}},
                {"capabilities", {"completion", "tools", "admin"}}};
      r.set_content(a.dump(), "application/json");
    });
    s.Post("/api/embed", [this](const httplib::Request& q, httplib::Response& r) {
      json b = json::parse(q.body);
      std::lock_guard<std::mutex> g(mu);
      embeds.push_back(b);
      if (embed_status) { r.status = embed_status; r.set_content(R"({"error":"backend failure"})", "application/json"); return; }
      if (!embed_reply.is_null()) { r.set_content(embed_reply.dump(), "application/json"); return; }
      size_t dims = b.value("dimensions", 3);
      json vecs = json::array();
      for (auto& x : b["input"]) {
        json v = json::array({(double)x.get<std::string>().size(), 0.5, -1.0});
        while (v.size() < dims) v.push_back(0.0);
        vecs.push_back(v);
      }
      r.set_content(json{{"embeddings", vecs}, {"prompt_eval_count", b["input"].size()}}.dump(), "application/json");
    });
    s.Post("/api/pull", [this](const httplib::Request&, httplib::Response& r) {
      pulls++;
      std::vector<json> ev;
      { std::lock_guard<std::mutex> g(mu); ev = pull_events; }
      auto idx = std::make_shared<size_t>(0);  // the provider's offset argument counts bytes, not lines
      r.set_chunked_content_provider("application/x-ndjson", [this, ev, idx](size_t, httplib::DataSink& sink) {
        if (*idx >= ev.size()) { sink.done(); return true; }
        const json& e = ev[(*idx)++];
        if (e.value("status", "") == "success") {
          std::this_thread::sleep_for(std::chrono::milliseconds(pull_silence_ms.load()));
          std::lock_guard<std::mutex> g(mu);
          tags.push_back({pull_name, pull_digest, pull_size});
        }
        std::string line = e.dump() + "\n";
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        if (!sink.is_writable() || !sink.write(line.data(), line.size())) return false;
        return true;
      });
    });
    s.Delete("/api/delete", [this](const httplib::Request& q, httplib::Response& r) {
      deletes++;
      json b = json::parse(q.body);
      std::lock_guard<std::mutex> g(mu);
      tags.erase(std::remove_if(tags.begin(), tags.end(), [&](const Tag& t) { return t.name == b["model"]; }), tags.end());
      r.set_content("{}", "application/json");
    });
    s.Get("/api/tags", [this](const httplib::Request&, httplib::Response& r) {
      json a = json::array();
      std::lock_guard<std::mutex> g(mu);
      for (auto& t : tags) a.push_back({{"name", t.name}, {"digest", t.digest}, {"size", t.size ? t.size : 1000}});
      r.set_content(json{{"models", a}}.dump(), "application/json");
    });
    s.Get("/api/ps", [this](const httplib::Request&, httplib::Response& r) {
      std::lock_guard<std::mutex> g(mu);
      json a = json::array();
      for (auto& m : loaded) a.push_back({{"name", m.name}, {"digest", m.digest}, {"size_vram", m.vram_bytes}, {"size", m.size}});
      r.set_content(json{{"models", a}}.dump(), "application/json");
    });
    s.Post("/api/generate", [this](const httplib::Request& q, httplib::Response& r) {
      json b = json::parse(q.body);
      std::string name = b["model"], prompt = b.value("prompt", "");
      if (prompt.empty()) {
        std::lock_guard<std::mutex> g(mu);
        loaded.erase(std::remove_if(loaded.begin(), loaded.end(), [&](const Running& m) { return m.name == name; }), loaded.end());
        if (b["keep_alive"] != 0) {
          std::string d;
          for (auto& t : tags) if (t.name == name) d = t.digest;
          loaded.push_back({name, d, 1000, 2000});
        }
        r.set_content("{\"done\":true}", "application/json");
        return;
      }
      { std::lock_guard<std::mutex> g(mu); gens.push_back(b); }
      if (gen_status) { r.status = gen_status; r.set_content("{\"error\":\"boom\"}", "application/json"); return; }
      if (endless) {
        r.set_chunked_content_provider("application/x-ndjson", [this](size_t, httplib::DataSink& sink) {
          std::string l = json{{"response", "word "}, {"done", false}}.dump() + "\n";
          for (int i = 0; i < 200000; i++) {
            if (!sink.is_writable() || !sink.write(l.data(), l.size())) { endless_ended = true; return false; }
            endless_sent += l.size();
            // A pause every 32 lines, not every line: on Windows a 1 ms sleep can last a full 15.6 ms timer tick, and
            // 640 lines (the node's 8 x 400-byte read cap) with a tick each took 10 s, as long as the test waits
            // (seen on the PC test machine 2026-11-15).
            if (i % 32 == 31) std::this_thread::sleep_for(std::chrono::milliseconds(1));
          }
          endless_ended = true;
          sink.done();
          return true;
        });
        return;
      }
      std::string out, w;
      std::vector<std::string> words;
      std::stringstream ss("echo:" + prompt);
      while (ss >> w) words.push_back(w + " ");
      for (auto& x : words) out += json{{"response", x}, {"done", false}}.dump() + "\n";
      json fin = {{"response", ""}, {"done", true}, {"eval_count", words.size()}};
      { std::lock_guard<std::mutex> g(mu); fin.update(timings); }
      out += fin.dump() + "\n";
      int delay = chunk_delay_ms, hang = hang_ms;
      if (!delay && !hang) return r.set_content(out, "application/x-ndjson");
      // Slow stream: one chunk per line, so the node sees each token as it is sent and can stop mid-stream.
      auto lines = std::make_shared<std::vector<std::string>>();
      std::stringstream ls(out);
      for (std::string l; std::getline(ls, l);) lines->push_back(l + "\n");
      r.set_chunked_content_provider("application/x-ndjson", [lines, delay, hang](size_t, httplib::DataSink& sink) {
        std::this_thread::sleep_for(std::chrono::milliseconds(hang));
        for (auto& l : *lines) {
          if (!sink.is_writable() || !sink.write(l.data(), l.size())) return false;  // the node hung up
          std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        }
        sink.done();
        return true;
      });
    });
    s.Post("/api/chat", [this](const httplib::Request& q, httplib::Response& r) {
      json b = json::parse(q.body);
      { std::lock_guard<std::mutex> g(mu); chats.push_back(b); }
      std::string out;
      if (b.contains("tools")) {
        json tc = json::array({json{{"function", {{"name", "get_weather"}, {"arguments", {{"city", "Paris"}}}}}}});
        out += json{{"message", {{"role", "assistant"}, {"content", ""}, {"tool_calls", tc}}}, {"done", false}}.dump() + "\n";
      } else {
        out += json{{"message", {{"role", "assistant"}, {"content", "hi "}}}, {"done", false}}.dump() + "\n";
        out += json{{"message", {{"role", "assistant"}, {"content", "there"}}}, {"done", false}}.dump() + "\n";
      }
      out += json{{"message", {{"role", "assistant"}, {"content", ""}}}, {"done", true}}.dump() + "\n";
      r.set_content(out, "application/x-ndjson");
    });
    start();
  }
  void set_loaded(const std::vector<Running>& l) { std::lock_guard<std::mutex> g(mu); loaded = l; }
  size_t loaded_count() { std::lock_guard<std::mutex> g(mu); return loaded.size(); }
  size_t chat_count() { std::lock_guard<std::mutex> g(mu); return chats.size(); }
  std::vector<json> generate_bodies() { std::lock_guard<std::mutex> g(mu); return gens; }
};

struct MockGateway : Srv {
  Identity gw{std::vector<uint8_t>(32, 7)};
  std::string gid = "gw-1";
  std::mutex mu;
  std::vector<json> queue, events, results, caps;
  json last_status;  // the status object of the last heartbeat (guarded by mu)
  std::string token = "tok-1";
  std::vector<uint8_t> node_pub;
  std::atomic<int> hellos{0}, heartbeats{0};
  json last_hello;                  // the last hello body (PRC-F-32); read only after the cycle that sent it returned
  json hello_version = nullptr;     // when not null: sent back as protocol_version (a gateway's negotiated answer)
  std::atomic<bool> bad_gid{false}, reject_next{false};
  // Instant pickup (NODE-SPEC 4): with hold set, a heartbeat that asks for wait_ms is answered with held: true after
  // hold_ms, without holding `mu`; the wait ends early when the mock is destroyed (closing).
  std::atomic<bool> hold{false}, closing{false};
  std::atomic<int> hold_ms{0};
  std::vector<json> heartbeat_bodies;  // every heartbeat body (guarded by mu)
  int counter = 0;
  // Lifecycle knobs (NODE-SPEC 11), guarded by mu: the next fail_terminal terminal events and the next fail_results
  // command results get fail_status; every attempt is counted per job id / command id.
  int fail_terminal = 0, fail_results = 0, fail_status = 503;
  std::map<std::string, int> terminal_attempts, result_attempts;
  // Run inputs by reference (GET /v1/node/files/{id}), guarded by mu: files by id, the one grant that may read them,
  // statuses to answer first (each once, with Retry-After 1), and every authorised request as (file id, grant).
  std::map<std::string, std::string> files;
  std::string file_grant;
  std::vector<int> file_status;
  std::vector<std::pair<std::string, std::string>> file_requests;

  ~MockGateway() { closing = true; }
  MockGateway() {
    s.Post("/v1/node/hello", [this](const httplib::Request& q, httplib::Response& r) {
      json b = json::parse(q.body);
      hex_decode(b["identity"]["public_key_hex"], node_pub);
      hex_decode(b["client_nonce_hex"], cn_);
      last_hello = b;
      hellos++;
      sn_ = std::vector<uint8_t>(32, 9);
      json ans = {{"gateway_id", bad_gid ? "evil" : gid}, {"server_nonce_hex", hex_encode(sn_)}};
      if (!hello_version.is_null()) ans["protocol_version"] = hello_version;
      r.set_content(ans.dump(), "application/json");
    });
    s.Post("/v1/node/auth", [this](const httplib::Request& q, httplib::Response& r) {
      json b = json::parse(q.body);
      std::vector<uint8_t> sig;
      hex_decode(b["signature_hex"], sig);
      if (!verify_signature(node_pub, auth_bytes(cn_, sn_, gid), sig)) { r.status = 401; return; }
      r.set_content(json{{"session_token", token}}.dump(), "application/json");
    });
    auto guarded = [this](const char* path, std::function<json(const json&)> fn) {
      s.Post(path, [this, fn](const httplib::Request& q, httplib::Response& r) {
        if (reject_next.exchange(false) || q.get_header_value("Authorization") != "Bearer " + token) { r.status = 401; return; }
        std::lock_guard<std::mutex> g(mu);
        r.set_content(fn(json::parse(q.body)).dump(), "application/json");
      });
    };
    guarded("/v1/node/capabilities", [this](const json& b) { caps.push_back(b); return json::object(); });
    s.Post("/v1/node/heartbeat", [this](const httplib::Request& q, httplib::Response& r) {
      if (reject_next.exchange(false) || q.get_header_value("Authorization") != "Bearer " + token) { r.status = 401; return; }
      json b = json::parse(q.body);
      bool held = hold && b.contains("wait_ms") && b["wait_ms"].is_number_integer() && b["wait_ms"].get<int>() > 0;
      {
        std::lock_guard<std::mutex> g(mu);
        heartbeats++;
        heartbeat_bodies.push_back(b);
        last_status = b.contains("status") ? b["status"] : json();
      }
      if (held) {
        auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(hold_ms.load());
        while (!closing && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
      std::lock_guard<std::mutex> g(mu);
      json c = json::array();
      for (auto& e : queue) c.push_back(e);
      queue.clear();
      json out = {{"commands", c}};
      if (held) out["held"] = true;
      r.set_content(out.dump(), "application/json");
    });
    // events and command_result can fail on purpose, so they are written out instead of using guarded().
    auto failable = [this](const char* path, bool results_path) {
      s.Post(path, [this, results_path](const httplib::Request& q, httplib::Response& r) {
        if (reject_next.exchange(false) || q.get_header_value("Authorization") != "Bearer " + token) { r.status = 401; return; }
        std::lock_guard<std::mutex> g(mu);
        json b = json::parse(q.body);
        if (results_path) {
          result_attempts[st(b, "command_id")]++;
          if (fail_results > 0) { fail_results--; r.status = fail_status; return; }
          results.push_back(b);
        } else {
          if (is_terminal(b["event"])) {
            terminal_attempts[st(b, "job_id")]++;
            if (fail_terminal > 0) { fail_terminal--; r.status = fail_status; return; }
          }
          events.push_back(b);
        }
        r.set_content("{}", "application/json");
      });
    };
    failable("/v1/node/events", false);
    failable("/v1/node/command_result", true);
    s.Get(R"(/v1/node/files/(.+))", [this](const httplib::Request& q, httplib::Response& r) {
      if (q.get_header_value("Authorization") != "Bearer " + token) { r.status = 401; return; }
      std::lock_guard<std::mutex> g(mu);
      std::string fid = q.matches[1], grant = q.get_header_value("X-P2P-Grant");
      file_requests.push_back({fid, grant});
      if (!file_status.empty()) {
        r.status = file_status.front();
        file_status.erase(file_status.begin());
        r.set_header("Retry-After", "1");
        return;
      }
      if (grant != file_grant) { r.status = 403; return; }
      auto it = files.find(fid);
      if (it == files.end()) { r.status = 404; return; }
      r.set_content(it->second, "application/octet-stream");
    });
    start();
  }
  std::string pubhex() { return hex_encode(gw.pub); }
  json envelope(const json& cmd, int64_t issued = 0, int64_t ttl = 60, const std::string& nonce = "0102030405060708") {
    if (!issued) issued = unix_now();
    std::string p = cmd.dump();
    std::vector<uint8_t> payload(p.begin(), p.end()), n;
    hex_decode(nonce, n);
    auto sig = gw.sign(envelope_bytes(gid, issued, issued + ttl, n, payload));
    return {{"payload_b64", base64_encode(payload)}, {"signature_hex", hex_encode(sig)}, {"gateway_id", gid},
            {"issued_at_unix", issued}, {"expires_at_unix", issued + ttl}, {"nonce_hex", nonce}, {"command_id", cmd.value("command_id", "")}};
  }
  void push_env(const json& env) { std::lock_guard<std::mutex> g(mu); queue.push_back(env); }
  void push(const json& cmd) {
    char nonce[17];
    snprintf(nonce, sizeof nonce, "%016x", ++counter);
    push_env(envelope(cmd, 0, 60, nonce));
  }
  json result(const std::string& id) {
    std::lock_guard<std::mutex> g(mu);
    for (auto& r : results) if (r["command_id"] == id) return r;
    return json::object();
  }
  void set_fail(int terminal, int res, int status) {
    std::lock_guard<std::mutex> g(mu);
    fail_terminal = terminal; fail_results = res; fail_status = status;
  }
  json heartbeat_status() { std::lock_guard<std::mutex> g(mu); return last_status; }
  json last_caps() { std::lock_guard<std::mutex> g(mu); return caps.empty() ? json() : caps.back(); }
  int terminal_count(const std::string& job) { std::lock_guard<std::mutex> g(mu); return terminal_attempts[job]; }
  int result_count(const std::string& id) { std::lock_guard<std::mutex> g(mu); return result_attempts[id]; }
  std::vector<json> job_events(const std::string& job) {
    std::lock_guard<std::mutex> g(mu);
    std::vector<json> o;
    for (auto& e : events) if (e["job_id"] == job) o.push_back(e["event"]);
    return o;
  }

 private:
  std::vector<uint8_t> cn_, sn_;
};

int key_counter = 0;
// Deterministic hardware: never probe the host's real GPUs (a GPU on the test machine changed the recommended
// models and failed register_and_capabilities on a Windows PC with a graphics card).
const bool kNoGpuProbe = [] {
#ifdef _WIN32
  return _putenv_s("P2P_NODE_GPU_PROBE", "0") == 0;
#else
  return ::setenv("P2P_NODE_GPU_PROBE", "0", 1) == 0;
#endif
}();
Config make_cfg(MockGateway& g, MockOllama& o) {
  Config c = parse_config(R"({"node_name":"t","gateway_url":"http://127.0.0.1:1","gateway_id":"gw-1","gateway_public_key_hex":")" + g.pubhex() + "\"}");
  c.gateway_url = g.url();
  c.ollama_url = o.url();
  auto f = "p2pnode-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(key_counter++) + ".key";
  c.identity_key_file = (std::filesystem::temp_directory_path() / f).string();
  c.hw_cpu_cores = 4;
  c.hw_ram_gb = 16;
  c.status_listen = "";
  c.compress_min_bytes = 8;
  c.max_cpu_util_pct = 100;  // real loadavg-based CPU sampling on a busy CI runner must not trip the overload policy (limit is exclusive; sample caps at 100)
  c.max_ram_util_pct = 100;  // the same for real RAM readings
  return c;
}
json load_cmd(const std::string& id, const std::string& name, const std::string& d) {
  return {{"command_id", id}, {"type", "load_model"}, {"load_model", {{"model", {{"name", name}, {"digest", d}}}}}};
}
json run_cmd(const std::string& id, const std::string& job, const std::string& d, json extra) {
  extra["job_id"] = job;
  extra["model_digest"] = d;
  return {{"command_id", id}, {"type", "run_inference"}, {"run_inference", extra}};
}
std::string error_code(const json& r) { return r.contains("error") ? st(r["error"], "code") : ""; }
bool is_ok(const json& r) { return r.contains("ok") && r["ok"] == true; }
bool has_type(const std::vector<json>& ev, const std::string& t) { for (auto& e : ev) if (st(e, "type") == t) return true; return false; }

// Polls f every 10 ms for at most `seconds`; true once f() is true.
bool wait_until(const std::function<bool()>& f, double seconds = 5) {
  auto end = std::chrono::steady_clock::now() + std::chrono::duration<double>(seconds);
  while (!f()) {
    if (std::chrono::steady_clock::now() >= end) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return true;
}
json last_event(MockGateway& g, const std::string& job) {
  auto ev = g.job_events(job);
  return ev.empty() ? json::object() : ev.back();
}
std::string event_code(const json& e) { return e.contains("error") ? st(e["error"], "code") : ""; }
std::string event_msg(const json& e) { return e.contains("error") ? st(e["error"], "message") : ""; }
// 200 words: with a 50 ms pause per chunk the job runs for about 10 s unless it is stopped.
std::string many_words() {
  std::string w;
  for (int i = 0; i < 200; i++) w += i ? " w" : "w";
  return w;
}
int free_port() {
  httplib::Server probe;
  int port = probe.bind_to_any_port("127.0.0.1");
  probe.stop();
  return port;
}
// Runs n.run(false) on its own thread. The destructor stops the node and joins, so a failed CHECK never leaves the
// node running after the mocks are gone.
struct Runner {
  Node& n;
  std::atomic<bool> done{false};
  std::atomic<int> code{-1};
  std::thread th;
  explicit Runner(Node& node) : n(node), th([this] { code = n.run(false); done = true; }) {}
  ~Runner() { n.stop(); if (th.joinable()) th.join(); }
  bool wait(double seconds) { return wait_until([this] { return done.load(); }, seconds); }
};
}  // namespace

TEST(register_and_capabilities) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  n.cycle();
  CHECK(n.registered());
  CHECK_EQ(g.caps.size(), 1u);
  CHECK_EQ(st(g.caps[0], "peer_id"), n.ident->peer_id);
  CHECK(g.caps[0]["max_loaded_models"] == 2);
  CHECK(g.caps[0]["serve_public_network"] == false);
  CHECK(g.caps[0]["serve_master"] == false);  // ADR-037: master work is opt-in
  CHECK(g.caps[0]["recommended_models"] == json::array({"llama3.1:8b", "llama3.2:3b"}));
  CHECK_EQ(g.heartbeats.load(), 1);
}

// A shared host Ollama may hold other models: the node reports only the ones it serves (CWE-200).
TEST(models_this_node_does_not_serve_are_not_reported) {
  MockGateway g; MockOllama o;
  o.tags.push_back({"random-model:1", std::string(64, 'f')});
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}, {"random-model:1", std::string(64, 'f'), 1, 10}});
  auto names = [](const json& a) { std::vector<std::string> v; for (auto& m : a) v.push_back(m["name"].get<std::string>()); return v; };
  {
    Node n(make_cfg(g, o));  // allowed_models is empty: the default catalog decides, as for the policy
    n.cycle();
    CHECK(names(g.caps.back()["loaded"]) == std::vector<std::string>{"llama3.2:1b"});
    CHECK(g.caps.back()["models"] == json::array({"llama3.2:1b", "llama3.2:3b", "qwen2.5:7b"}));
    std::lock_guard<std::mutex> lk(g.mu);
    CHECK(names(g.last_status["loaded"]) == std::vector<std::string>{"llama3.2:1b"});
  }
  Config c = make_cfg(g, o);
  c.allowed_models = {"random-model:1"};
  Node n2(c);
  json caps = n2.capabilities();
  CHECK(names(caps["loaded"]) == std::vector<std::string>{"random-model:1"});
  CHECK(caps["models"] == json::array({"random-model:1"}));
}

TEST(gateway_identity_mismatch) {
  MockGateway g; MockOllama o;
  g.bad_gid = true;
  Node n(make_cfg(g, o));
  bool threw = false;
  try { n.cycle(); } catch (const std::exception&) { threw = true; }
  CHECK(threw);
  CHECK(!n.registered());
  CHECK(g.caps.empty());
}

TEST(load_cap_and_unload) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(load_cmd("c1", "llama3.2:1b", D1));
  g.push(load_cmd("c2", "llama3.2:3b", D2));
  g.push(load_cmd("c3", "qwen2.5:7b", D3));
  n.cycle();
  CHECK(is_ok(g.result("c1")));
  CHECK(is_ok(g.result("c2")));
  CHECK_EQ(error_code(g.result("c3")), "resource_exhausted");
  CHECK_EQ(o.loaded_count(), 2u);
  g.push({{"command_id", "u1"}, {"type", "unload_model"}, {"unload_model", {{"digest", D1}}}});
  n.cycle();
  CHECK(is_ok(g.result("u1")));
  CHECK_EQ(o.loaded_count(), 1u);
}

TEST(allowlist_denied) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.allowed_models = {"llama3.2:1b"};
  Node n(c);
  g.push(load_cmd("c1", "llama3.2:3b", D2));
  n.cycle();
  CHECK_EQ(error_code(g.result("c1")), "permission_denied");
  CHECK_EQ(o.loaded_count(), 0u);
}

TEST(bad_envelopes_and_replay) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push_env(g.envelope({{"command_id", "e1"}, {"type", "health_check"}}, unix_now() - 1000, 60, "1111111111111111"));
  json ok = g.envelope({{"command_id", "e2"}, {"type", "health_check"}}, 0, 60, "2222222222222222");
  g.push_env(ok);
  g.push_env(ok);
  json bad = g.envelope({{"command_id", "e3"}, {"type", "health_check"}}, 0, 60, "3333333333333333");
  bad["signature_hex"] = std::string(128, '0');
  g.push_env(bad);
  g.push_env(g.envelope({{"command_id", "e4"}, {"type", "health_check"}}, 0, 600, "4444444444444444"));
  n.cycle();
  CHECK_EQ(error_code(g.result("e1")), "expired");
  bool replayed = false, okseen = false;
  for (auto& r : g.results)
    if (r["command_id"] == "e2") { if (is_ok(r)) okseen = true; else if (error_code(r) == "replay") replayed = true; }
  CHECK(okseen && replayed);
  CHECK_EQ(error_code(g.result("e3")), "unauthenticated");
  CHECK_EQ(error_code(g.result("e4")), "unauthenticated");
}

TEST(unknown_command_rejected) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push({{"command_id", "x1"}, {"type", "format_disk"}, {"format_disk", json::object()}});
  n.cycle();
  CHECK(!is_ok(g.result("x1")) && g.result("x1").contains("error"));
}

TEST(inference_compressed_with_files) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  json file = {{"name", "notes.txt"}, {"gzip_b64", compress_b64(bytes("FILEDATA"))}, {"sha256", sha256_hex(bytes("FILEDATA"))}};
  g.push(run_cmd("r", "job1", D1, {{"prompt_gzip_b64", compress_b64(bytes("hello world"))}, {"files", json::array({file})}}));
  n.cycle();
  n.wait_jobs();
  auto ev = g.job_events("job1");
  CHECK(has_type(ev, "queued") && has_type(ev, "scheduled") && has_type(ev, "token") && has_type(ev, "completed"));
  json done;
  std::string text;
  for (auto& e : ev) { if (st(e, "type") == "completed") done = e; if (st(e, "type") == "token") text += st(e, "token"); }
  CHECK(text.find("echo:hello") != std::string::npos && text.find("FILEDATA") != std::string::npos);
  CHECK(done.contains("result_gzip_b64"));
  auto raw = decompress_b64(st(done, "result_gzip_b64"), 1 << 20);
  CHECK_EQ(sha256_hex(raw), st(done, "result_sha256"));
  CHECK_EQ(std::string(raw.begin(), raw.end()), text);
}

// NODE-SPEC 3.3: Ollama's backend timings reach the gateway in the completed event, checked (CWE-20).
TEST(completed_event_carries_backend_timings) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  const json good = {{"load_duration", 1500000}, {"prompt_eval_duration", 2500000}, {"eval_duration", 3500000}};
  auto run = [&](const std::string& job, const json& extra) {
    json body = {{"prompt", "a b"}};
    body.update(extra);
    g.push(run_cmd("c-" + job, job, D1, body));
    n.cycle();
    n.wait_jobs();
    json done;
    for (auto& e : g.job_events(job)) if (st(e, "type") == "completed") done = e;
    CHECK(done.is_object());
    json picked = json::object();
    for (auto& [k, v] : good.items()) if (done.is_object() && done.contains(k)) picked[k] = done[k];
    for (const char* k : {"prompt_eval_count", "done_reason"}) if (done.is_object() && done.contains(k)) picked[k] = done[k];
    return picked;
  };
  { std::lock_guard<std::mutex> l(o.mu); o.timings = good; }
  CHECK(run("jtime", json::object()) == good);
  // The prompt token count and the reason "length" travel with it; any other reason does not.
  { std::lock_guard<std::mutex> l(o.mu); o.timings = {{"prompt_eval_count", 7}, {"done_reason", "length"}}; }
  CHECK(run("jlength", json::object()) == json({{"prompt_eval_count", 7}, {"done_reason", "length"}}));
  { std::lock_guard<std::mutex> l(o.mu); o.timings = {{"prompt_eval_count", 1000000001}, {"done_reason", "<b>x</b>"}}; }
  CHECK(run("jodd", json::object()) == json::object());
  // Hostile or broken backend numbers are left out; the job itself still completes.
  { std::lock_guard<std::mutex> l(o.mu); o.timings = {{"load_duration", -5}, {"prompt_eval_duration", "soon"}, {"eval_duration", 0.5}}; }
  CHECK(run("jbad", json::object()) == json::object());
  // The output-token cap stops the stream before Ollama's final chunk: no timings are sent.
  { std::lock_guard<std::mutex> l(o.mu); o.timings = good; }
  std::string long_prompt;
  for (int i = 0; i < 40; i++) long_prompt += (i ? " w" : "w") + std::to_string(i);
  CHECK(run("jcap", {{"prompt", long_prompt}, {"options", {{"max_tokens", 3}}}}) == json({{"done_reason", "length"}}));  // the node itself cut the answer
}

// NODE-SPEC 7: num_predict is always sent (the node's limit when none is given), a bad max_tokens never reaches
// Ollama, and the node stops reading at the cap when the backend ignores num_predict.
TEST(output_token_cap) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  std::string long_prompt;
  for (int i = 0; i < 40; i++) long_prompt += (i ? " w" : "w") + std::to_string(i);
  g.push(run_cmd("c1", "jcap", D1, {{"prompt", long_prompt}, {"options", {{"max_tokens", 3}}}}));
  g.push(run_cmd("c2", "jdef", D1, {{"prompt", "a b"}}));
  n.cycle();
  n.wait_jobs();
  // Second round: max_concurrent_jobs is 2, so a third job sent at once could be refused as resource_exhausted.
  g.push(run_cmd("c3", "jbad", D1, {{"prompt", "a b"}, {"options", {{"max_tokens", -1}}}}));
  n.cycle();
  n.wait_jobs();
  json done;
  std::string text;
  for (auto& e : g.job_events("jcap")) { if (st(e, "type") == "completed") done = e; if (st(e, "type") == "token") text += st(e, "token"); }
  CHECK(done.is_object() && done["tokens"] == 3);
  CHECK_EQ(text, std::string("echo:w0 w1 w2 "));  // the mock prefixes "echo:"
  bool bad_refused = false;
  for (auto& e : g.job_events("jbad")) if (st(e, "type") == "error" && error_code(e) == "invalid_argument") bad_refused = true;
  CHECK(bad_refused);
  int short_reqs = 0;
  for (auto& b : o.generate_bodies()) {
    if (b["prompt"] == long_prompt) CHECK(b["options"]["num_predict"] == 3);
    if (b["prompt"] == "a b") { short_reqs++; CHECK(b["options"]["num_predict"] == 4096); }
  }
  CHECK_EQ(short_reqs, 1);  // the -1 job never reached Ollama
}

// NODE-SPEC 4 resource admission: a model that can't fit in free RAM + VRAM, or any new load or job while RAM use is
// above the limit, is refused with resource_exhausted before Ollama is asked to do anything.
TEST(resource_admission_refuses_overcommit) {
  if (ram_status(int64_t(16) << 30).second < 0) return;  // no RAM reading on this host
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  { std::lock_guard<std::mutex> lk(o.mu); o.tags[2].size = int64_t(1) << 52; }  // qwen2.5:7b: 4 PiB, larger than any test machine
  g.push(load_cmd("big", "qwen2.5:7b", D3));
  g.push(load_cmd("fits", "llama3.2:1b", D1));
  n.cycle();
  CHECK_EQ(error_code(g.result("big")), "resource_exhausted");
  CHECK_EQ(st(g.result("big")["error"], "message"), "insufficient_memory");
  CHECK(g.result("fits")["ok"] == true);
  auto loaded_names = [&] { std::lock_guard<std::mutex> lk(o.mu); std::vector<std::string> v; for (auto& m : o.loaded) v.push_back(m.name); return v; };
  CHECK(loaded_names() == std::vector<std::string>{"llama3.2:1b"});  // the big model never reached Ollama
  // A second node with a 1 % RAM limit (below any real reading): no new load and no job.
  Config c2 = make_cfg(g, o);
  c2.max_ram_util_pct = 1;
  Node n2(c2);
  g.push(load_cmd("hot", "llama3.2:3b", D2));
  g.push(run_cmd("job", "jram", D1, {{"prompt", "a b"}}));
  g.push(load_cmd("again", "llama3.2:1b", D1));  // already loaded: a no-op, allowed
  n2.cycle();
  n2.wait_jobs();
  CHECK_EQ(st(g.result("hot")["error"], "message"), "overloaded");
  CHECK_EQ(st(g.result("job")["error"], "message"), "overloaded");
  CHECK_EQ(error_code(g.result("job")), "resource_exhausted");
  bool ev = false;
  for (auto& e : g.job_events("jram")) if (st(e, "type") == "error" && error_code(e) == "resource_exhausted") ev = true;
  CHECK(ev);
  CHECK(g.result("again")["ok"] == true);
  CHECK(loaded_names() == std::vector<std::string>{"llama3.2:1b"});
}

TEST(tool_calls_and_chat) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  json msgs = json::array({json{{"role", "user"}, {"content", "weather?"}}});
  json tools = json::array({json{{"type", "function"}, {"function", {{"name", "get_weather"}}}}});
  g.push(run_cmd("r1", "jt", D1, {{"messages", msgs}, {"tools", tools}}));
  g.push(run_cmd("r2", "jc", D1, {{"messages", msgs}}));
  n.cycle();
  n.wait_jobs();
  bool tool = false;
  for (auto& e : g.job_events("jt"))
    if (e.contains("tool_calls") && e["tool_calls"][0]["function"]["name"] == "get_weather") tool = true;
  CHECK(tool);
  std::string text;
  for (auto& e : g.job_events("jc")) if (st(e, "type") == "token") text += st(e, "token");
  CHECK_EQ(text, "hi there");
  CHECK_EQ(o.chat_count(), 2u);
}

// serve_public_network (default false): origin public_network is refused with origin_denied (and an error event for
// inference); other origins and health checks are unaffected; opted in, the command is served.
TEST(public_network_origin_refused_unless_opted_in) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  g.push(run_cmd("pn1", "jpn1", D1, {{"prompt", "a b"}, {"origin", "public_network"}}));
  n.cycle();
  n.wait_jobs();
  json r = g.result("pn1");
  CHECK(!is_ok(r));
  CHECK_EQ(error_code(r), "permission_denied");
  CHECK_EQ(st(r["error"], "message"), "origin_denied");
  CHECK(wait_until([&] { return event_msg(last_event(g, "jpn1")) == "origin_denied"; }));
  g.push(run_cmd("pn3", "jpn3", D1, {{"prompt", "a b"}, {"origin", "owner"}}));
  g.push({{"command_id", "pn4"}, {"type", "health_check"}, {"health_check", {{"origin", "public_network"}}}});
  n.cycle();
  n.wait_jobs();
  CHECK(wait_until([&] { return has_type(g.job_events("jpn3"), "completed"); }));
  CHECK(is_ok(g.result("pn4")));
}

TEST(public_network_origin_served_when_opted_in) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.serve_public_network = true;
  Node n(c);
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  g.push(run_cmd("pn2", "jpn2", D1, {{"prompt", "a b"}, {"origin", "public_network"}}));
  n.cycle();
  n.wait_jobs();
  CHECK(wait_until([&] { return has_type(g.job_events("jpn2"), "completed"); }));
}

// ADR-032 phase 2: serve_master (default false) gates origin "master"; a public opt-in is not a master opt-in.
TEST(master_origin_refused_when_opted_out) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  CHECK(!c.serve_master);  // the default refuses
  c.serve_public_network = true;
  Node n(c);
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  g.push(run_cmd("m1", "jm1", D1, {{"prompt", "a b"}, {"origin", "master"}}));
  n.cycle();
  n.wait_jobs();
  json r = g.result("m1");
  CHECK(!is_ok(r));
  CHECK_EQ(st(r["error"], "message"), "origin_denied");
}

TEST(inference_policy_and_bomb) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  g.push(run_cmd("r0", "j0", D1, {{"prompt", "x"}}));
  n.cycle();
  CHECK_EQ(error_code(g.result("r0")), "permission_denied");  // not loaded
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  g.push(run_cmd("r1", "j1", D1, {{"prompt", "x"}, {"options", {{"context_tokens", 999999}}}}));
  std::string bomb(32 << 20, '\0');
  g.push(run_cmd("r2", "j2", D1, {{"prompt_gzip_b64", compress_b64(std::vector<uint8_t>(bomb.begin(), bomb.end()))}}));
  n.cycle();
  n.wait_jobs();
  CHECK_EQ(error_code(g.result("r1")), "invalid_argument");
  bool failed = false;
  for (auto& e : g.job_events("j2")) if (st(e, "type") == "error" && st(e["error"], "code") == "invalid_argument") failed = true;
  CHECK(failed);
}

TEST(concurrency_and_rate_limit) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.rate_limit_per_min = 1;
  Node n(c);
  g.push(load_cmd("l", "llama3.2:1b", D1));
  n.cycle();
  g.push(run_cmd("r1", "a", D1, {{"prompt", "x"}}));
  g.push(run_cmd("r2", "b", D1, {{"prompt", "y"}}));
  n.cycle();
  n.wait_jobs();
  CHECK(is_ok(g.result("r1")));
  CHECK_EQ(error_code(g.result("r2")), "resource_exhausted");
}

TEST(reconcile_hard_cap) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}, {"llama3.2:3b", D2, 1, 20}, {"qwen2.5:7b", D3, 1, 30}});
  Config c = make_cfg(g, o);
  c.max_loaded_models = 5;
  Node n(c);
  n.cycle();
  CHECK_EQ(o.loaded_count(), 2u);
}

// Docker recovery stage: the provider Ollama restarted, nothing is loaded; with auto_load the
// node loads its allowed, installed model again by itself.
TEST(auto_load_recovers_after_ollama_restart) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.auto_load = true;
  c.allowed_models = {"not-installed:1", "llama3.2:3b"};
  Node n(c);
  n.cycle();
  n.wait_jobs();
  CHECK_EQ(o.loaded_count(), 1u);
  o.set_loaded({});
  n.cycle();
  n.wait_jobs();
  CHECK_EQ(o.loaded_count(), 1u);
  std::lock_guard<std::mutex> lk(o.mu);
  CHECK_EQ(o.loaded[0].name, std::string("llama3.2:3b"));
}

TEST(auto_load_off_by_default_never_pulls_needs_slot) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  CHECK(!c.auto_load);
  { Node n(c); n.cycle(); n.wait_jobs(); }
  CHECK_EQ(o.loaded_count(), 0u);
  c.auto_load = true; c.allow_pull = true; c.allowed_models = {"evil-model:1"};
  { Node n(c); n.cycle(); n.wait_jobs(); }
  CHECK_EQ(o.loaded_count(), 0u);
  c.allowed_models = {"llama3.2:1b"}; c.max_loaded_models = 0;
  { Node n(c); n.cycle(); n.wait_jobs(); }
  CHECK_EQ(o.loaded_count(), 0u);
  bool threw = false;
  try { parse_config(R"({"node_name":"t","gateway_url":"http://g","gateway_id":"g","gateway_public_key_hex":")" + g.pubhex() + R"(","auto_load":"yes"})"); }
  catch (...) { threw = true; }
  CHECK(threw);
}

// PRC-F-32 / NODE-SPEC 1.1: the hello carries protocol_min/max (1..1), and the node refuses a gateway answer outside it.
TEST(hello_announces_protocol_range_and_checks_the_answer) {
  {
    MockGateway g; MockOllama o;
    Node n(make_cfg(g, o));
    n.cycle();
    CHECK(g.last_hello["protocol_min"] == 1 && g.last_hello["protocol_max"] == 1 && g.last_hello["protocol_version"] == 1);
    CHECK(n.registered());
  }
  {  // a gateway that answers protocol_version 1 (negotiated) is accepted
    MockGateway g; MockOllama o;
    g.hello_version = 1;
    Node n(make_cfg(g, o));
    n.cycle();
    CHECK(n.registered());
  }
  for (json bad : {json(2), json(0), json("1"), json(1.5)}) {  // outside the announced range, or not a whole number
    MockGateway g; MockOllama o;
    g.hello_version = bad;
    Node n(make_cfg(g, o));
    bool threw = false;
    try { n.cycle(); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
    CHECK(!n.registered());
  }
}

TEST(reregister_after_401) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  n.cycle();
  CHECK_EQ(g.hellos.load(), 1);
  g.reject_next = true;
  bool threw = false;
  try { n.cycle(); } catch (const std::exception&) { threw = true; }
  CHECK(threw);
  CHECK(!n.registered());
  n.cycle();
  CHECK_EQ(g.hellos.load(), 2);
  CHECK(n.registered());
}

TEST(run_once_exit_codes) {
  MockGateway g; MockOllama o;
  Node n(make_cfg(g, o));
  CHECK_EQ(n.run(true), 0);
  Config c = make_cfg(g, o);
  c.gateway_url = "http://127.0.0.1:1";
  Node bad(c);
  CHECK_EQ(bad.run(true), 1);
}

TEST(status_server_loopback_only) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.status_listen = "0.0.0.0:18099";
  Node n(c);
  CHECK_EQ(n.run(true), 1);
}

// GET /status returns the full status (same keys as the other nodes) with hardware.gpus as a list.
TEST(status_server_full_status_and_gpu_list) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  int port = 0;
  { httplib::Server probe; port = probe.bind_to_any_port("127.0.0.1"); probe.stop(); }  // find a free loopback port, release it
  CHECK(port > 0);
  c.status_listen = "127.0.0.1:" + std::to_string(port);
  c.hw_gpu_vram_gb = {8};
  c.hw_gpu_vendors = {"nvidia"};
  c.hw_gpu_models = {"Test GPU"};
  Node n(c);
  CHECK_EQ(n.run(true), 0);
  httplib::Client cli("127.0.0.1", port);
  auto r = cli.Get("/status");
  CHECK(r && r->status == 200);
  json b = json::parse(r->body);
  for (const char* k : {"peer_id", "mode", "registered", "version", "hardware", "loaded", "counters", "active_jobs"}) CHECK(b.contains(k));
  CHECK(b["registered"] == true);
  CHECK(b["hardware"]["gpus"] == json::array({json{{"vendor", "nvidia"}, {"model", "Test GPU"}, {"vram_gb", 8.0}, {"backend", "cuda"}}}));
  auto miss = cli.Get("/statusx");
  CHECK(miss && miss->status == 404);
}

// NODE-SPEC 9.1: GET /activity lists verified and refused commands newest first, metadata only; the status server
// answers 405 to writes.
TEST(status_server_activity_list) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  int port = free_port();
  CHECK(port > 0);
  c.status_listen = "127.0.0.1:" + std::to_string(port);
  Node n(c);
  CHECK_EQ(n.run(true), 0);
  g.push({{"command_id", "a1"}, {"type", "health_check"}});
  g.push({{"command_id", "a2"}, {"type", "format_disk"}, {"format_disk", json::object()}});
  json bad = g.envelope({{"command_id", "a3"}, {"type", "health_check"}}, 0, 60, "5555555555555555");
  bad["signature_hex"] = std::string(128, '0');
  g.push_env(bad);
  n.cycle();
  httplib::Client cli("127.0.0.1", port);
  auto r = cli.Get("/activity?limit=3");
  CHECK(r && r->status == 200);
  json b = json::parse(r->body);
  CHECK(b["object"] == "list" && b["data"].size() == 3);
  CHECK(b["total"].get<uint64_t>() >= 3);
  json d = b["data"];
  CHECK(st(d[0], "command") == "unverified" && st(d[0], "outcome") == "refused" && st(d[0], "code") == "unauthenticated");
  CHECK(st(d[1], "command") == "format_disk" && st(d[1], "outcome") == "refused");
  CHECK(st(d[2], "command") == "health_check" && st(d[2], "outcome") == "ok");
  auto one = cli.Get("/activity?limit=%2B1");
  CHECK(one && json::parse(one->body)["data"].size() == 1);
  for (const char* path : {"/activity", "/status", "/healthz"}) {
    auto w = cli.Post(path, "{}", "application/json");
    CHECK(w && w->status == 405);
    auto del = cli.Delete(path);
    CHECK(del && del->status == 405);
  }
}

TEST(real_ollama_opt_in) {
  if (!std::getenv("P2P_REAL_OLLAMA")) return;
  Ollama ol("http://127.0.0.1:11434");
  CHECK(ol.alive());
  ol.tags();
}

// ---- lifecycle (NODE-SPEC section 11) ----

// cancel_job stops a running job at its next chunk with error{cancelled, "job cancelled"}.
TEST(cancel_job_ends_running_job) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1000, 2000}});
  o.chunk_delay_ms = 50;
  Node n(make_cfg(g, o));
  n.cycle();
  g.push(run_cmd("r", "jc", D1, {{"prompt", many_words()}}));
  n.cycle();
  CHECK(wait_until([&] { return has_type(g.job_events("jc"), "token"); }));
  g.push({{"command_id", "c"}, {"type", "cancel_job"}, {"cancel_job", {{"job_id", "jc"}}}});
  n.cycle();
  CHECK(is_ok(g.result("c")));
  CHECK(wait_until([&] { return st(last_event(g, "jc"), "type") == "error"; }));
  json e = last_event(g, "jc");
  CHECK_EQ(event_code(e), "cancelled");
  CHECK_EQ(event_msg(e), "job cancelled");
  n.wait_jobs();
  CHECK_EQ(n.exec->active_jobs(), 0u);
}

// Shutdown: running jobs end with error{unavailable, "node shutting down"} at their next chunk, run() returns 0
// quickly, no heartbeat follows, the status server is closed and a late run_inference starts no job.
TEST(shutdown_ends_running_jobs_with_unavailable) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1000, 2000}});
  o.chunk_delay_ms = 50;
  Config c = make_cfg(g, o);
  int port = free_port();
  CHECK(port > 0);
  c.status_listen = "127.0.0.1:" + std::to_string(port);
  c.heartbeat_interval_s = 0.05;
  Node n(c);
  g.push(run_cmd("r", "js", D1, {{"prompt", many_words()}}));
  auto t0 = std::chrono::steady_clock::now();
  {
    Runner run(n);
    CHECK(wait_until([&] { return has_type(g.job_events("js"), "token"); }));
    t0 = std::chrono::steady_clock::now();
    n.stop();
    CHECK(run.wait(4));
    CHECK_EQ(run.code.load(), 0);
  }
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(3));
  CHECK(n.drained());
  json e = last_event(g, "js");
  CHECK_EQ(event_code(e), "unavailable");
  CHECK_EQ(event_msg(e), "node shutting down");
  int beats = g.heartbeats.load();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  CHECK_EQ(g.heartbeats.load(), beats);
  {
    httplib::Client cli("127.0.0.1", port);
    cli.set_connection_timeout(1);
    CHECK(!cli.Get("/healthz"));  // status server closed
  }
  // A command handled after shutdown began starts no job (the node is stopped; cycle() runs one more round).
  g.push(run_cmd("late", "jl", D1, {{"prompt", "x"}}));
  n.cycle();
  CHECK_EQ(error_code(g.result("late")), "unavailable");
  CHECK_EQ(event_code(last_event(g, "jl")), "unavailable");
}

// A job stuck waiting for Ollama's first chunk is abandoned after the grace period: run() still returns at once and
// drained() is false, so the CLI exits without joining it.
TEST(shutdown_abandons_jobs_stuck_in_ollama) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1000, 2000}});
  o.hang_ms = 2000;
  Config c = make_cfg(g, o);
  c.heartbeat_interval_s = 0.05;
  Node n(c);
  n.set_shutdown_grace(0.3);
  g.push(run_cmd("r", "jh", D1, {{"prompt", "x"}}));
  Runner run(n);
  CHECK(wait_until([&] { return has_type(g.job_events("jh"), "scheduled"); }));
  auto t0 = std::chrono::steady_clock::now();
  n.stop();
  CHECK(run.wait(2));
  CHECK_EQ(run.code.load(), 0);
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
  CHECK(!n.drained());
  CHECK_EQ(n.exec->active_jobs(), 1u);
}

// Terminal events and command results get at most 3 attempts on 5xx; a 404 is final.
TEST(terminal_events_and_results_are_retried) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1000, 2000}});
  Node n(make_cfg(g, o));
  n.cycle();
  g.set_fail(1, 1, 503);
  g.push(run_cmd("r1", "j1", D1, {{"prompt", "a b"}}));
  n.cycle();
  n.wait_jobs();
  CHECK(has_type(g.job_events("j1"), "completed"));
  CHECK_EQ(g.terminal_count("j1"), 2);
  CHECK_EQ(g.result_count("r1"), 2);
  g.set_fail(5, 0, 503);
  g.push(run_cmd("r2", "j2", D1, {{"prompt", "a b"}}));
  n.cycle();
  n.wait_jobs();
  CHECK_EQ(g.terminal_count("j2"), 3);
  CHECK(!has_type(g.job_events("j2"), "completed"));
  g.set_fail(1, 0, 404);
  g.push(run_cmd("r3", "j3", D1, {{"prompt", "a b"}}));
  n.cycle();
  n.wait_jobs();
  CHECK_EQ(g.terminal_count("j3"), 1);
  g.set_fail(0, 0, 503);
}

// platform_file is sent as "platform" in capabilities; a bad file stops the node (fail closed).
TEST(platform_file_in_capabilities) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  {
    Node n(c);
    n.cycle();
    CHECK(!g.caps.back().contains("platform"));
  }
  std::string pf = (std::filesystem::temp_directory_path() / "p2pnode-it-platform.json").string();
  std::ofstream(pf, std::ios::binary) << R"({"capabilities_version": 1, "os": {"family": "linux", "arch": "amd64"}})";
  c.platform_file = pf;
  {
    Node n(c);
    n.cycle();
    CHECK(g.caps.back()["platform"]["os"]["family"] == "linux");
  }
  std::ofstream(pf, std::ios::binary | std::ios::trunc) << R"({"capabilities_version": 2})";
  bool threw = false;
  try { Node n(c); } catch (...) { threw = true; }
  CHECK(threw);
}

namespace {
json pq_layer(const std::string& d, int64_t total) { return {{"status", "pulling x"}, {"digest", "sha256:" + d}, {"total", total}, {"completed", 0}}; }
}  // namespace

TEST(pull_disk_quota) {
  const int64_t GiB = 1LL << 30;
  const std::string pd(64, 'e'), la(64, 'a');
  json success = {{"status", "success"}};
  struct Case { const char* name; double quota_gb; std::vector<json> ev; int64_t size; const char* code; const char* msg; bool installed, gone, pulled; };
  std::vector<json> crossing = {{{"status", "pulling manifest"}}, pq_layer(la, GiB + 1)};
  for (int i = 0; i < 40; i++) crossing.push_back(pq_layer(la, GiB + 1));
  crossing.push_back(success);
  std::vector<Case> cases = {
    {"no quota", 0, {success}, 1000, "permission_denied", "disk_quota_unset", false, false, false},
    {"layer crosses the quota", 1, crossing, 1000, "resource_exhausted", "disk_quota_exceeded", false, false, true},
    {"ollama error", 5, {{{"status", "pulling manifest"}}, {{"error", "boom"}}}, 1000, "internal", "pull failed", false, false, true},
    {"result above the quota is deleted", 1, {pq_layer(la, 10), success}, 2 * GiB, "resource_exhausted", "disk_quota_exceeded", false, true, true},
    {"no success line", 5, {pq_layer(la, 10)}, 1000, "internal", "pull failed", false, false, true},
    {"fits", 5, {pq_layer(la, GiB / 2), success}, GiB / 2, "", "", true, false, true},
  };
  for (auto& c : cases) {
    MockGateway g; MockOllama o;
    o.pull_events = c.ev; o.pull_size = c.size;
    Config cfg = make_cfg(g, o);
    cfg.allow_pull = true; cfg.max_model_disk_gb = c.quota_gb;
    Node n(cfg);
    auto t0 = std::chrono::steady_clock::now();
    g.push(load_cmd("p", "llama3.1:8b", pd));
    n.cycle();
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    json r = g.result("p");
    if (std::string(c.code).empty()) CHECK(is_ok(r) && o.loaded_count() == 1);
    else if (is_ok(r) || error_code(r) != c.code || st(r["error"], "message") != c.msg || o.loaded_count() != 0)
      throw std::runtime_error(std::string("case ") + c.name + ": " + r.dump());
    bool inst = false;
    { std::lock_guard<std::mutex> lk(o.mu); for (auto& t : o.tags) if (t.name == "llama3.1:8b") inst = true; }
    if (inst != c.installed) throw std::runtime_error(std::string("case ") + c.name + ": installed mismatch");
    if ((o.pulls.load() == 1) != c.pulled || (o.deletes.load() == 1) != c.gone) throw std::runtime_error(std::string("case ") + c.name + ": pull/delete count");
    // SECURITY: stopped at the first layer report, not after the 40 progress lines that follow (CWE-400).
    if (std::string(c.name) == "layer crosses the quota" && secs > 0.6) throw std::runtime_error("node read the whole stream");
  }
}

// A pull that is silent for a while (Ollama checksumming a big download) is not cut off, as long as it stays under
// the idle limit; the apex run on a real 40 GB model went quiet for over 5 minutes.
TEST(pull_silent_checksum_phase_survives) {
  MockGateway g; MockOllama o;
  o.pull_events = {pq_layer(std::string(64, 'a'), 100), json{{"status", "success"}}};
  o.pull_silence_ms = 1500;
  Config cfg = make_cfg(g, o);
  cfg.allow_pull = true; cfg.max_model_disk_gb = 5;
  Node n(cfg);
  g.push(load_cmd("s", "llama3.1:8b", std::string(64, 'e')));
  n.cycle();
  CHECK(is_ok(g.result("s")));
  CHECK_EQ(o.pulls.load(), 1);
}

// ---- NODE-SPEC 3.2 "Model commands": load_model/unload_model on the model worker ----
// Same cases as the Go node's modelwork_test.go and the Python node's tests/test_model_worker.py. The mock streams
// one pull line every 20 ms, so `lines` progress lines take about lines/50 seconds.
namespace {
void slow_pull(MockOllama& o, int lines) {
  std::vector<json> ev = {{{"status", "pulling manifest"}}};
  for (int i = 0; i < lines; i++) ev.push_back(pq_layer(std::string(64, 'a'), 1000));
  ev.push_back({{"status", "success"}});
  std::lock_guard<std::mutex> g(o.mu);
  o.pull_events = ev;
}
Config worker_cfg(MockGateway& g, MockOllama& o) {
  Config c = make_cfg(g, o);
  c.allow_pull = true;
  c.max_model_disk_gb = 100;
  return c;
}
json pull_cmd(const std::string& id) { return load_cmd(id, "llama3.1:8b", std::string(64, 'e')); }
json unload_cmd(const std::string& id) { return {{"command_id", id}, {"type", "unload_model"}, {"unload_model", {{"digest", D1}}}}; }
bool installed(MockOllama& o, const std::string& name) {
  std::lock_guard<std::mutex> lk(o.mu);
  for (auto& t : o.tags) if (t.name == name) return true;
  return false;
}
}  // namespace

TEST(model_worker_heartbeats_continue_during_pull) {
  MockGateway g; MockOllama o;
  slow_pull(o, 75);  // about 1.5 s
  Node n(worker_cfg(g, o));
  n.start_model_worker();
  n.cycle();
  g.push(pull_cmd("p"));
  auto t0 = std::chrono::steady_clock::now();
  n.cycle();
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(1));  // the cycle did not wait for the download
  int before = g.heartbeats.load();
  for (int i = 0; i < 3; i++) n.cycle();
  CHECK_EQ(g.heartbeats.load(), before + 3);
  CHECK(g.result("p").empty());
  CHECK(n.model_busy() && n.idle_probe().auto_load_busy);  // a model change is real work for idle checks
  CHECK(wait_until([&] { return !g.result("p").empty(); }, 10));
  CHECK(is_ok(g.result("p")));
  CHECK_EQ(o.loaded_count(), 1u);
}

TEST(model_worker_queue_is_bounded) {
  MockGateway g; MockOllama o;
  slow_pull(o, 50);
  Node n(worker_cfg(g, o));
  n.start_model_worker();
  n.cycle();
  g.push(pull_cmd("p"));
  n.cycle();
  CHECK(wait_until([&] { return o.pulls.load() == 1; }));  // the worker took "p" off the queue
  for (int i = 0; i <= 8; i++) g.push(unload_cmd("u" + std::to_string(i)));
  n.cycle();
  json r = g.result("u8");
  CHECK_EQ(error_code(r), "resource_exhausted");
  CHECK_EQ(st(r["error"], "message"), "model queue full");
  CHECK(n.wait_model_idle(10));
  CHECK(is_ok(g.result("p")));
  for (int i = 0; i < 8; i++) CHECK(!g.result("u" + std::to_string(i)).empty());
}

TEST(model_worker_shutdown_stops_running_pull) {
  MockGateway g; MockOllama o;
  slow_pull(o, 500);  // about 10 s if it ran to the end
  Node n(worker_cfg(g, o));
  n.start_model_worker();
  n.cycle();
  g.push(pull_cmd("p"));
  g.push(unload_cmd("u"));
  n.cycle();
  CHECK(wait_until([&] { return o.pulls.load() == 1; }));
  std::this_thread::sleep_for(std::chrono::milliseconds(200));  // the download is under way
  auto t0 = std::chrono::steady_clock::now();
  n.stop();
  CHECK(n.wait_model_idle(3));
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
  for (const char* id : {"p", "u"}) {
    json res = g.result(id);
    CHECK_EQ(error_code(res), "unavailable");
    CHECK_EQ(st(res["error"], "message"), "shutting down");
  }
  CHECK(!installed(o, "llama3.1:8b"));
  CHECK_EQ(o.loaded_count(), 0u);
}

TEST(model_worker_refuses_after_shutdown) {
  MockGateway g; MockOllama o;
  Node n(worker_cfg(g, o));
  n.start_model_worker();
  n.cycle();
  n.stop();
  n.enqueue_model(pull_cmd("late"));
  CHECK_EQ(error_code(g.result("late")), "unavailable");
  CHECK(!n.model_busy());
}

TEST(model_worker_reconcile_does_not_wait_for_pull) {
  MockGateway g; MockOllama o;
  slow_pull(o, 75);
  Config c = worker_cfg(g, o);
  c.max_loaded_models = 1;  // so two loaded models are over the cap
  Node n(c);
  n.start_model_worker();
  n.cycle();
  g.push(pull_cmd("p"));
  n.cycle();
  CHECK(wait_until([&] { return o.pulls.load() == 1; }));  // past its policy check, holding the model lock
  {
    std::lock_guard<std::mutex> lk(o.mu);
    o.loaded.push_back({"llama3.2:1b", D1, 1000, 2000});
    o.loaded.push_back({"llama3.2:3b", D2, 1000, 2000});
  }
  auto t0 = std::chrono::steady_clock::now();
  n.cycle();  // reconcile skips this round instead of waiting for the pull
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(1));
  CHECK(g.result("p").empty());
  CHECK_EQ(o.loaded_count(), 2u);
  CHECK(n.wait_model_idle(10));
  n.reconcile();
  CHECK_EQ(o.loaded_count(), 1u);
}

// ---- run_job / cancel_run forwarding to a p2psandbox runner (src/sandbox.cpp) ----
// Security coverage: deny by default without sandbox_socket; DISABLED and the mode's origin rule refuse; a
// public-network job needs serve_public_network while cancel_run does not; the signed envelope reaches the runner
// unchanged; one job at a time; workspace snapshots are refused (not advertised); inputs by reference (inputs_v1) are
// checked before any download, fetched with the session token and grant, checked by size and SHA-256, retried on a
// busy gateway and passed to the runner, while a changed or revoked input never reaches it; oversized,
// non-JSON and unknown-code runner answers become fixed errors; an unreachable runner is "unavailable"; a bad
// sandbox_socket is a config error. Unix sockets only.
#ifndef _WIN32
namespace {
const char* kRunnerInfo = R"({"runner_version": "test", "network": "none", "features": ["inputs_v1"], "platform": {"capabilities_version": 1}})";
// A p2psandbox stand-in on a Unix socket: records each POST body and answers from `reply` (status, raw body); `hold`
// blocks POST answers until released.
struct FakeRunner {
  httplib::Server s;
  std::thread th;
  std::string dir, sock;
  std::mutex mu;
  std::condition_variable cv;
  bool hold = false;
  std::vector<std::pair<std::string, json>> seen;
  std::map<std::string, std::pair<int, std::string>> reply;
  FakeRunner() {
    // Short folder: a Unix socket path is at most about 100 bytes.
    char tmpl[] = "/tmp/sbxXXXXXX";
    dir = ::mkdtemp(tmpl);
    sock = dir + "/s.sock";
    reply["/v1/sandbox/run"] = {200, R"({"ok": true, "evidence": {"status": "succeeded"}, "artifact_zip_b64": "UEs="})"};
    reply["/v1/sandbox/cancel"] = {200, R"({"ok": true, "cancelled": true})"};
    s.Get("/v1/sandbox/info", [](const httplib::Request&, httplib::Response& r) { r.set_content(kRunnerInfo, "application/json"); });
    auto post = [this](const httplib::Request& q, httplib::Response& r) {
      std::unique_lock<std::mutex> g(mu);
      seen.push_back({q.path, json::parse(q.body, nullptr, false)});
      cv.wait(g, [this] { return !hold; });
      auto rep = reply[q.path];
      r.status = rep.first;
      r.set_content(rep.second, "application/json");
    };
    s.Post("/v1/sandbox/run", post);
    s.Post("/v1/sandbox/cancel", post);
    s.set_address_family(AF_UNIX);
    th = std::thread([this] { s.listen(sock, 80); });
    s.wait_until_ready();
  }
  ~FakeRunner() {
    set_hold(false);
    s.stop();
    if (th.joinable()) th.join();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
  void set_hold(bool on) { { std::lock_guard<std::mutex> g(mu); hold = on; } cv.notify_all(); }
  void set_reply(const std::string& route, int status, const std::string& body) { std::lock_guard<std::mutex> g(mu); reply[route] = {status, body}; }
  size_t seen_count() { std::lock_guard<std::mutex> g(mu); return seen.size(); }
};
json job_cmd(const std::string& id, const std::string& job, json extra = json::object()) {
  json b = {{"job_id", job}, {"wall_s", 30}, {"steps", json::array({{{"argv", json::array({"true"})}}})}};
  for (auto& [k, v] : extra.items()) b[k] = v;
  return {{"command_id", id}, {"type", "run_job"}, {"run_job", b}};
}
json cancel_cmd(const std::string& id, json extra = json::object()) {
  extra["job_id"] = "j1";
  return {{"command_id", id}, {"type", "cancel_run"}, {"cancel_run", extra}};
}
std::string error_msg(const json& r) { return r.contains("error") ? st(r["error"], "message") : ""; }
}  // namespace

TEST(sandbox_capabilities_and_forwarding_unchanged) {
  MockGateway g; MockOllama o; FakeRunner r;
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  CHECK(g.caps.back()["sandbox"]["network"] == "none");
  CHECK(g.caps.back()["sandbox"]["node_features"] == json::array({"inputs_v1"}));
  g.push(job_cmd("r1", "j1"));
  json sent = g.queue.back();
  n.cycle();
  n.wait_sandbox();
  json res = g.result("r1");
  CHECK(is_ok(res));
  CHECK(res["result"] == json({{"evidence", {{"status", "succeeded"}}}, {"artifact_zip_b64", "UEs="}}));
  CHECK_EQ(r.seen[0].first, std::string("/v1/sandbox/run"));
  CHECK(r.seen[0].second == json({{"envelope", sent}}));
  g.push(cancel_cmd("c1"));
  n.cycle();
  n.wait_sandbox();
  CHECK(g.result("c1") == json({{"command_id", "c1"}, {"ok", true}, {"result", {{"cancelled", true}}}}));
  CHECK_EQ(r.seen[1].first, std::string("/v1/sandbox/cancel"));
}

TEST(sandbox_refusals) {
  MockGateway g; MockOllama o; FakeRunner r;
  {
    Node off(make_cfg(g, o));
    off.cycle();
    CHECK(!g.caps.back().contains("sandbox"));
    g.push(job_cmd("a", "j1"));
    g.push(cancel_cmd("b"));
    off.cycle();
    CHECK(g.result("a")["error"] == json({{"code", "permission_denied"}, {"message", "sandbox_disabled"}}));
    CHECK_EQ(error_msg(g.result("b")), std::string("sandbox_disabled"));
  }
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  {
    Config d = c;
    d.mode = "DISABLED";
    Node n(d);
    n.cycle();
    g.push(job_cmd("x", "j1"));
    n.cycle();
    CHECK_EQ(error_msg(g.result("x")), std::string("disabled"));
  }
  c.mode = "ADMIN_ONLY";
  Node n(c);
  n.cycle();
  g.push(job_cmd("o", "j1", {{"origin", "owner"}}));
  g.push(job_cmd("none", "j1"));
  g.push(job_cmd("p", "j1", {{"origin", "public_network"}}));  // serve_public_network is off
  g.push(job_cmd("w", "j1", {{"origin", "admin"}, {"workspace", {{"project_id", "p"}}}}));
  n.cycle();
  for (const char* id : {"o", "none", "p"}) CHECK_EQ(error_msg(g.result(id)), std::string("origin_denied"));
  CHECK_EQ(error_code(g.result("w")), std::string("failed_precondition"));
  CHECK_EQ(r.seen_count(), 0u);  // nothing reached the runner
  // cancel_run is not subject to the public-network opt-in (it starts no work)
  g.push(cancel_cmd("pc", {{"origin", "public_network"}}));
  n.cycle();
  n.wait_sandbox();
  CHECK(is_ok(g.result("pc")));
}

TEST(sandbox_one_job_at_a_time) {
  MockGateway g; MockOllama o; FakeRunner r;
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  r.set_hold(true);
  g.push(job_cmd("r1", "j1"));
  n.cycle();
  CHECK(wait_until([&] { return r.seen_count() == 1; }));
  g.push(job_cmd("r2", "j2"));
  n.cycle();
  CHECK(g.result("r2")["error"] == json({{"code", "resource_exhausted"}, {"message", "sandbox busy"}}));
  r.set_hold(false);
  n.wait_sandbox();
  CHECK(is_ok(g.result("r1")));
  g.push(job_cmd("r3", "j3"));  // the flag is clear again
  n.cycle();
  n.wait_sandbox();
  CHECK(is_ok(g.result("r3")));
}

TEST(sandbox_answers_bounded_and_codes_allow_listed) {
  MockGateway g; MockOllama o; FakeRunner r;
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  std::string long_msg = json({{"ok", false}, {"error", {{"code", "evil_code"}, {"message", std::string(300, 'x')}}}}).dump();
  struct Case { int status; std::string body, code, msg; };
  std::vector<Case> cases = {{200, "not json", "internal", "sandbox answer invalid"},
                             {200, "[1]", "internal", "sandbox answer invalid"},
                             {400, long_msg, "internal", "sandbox refused the job"},
                             {403, R"({"ok": false, "error": {"code": "replay", "message": "replay"}})", "replay", "replay"}};
  for (size_t i = 0; i < cases.size(); i++) {
    r.set_reply("/v1/sandbox/run", cases[i].status, cases[i].body);
    std::string id = "r" + std::to_string(i);
    g.push(job_cmd(id, "j" + std::to_string(i)));
    n.cycle();
    n.wait_sandbox();
    CHECK(g.result(id)["error"] == json({{"code", cases[i].code}, {"message", cases[i].msg}}));
  }
  r.set_reply("/v1/sandbox/run", 200, json({{"ok", true}, {"evidence", std::string(200, 'y')}}).dump());
  SandboxClient small(r.sock);
  small.max_run = 64;
  bool too_big = false;
  try { small.run(json::object(), 5); } catch (const SandboxError& e) { too_big = e.code == "internal" && std::string(e.what()) == "sandbox answer too large"; }
  CHECK(too_big);
}

TEST(sandbox_unreachable_runner) {
  MockGateway g; MockOllama o; FakeRunner r;
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.dir + "/missing.sock";
  Node n(c);
  n.cycle();
  CHECK(!g.caps.back().contains("sandbox"));
  g.push(job_cmd("r", "j1"));
  n.cycle();
  n.wait_sandbox();
  CHECK(g.result("r")["error"] == json({{"code", "unavailable"}, {"message", "sandbox unreachable"}}));
}

TEST(sandbox_node_destroyed_while_job_runs) {
  // ~Node must not wait an hour for a forwarded job, nor leave the job thread a dangling Node pointer.
  MockGateway g; MockOllama o; FakeRunner r;
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  {
    Node n(c);
    n.cycle();
    r.set_hold(true);
    g.push(job_cmd("r1", "j1"));
    n.cycle();
    CHECK(wait_until([&] { return r.seen_count() == 1; }));
  }
  r.set_hold(false);  // the detached thread gets its answer and must not post through the destroyed Node
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  CHECK(!g.result("r1").contains("ok"));
}

TEST(sandbox_config_and_wall_timeout) {
  for (const std::string& bad : std::vector<std::string>{R"("relative.sock")", "\"/" + std::string(100, 'a') + "\"", "5", R"("/a\u0000b")"}) {
    bool threw = false;
    try { parse_config(R"({"node_name":"t","gateway_url":"http://127.0.0.1:1","gateway_id":"gw-1","gateway_public_key_hex":")" + D1 + R"(","sandbox_socket":)" + bad + "}"); } catch (...) { threw = true; }
    CHECK(threw);
  }
  Config c = parse_config(R"({"node_name":"t","gateway_url":"http://127.0.0.1:1","gateway_id":"gw-1","gateway_public_key_hex":")" + D1 + R"(","sandbox_socket":"/run//p2p/./x/../s.sock"})");
  CHECK_EQ(c.sandbox_socket, std::string("/run/p2p/s.sock"));
  CHECK_EQ(wall_timeout_s({{"wall_s", 60}}), 90.0);
  for (const json& bad : {json(), json(0), json(-1), json(3601), json(true), json("60")}) CHECK_EQ(wall_timeout_s({{"wall_s", bad}}), 3630.0);
}
// ---- inputs by reference (inputs_v1) ----
namespace {
const std::string kGrant(64, 'a');
std::string fid(int i) {
  std::string s = std::to_string(i);
  return std::string(32 - s.size(), '0') + s;
}
std::string sha_of(const std::string& s) { return sha256_hex(std::vector<uint8_t>(s.begin(), s.end())); }
std::string b64_of(const std::string& s) { return base64_encode(std::vector<uint8_t>(s.begin(), s.end())); }
// One signed input entry for `data` served as file `i`, with `over` replacing fields.
json input_ref(int i, const std::string& data, json over = json::object()) {
  json v = {{"path", "in/f" + std::to_string(i)}, {"sha256", sha_of(data)}, {"bytes", data.size()}, {"file_id", fid(i)}};
  for (auto& [k, x] : over.items()) v[k] = x;
  return v;
}
void serve_files(MockGateway& g, const std::map<int, std::string>& f) {
  std::lock_guard<std::mutex> lk(g.mu);
  for (auto& [i, b] : f) g.files[fid(i)] = b;
  g.file_grant = kGrant;
}
size_t file_request_count(MockGateway& g) { std::lock_guard<std::mutex> lk(g.mu); return g.file_requests.size(); }
json with_inputs(json inputs, const std::string& grant, json extra = json::object()) {
  extra["inputs"] = std::move(inputs);
  extra["input_grant"] = grant;
  return extra;
}
}  // namespace

TEST(sandbox_inputs_downloaded_checked_and_passed) {
  MockGateway g; MockOllama o; FakeRunner r;
  serve_files(g, {{1, "hello"}, {2, ""}});
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  g.push(job_cmd("r1", "j1", with_inputs(json::array({input_ref(1, "hello"), input_ref(2, "")}), kGrant)));
  json sent = g.queue.back();
  n.cycle();
  n.wait_sandbox();
  CHECK(is_ok(g.result("r1")));
  CHECK(r.seen[0].second == json({{"envelope", sent}, {"input_data", json::array({b64_of("hello"), ""})}}));
  std::lock_guard<std::mutex> lk(g.mu);
  CHECK(g.file_requests == (std::vector<std::pair<std::string, std::string>>{{fid(1), kGrant}, {fid(2), kGrant}}));
}

TEST(sandbox_changed_or_revoked_input_never_reaches_the_runner) {
  MockGateway g; MockOllama o; FakeRunner r;
  serve_files(g, {{1, "hello"}, {3, "hello!"}});
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  std::vector<std::pair<std::string, json>> cases = {
      {"digest", with_inputs(json::array({input_ref(1, "hello", {{"sha256", D2}})}), kGrant)},
      {"bigger", with_inputs(json::array({input_ref(3, "hello")}), kGrant)},
      {"grant", with_inputs(json::array({input_ref(1, "hello")}), D3)},
      {"gone", with_inputs(json::array({input_ref(9, "hello")}), kGrant)}};
  for (auto& [id, extra] : cases) {
    g.push(job_cmd(id, "j-" + id, extra));
    n.cycle();
    n.wait_sandbox();
    CHECK(g.result(id)["error"] == json({{"code", "aborted"}, {"message", "a run input changed or is no longer granted"}}));
  }
  { std::lock_guard<std::mutex> lk(g.mu); g.file_status = {500}; }
  g.push(job_cmd("e", "je", with_inputs(json::array({input_ref(1, "hello")}), kGrant)));
  n.cycle();
  n.wait_sandbox();
  CHECK(g.result("e")["error"] == json({{"code", "unavailable"}, {"message", "run inputs could not be downloaded"}}));
  CHECK_EQ(r.seen_count(), 0u);
}

TEST(sandbox_busy_gateway_retried_then_given_up) {
  MockGateway g; MockOllama o; FakeRunner r;
  serve_files(g, {{1, "x"}});
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.input_retry_wait_s = 0.03;
  n.cycle();
  json in = json::array({input_ref(1, "x")});
  { std::lock_guard<std::mutex> lk(g.mu); g.file_status = {503, 429}; }
  g.push(job_cmd("ok", "j1", with_inputs(in, kGrant)));
  n.cycle();
  n.wait_sandbox();
  CHECK(is_ok(g.result("ok")));
  CHECK_EQ(file_request_count(g), 3u);
  { std::lock_guard<std::mutex> lk(g.mu); g.file_requests.clear(); g.file_status = {503, 503, 503, 503, 503, 503}; }
  g.push(job_cmd("busy", "j2", with_inputs(in, kGrant)));
  n.cycle();
  n.wait_sandbox();
  CHECK(g.result("busy")["error"] == json({{"code", "unavailable"}, {"message", "run inputs could not be downloaded"}}));
  CHECK_EQ(file_request_count(g), 5u);
  CHECK_EQ(r.seen_count(), 1u);
}

TEST(sandbox_bad_input_lists_refused_before_any_download) {
  MockGateway g; MockOllama o; FakeRunner r;
  json one = {{"path", "a"}, {"sha256", std::string(64, '0')}, {"bytes", 1}, {"file_id", fid(1)}};
  auto with = [&](const char* k, json v) { json x = one; x[k] = std::move(v); return x; };
  json many = json::array();
  for (int i = 0; i < 257; i++) many.push_back(one);
  std::vector<std::pair<json, std::string>> cases = {
      {{{"inputs", "x"}, {"input_grant", kGrant}}, "inputs must be a list of at most 256"},
      {with_inputs(many, kGrant), "inputs must be a list of at most 256"},
      {{{"inputs", json::array({one})}}, "input_grant is invalid"},
      {with_inputs(json::array({one}), std::string(64, 'A')), "input_grant is invalid"},
      {with_inputs(json::array({5}), kGrant), "inputs[] must be objects"},
      {with_inputs(json::array({with("bytes", -1)}), kGrant), "inputs[].bytes is invalid"},
      {with_inputs(json::array({with("bytes", 1.5)}), kGrant), "inputs[].bytes is invalid"},
      {with_inputs(json::array({with("bytes", "1")}), kGrant), "inputs[].bytes is invalid"},
      {with_inputs(json::array({with("sha256", std::string(63, '0'))}), kGrant), "inputs[] has an invalid sha256 or file_id"},
      {with_inputs(json::array({with("file_id", "../x")}), kGrant), "inputs[] has an invalid sha256 or file_id"},
      {with_inputs(json::array({with("bytes", 40u << 20), with("bytes", 40u << 20)}), kGrant), "inputs are larger than this node accepts"}};
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  for (size_t i = 0; i < cases.size(); i++) {
    std::string id = "b" + std::to_string(i);
    g.push(job_cmd(id, "j" + std::to_string(i), cases[i].first));
    n.cycle();
    CHECK(g.result(id)["error"] == json({{"code", "invalid_argument"}, {"message", cases[i].second}}));
  }
  CHECK_EQ(file_request_count(g), 0u);
  CHECK_EQ(r.seen_count(), 0u);
}

TEST(sandbox_no_or_empty_inputs_need_no_grant) {
  MockGateway g; MockOllama o; FakeRunner r;
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  g.push(job_cmd("e", "j1", {{"inputs", json::array()}}));
  n.cycle();
  n.wait_sandbox();
  g.push(job_cmd("n", "j2", {{"inputs", nullptr}}));
  n.cycle();
  n.wait_sandbox();
  CHECK(is_ok(g.result("e")));
  CHECK(is_ok(g.result("n")));
  CHECK_EQ(r.seen_count(), 2u);
  for (auto& s : r.seen) CHECK(!s.second.contains("input_data"));
}

TEST(sandbox_expired_session_registers_again) {
  MockGateway g; MockOllama o; FakeRunner r;
  serve_files(g, {{1, "x"}});
  Config c = make_cfg(g, o);
  c.sandbox_socket = r.sock;
  Node n(c);
  n.cycle();
  { std::lock_guard<std::mutex> lk(g.mu); g.file_status = {401}; }
  g.push(job_cmd("x", "j1", with_inputs(json::array({input_ref(1, "x")}), kGrant)));
  n.cycle();
  n.wait_sandbox();
  CHECK(g.result("x")["error"] == json({{"code", "unavailable"}, {"message", "gateway session expired"}}));
  CHECK(!n.registered());
  int before = g.hellos.load();
  n.cycle();
  CHECK(n.registered());
  CHECK_EQ(g.hellos.load(), before + 1);
  CHECK_EQ(r.seen_count(), 0u);
}
#endif

// ---------------------------------------------------------------------------------------------------------------------
// Idle-time self-training (ADR-023 slice S2b; NODE-SPEC 3.2 and 10): the node's gate, idle report and eval_job worker
// against the mock gateway and mock Ollama. The pure parts are in tests/selftrain.cpp.
// SECURITY: these pin the fail-closed behaviour: nothing runs unless the operator opted in and the node itself is
// idle_ready, an eval never loads a model, and real work always wins (CWE-400, CWE-636, NIST AC-3).
// ---------------------------------------------------------------------------------------------------------------------
namespace {
json eval_cmd(const std::string& id, const std::string& digest, uint64_t max_tokens, const std::vector<std::pair<std::string, std::string>>& tasks) {
  json t = json::array();
  for (auto& x : tasks) t.push_back({{"id", x.first}, {"prompt", x.second}});
  return {{"command_id", id}, {"type", "eval_job"}, {"eval_job", {{"job_id", "ej1"}, {"model_digest", digest}, {"max_tokens", max_tokens}, {"tasks", t}}}};
}
json basic_eval(const std::string& id) { return eval_cmd(id, D1, 32, {{"a1", "What is 2+2?"}}); }
std::string err_msg(const json& r) { return r.contains("error") ? st(r["error"], "message") : ""; }
std::pair<std::string, std::string> err_of(const json& r) { return {error_code(r), err_msg(r)}; }
using SP = std::pair<std::string, std::string>;
// The idle-eval generations the mock received (prompts other than the run_inference ones the tests send).
std::vector<json> eval_gens(MockOllama& o) {
  std::vector<json> out;
  for (auto& b : o.generate_bodies())
    if (b.contains("options") && b["options"].contains("seed")) out.push_back(b);
  return out;
}
// Host readings the tests control: unplugged or not, and the CPU reading while an eval runs.
struct Host {
  std::atomic<bool> battery{false}, busy_cpu_while_eval{false};
};
// A node opted in for eval jobs with llama3.2:1b loaded and every host reading idle; no settling period.
struct StNode {
  MockGateway g;
  MockOllama o;
  std::shared_ptr<Host> host = std::make_shared<Host>();
  std::unique_ptr<Node> n;
  explicit StNode(const std::function<void(Config&)>& tweak = nullptr) {
    Config c = make_cfg(g, o);
    c.self_training.enabled = true;
    c.self_training.idle_after_s = 0;  // no settling period (the config parser's minimum is 60 s)
    c.self_training.allow_gpu_with_loaded_models = true;  // the mock host reports no GPU figure
    if (tweak) tweak(c);
    n.reset(new Node(c));
    auto h = host;
    n->probe_hook = [h](IdleProbe& p) {
      p.cpu_util_pct = p.idle_work_busy && h->busy_cpu_while_eval ? 100 : 0;
      p.ram_util_pct = 0;
      p.temp_c = 0;
      p.user_input_known = false;
      p.on_battery = h->battery ? BATTERY_YES : BATTERY_NO;
    };
    o.set_loaded({{"llama3.2:1b", D1, 1000, 2000}});
    n->cycle();
  }
  // Sends one command and waits for its command_result.
  json send(const json& cmd, double wait_s = 10) {
    g.push(cmd);
    n->cycle();
    std::string id = cmd["command_id"];
    CHECK(wait_until([&] { return !g.result(id).empty(); }, wait_s));
    return g.result(id);
  }
  // Starts an eval whose answer takes seconds and waits until the backend is working on it.
  void slow_eval(const std::string& id, const std::vector<std::pair<std::string, std::string>>& tasks) {
    o.chunk_delay_ms = 50;
    g.push(eval_cmd(id, D1, 64, tasks));
    n->cycle();
    CHECK(wait_until([&] { return n->eval_busy() && !eval_gens(o).empty(); }));
  }
};
}  // namespace

// The stoppable stream under the eval worker (StreamAbort, src/http.cpp), against a plain local server that answers
// with 50 JSON lines in one write.
namespace {
struct LineServer {
  httplib::Server s;
  std::atomic<int> requests{0};
  int port = 0;
  std::thread th;
  LineServer() {
    s.Post("/s", [this](const httplib::Request&, httplib::Response& r) {
      requests++;
      std::string body;
      for (int i = 0; i < 50; i++) body += "{\"n\":" + std::to_string(i) + "}\n";
      r.set_content(body, "application/x-ndjson");
    });
    port = s.bind_to_any_port("127.0.0.1");
    th = std::thread([this] { s.listen_after_bind(); });
    s.wait_until_ready();
  }
  ~LineServer() { s.stop(); th.join(); }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port); }
};
// Runs one stream and returns whether it ended as aborted.
bool stream_aborted(HttpClient& c, StreamAbort& ab, const std::function<bool(const json&)>& f) {
  try {
    c.stream("/s", json::object(), f, &ab);
  } catch (const HttpErr& e) {
    return std::string(e.what()) == "aborted";
  }
  return false;
}
}  // namespace

TEST(self_training_stream_abort_before_the_call_sends_nothing) {
  LineServer srv;
  HttpClient c(srv.url(), 10);
  StreamAbort ab;
  ab.abort();
  int lines = 0;
  CHECK(stream_aborted(c, ab, [&](const json&) { lines++; return true; }));
  CHECK_EQ(lines, 0);
  CHECK_EQ(srv.requests.load(), 0);  // SECURITY: an eval stopped before its request never reaches the backend
  // The same request without a stop goes through, so the server is not the reason.
  StreamAbort fresh;
  CHECK(!stream_aborted(c, fresh, [&](const json&) { lines++; return true; }));
  CHECK_EQ(lines, 50);
}

TEST(self_training_stream_abort_delivers_no_further_line) {
  LineServer srv;
  HttpClient c(srv.url(), 10);
  StreamAbort ab;
  int lines = 0;
  // The first line stops the stream; the other 49 arrived in the same read and must not reach the callback.
  CHECK(stream_aborted(c, ab, [&](const json&) { lines++; ab.abort(); return true; }));
  CHECK_EQ(lines, 1);
  CHECK(ab.aborted());
}

namespace p2p {
// Sets the abort flag the way abort() does but leaves the socket alone, so the read is not woken: what a shutdown does
// on Windows, where it does not wake a blocked read. On Linux the real abort() would wake it and hide the poll.
struct StreamAbortTestAccess {
  static void flag_only(StreamAbort& a) {
    std::lock_guard<std::mutex> g(a.mu_);
    a.aborted_ = true;
  }
};
}  // namespace p2p

namespace {
// A backend that takes the request and stays silent until it is released (at most 3 s).
struct SilentServer {
  httplib::Server s;
  std::atomic<int> requests{0};
  std::atomic<bool> release{false};
  int port = 0;
  std::thread th;
  SilentServer() {
    s.Post("/s", [this](const httplib::Request&, httplib::Response& r) {
      requests++;
      for (int i = 0; i < 300 && !release; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
      r.set_content("{\"n\":0}\n", "application/x-ndjson");
    });
    port = s.bind_to_any_port("127.0.0.1");
    th = std::thread([this] { s.listen_after_bind(); });
    s.wait_until_ready();
  }
  ~SilentServer() {
    release = true;
    s.stop();
    th.join();
  }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port); }
};
}  // namespace

TEST(self_training_stream_abort_is_seen_without_a_wake) {
  // SECURITY: stopping idle work must not depend on the platform waking the read (NODE-SPEC 3.2, CWE-400). The
  // client is set up like every Ollama client (address policy on), which is the path the eval worker uses.
  SilentServer srv;
  HttpClient c(srv.url(), 10, {}, AddrPolicy{true, false});
  StreamAbort ab;
  std::atomic<bool> done{false}, aborted{false};
  std::thread th([&] {
    aborted = stream_aborted(c, ab, [](const json&) { return true; });
    done = true;
  });
  struct Joiner {
    std::thread& t;
    ~Joiner() { if (t.joinable()) t.join(); }  // also when a CHECK ends the test early (the server answers in <= 3 s)
  } joiner{th};
  CHECK(wait_until([&] { return srv.requests.load() == 1; }));
  auto t0 = std::chrono::steady_clock::now();
  StreamAbortTestAccess::flag_only(ab);
  CHECK(wait_until([&] { return done.load(); }));
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(1000));
  th.join();
  CHECK(aborted.load());
}

TEST(self_training_disabled_node_reports_nothing_and_refuses_idle_work) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1000, 2000}});
  Node n(make_cfg(g, o));
  n.cycle();
  CHECK_EQ(json(g.last_caps()["self_training"]), (json{{"enabled", false}}));
  json hb = g.heartbeat_status();
  CHECK(hb.is_object() && !hb.contains("idle_ready") && !hb.contains("idle_blocked_by"));
  for (const char* t : {"eval_job", "train_job"}) {
    std::string id = std::string("d-") + t;
    g.push({{"command_id", id}, {"type", t}, {t, json::object()}});
    n.cycle();
    CHECK(wait_until([&] { return !g.result(id).empty(); }));
    CHECK(err_of(g.result(id)) == SP("permission_denied", "self_training_disabled"));
  }
  CHECK(eval_gens(o).empty());
  CHECK_EQ(json(n.status()["self_training"]["enabled"]), false);
}

TEST(self_training_enabled_node_reports_caps_heartbeat_and_status) {
  StNode t;
  CHECK_EQ(json(t.g.last_caps()["self_training"]), (json{{"enabled", true}, {"kinds", {"eval"}}, {"windows", json::array()}, {"max_minutes_per_day", 180},
                                                   {"max_gpu_util_pct", 10}, {"preempt_s", 10}}));
  json hb = t.g.heartbeat_status();
  CHECK_EQ(hb["idle_ready"], true);
  CHECK_EQ(hb["idle_blocked_by"], json::array());
  t.host->battery = true;
  t.n->cycle();
  hb = t.g.heartbeat_status();
  CHECK_EQ(hb["idle_ready"], false);
  CHECK_EQ(hb["idle_blocked_by"], json::array({"on_battery"}));
  json s = t.n->status()["self_training"];
  CHECK_EQ(s, (json{{"enabled", true}, {"idle_ready", false}, {"idle_blocked_by", {"on_battery"}}, {"minutes_used_today", 0.0}}));
  // train_job is refused by the gate: only eval is listed.
  json r = t.send({{"command_id", "tj"}, {"type", "train_job"}, {"train_job", json::object()}});
  CHECK(err_of(r) == SP("permission_denied", "self_training_disabled"));
}

TEST(self_training_public_network_gate_comes_first) {
  StNode t;
  json c = basic_eval("pn");
  c["eval_job"]["origin"] = "public_network";
  CHECK(err_of(t.send(c)) == SP("permission_denied", "origin_denied"));
  CHECK(eval_gens(t.o).empty());
}

TEST(self_training_invalid_bodies_are_refused) {
  StNode t;
  std::vector<json> bad = {eval_cmd("b1", "XYZ", 32, {{"a1", "x"}}), eval_cmd("b2", D1, 0, {{"a1", "x"}}), eval_cmd("b3", D1, 257, {{"a1", "x"}}),
                           eval_cmd("b4", D1, 32, {}), eval_cmd("b5", D1, 32, {{"A1", "x"}}), eval_cmd("b6", D1, 32, {{"a1", ""}}),
                           eval_cmd("b7", D1, 32, {{"a1", "x"}, {"a1", "y"}}), eval_cmd("b8", D1, 32, {{"a1", std::string(1001, 'x')}})};
  std::vector<std::pair<std::string, std::string>> many;
  for (int i = 0; i < 17; i++) many.push_back({"t" + std::to_string(i), "x"});
  bad.push_back(eval_cmd("b9", D1, 32, many));
  json not_obj = {{"command_id", "b10"}, {"type", "eval_job"}, {"eval_job", "x"}};
  bad.push_back(not_obj);
  for (auto& c : bad) CHECK(err_of(t.send(c)) == SP("invalid_argument", "invalid eval_job"));
  CHECK(eval_gens(t.o).empty());
}

TEST(self_training_eval_job_preconditions_in_order) {
  {
    StNode t([](Config& c) { c.mode = "DISABLED"; });
    CHECK(err_of(t.send(basic_eval("p1"))) == SP("permission_denied", "disabled"));
  }
  StNode t([](Config& c) { c.allowed_models = {"llama3.2:3b"}; });
  CHECK(err_of(t.send(eval_cmd("p2", std::string(64, 'f'), 8, {{"a1", "x"}}))) == SP("not_found", "model not found"));
  CHECK(err_of(t.send(basic_eval("p3"))) == SP("permission_denied", "model_not_allowed"));
  // llama3.2:3b is allowed but not loaded: an eval never loads a model.
  CHECK(err_of(t.send(eval_cmd("p4", D2, 8, {{"a1", "x"}}))) == SP("failed_precondition", "model_not_loaded"));
  CHECK_EQ(t.o.loaded_count(), 1u);
  t.o.set_loaded({{"llama3.2:3b", D2, 1000, 2000}});
  t.host->battery = true;
  CHECK(err_of(t.send(eval_cmd("p5", D2, 8, {{"a1", "x"}}))) == SP("resource_exhausted", "not_idle"));
  CHECK(eval_gens(t.o).empty());
}

TEST(self_training_backend_down_is_unavailable) {
  StNode t;
  t.o.s.stop();  // Ollama gone: the tag list cannot be read
  if (t.o.th.joinable()) t.o.th.join();
  CHECK(err_of(t.send(basic_eval("bd"))) == SP("unavailable", "backend unavailable"));
}

TEST(self_training_eval_job_runs_and_returns_the_answers) {
  StNode t;
  json r = t.send(eval_cmd("ok", D1, 16, {{"a1", "What is 2+2?"}, {"b2", "Name a colour."}}));
  CHECK(is_ok(r));
  json e = r["eval"];
  CHECK_EQ(e["model_digest"], D1);
  CHECK_EQ(e["outputs"], json::array({json{{"id", "a1"}, {"text", "echo:What is 2+2?"}}, json{{"id", "b2"}, {"text", "echo:Name a colour."}}}));
  CHECK(e["duration_ms"].is_number_integer());
  auto gens = eval_gens(t.o);
  CHECK_EQ(gens.size(), 2u);
  // Temperature 0 and a fixed seed (repeatable for grading), the token cap, and the loaded model kept as it was.
  CHECK_EQ(gens[0]["options"], (json{{"num_predict", 16}, {"temperature", 0}, {"seed", 42}}));
  CHECK_EQ(gens[0]["keep_alive"], -1);
  CHECK_EQ(gens[0]["model"], "llama3.2:1b");
  CHECK(wait_until([&] { return !t.n->eval_busy(); }));
  // The time spent is booked against the daily budget.
  CHECK(t.n->idle().minutes() > 0);
}

TEST(self_training_answer_is_capped_without_splitting_a_character) {
  StNode t;
  std::string words;
  for (int i = 0; i < 300; i++) words += i ? " \xc3\xa9" : "\xc3\xa9";
  json r = t.send(eval_cmd("cap", D1, 256, {{"a1", words}}));
  CHECK(is_ok(r));
  std::string text = r["eval"]["outputs"][0]["text"];
  CHECK(text.size() <= EVAL_MAX_ANSWER_BYTES && text.size() >= EVAL_MAX_ANSWER_BYTES - 3);
  CHECK_EQ(text.rfind("echo:", 0), 0u);
  CHECK(!json::parse(json(text).dump(), nullptr, false).is_discarded());  // still well-formed text
}

TEST(self_training_one_eval_at_a_time_and_real_work_preempts_it) {
  StNode t;
  t.slow_eval("e1", {{"a1", many_words()}});
  // A second eval while one runs is refused, not queued.
  CHECK(err_of(t.send(basic_eval("e2"))) == SP("resource_exhausted", "busy"));
  // The heartbeat says why the node is not idle: its own idle job.
  t.n->cycle();
  json hb = t.g.heartbeat_status();
  CHECK_EQ(hb["idle_ready"], false);
  CHECK_EQ(hb["idle_blocked_by"], json::array({"idle_work"}));
  // Real work arrives: the eval yields at once and the inference job runs. Its answer takes about 1.5 s
  // (30 words, 50 ms each), longer than the node's 100 ms check, so the check sees it running.
  std::string real;
  for (int i = 0; i < 30; i++) real += i ? " w" : "w";
  auto t0 = std::chrono::steady_clock::now();
  t.g.push(run_cmd("r", "job1", D1, {{"prompt", real}}));
  t.n->cycle();
  CHECK(wait_until([&] { return !t.g.result("e1").empty(); }));
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(1500));
  CHECK(err_of(t.g.result("e1")) == SP("aborted", "preempted"));
  CHECK(wait_until([&] { return has_type(t.g.job_events("job1"), "completed"); }, 20));
}

TEST(self_training_eval_stops_when_an_idle_condition_is_lost) {
  StNode t;
  t.slow_eval("il", {{"a1", many_words()}});
  t.host->battery = true;
  CHECK(wait_until([&] { return !t.g.result("il").empty(); }, 4));
  CHECK(err_of(t.g.result("il")) == SP("aborted", "idle_lost"));
}

TEST(self_training_eval_does_not_stop_for_its_own_load) {
  StNode t;
  t.host->busy_cpu_while_eval = true;
  t.o.chunk_delay_ms = 10;
  std::string w;
  for (int i = 0; i < 250; i++) w += i ? " w" : "w";  // about 2.5 s: at least one full probe sees the CPU busy
  json r = t.send(eval_cmd("own", D1, 64, {{"a1", w}}));
  CHECK(is_ok(r));
}

TEST(self_training_eval_stops_when_its_model_is_unloaded) {
  StNode t;
  t.slow_eval("ul", {{"a1", "one two three"}, {"b2", "four"}});
  t.o.set_loaded({});
  CHECK(wait_until([&] { return !t.g.result("ul").empty(); }));
  CHECK(err_of(t.g.result("ul")) == SP("aborted", "model_unloaded"));
  CHECK_EQ(eval_gens(t.o).size(), 1u);  // the second prompt never went out: it would have loaded the model
}

TEST(self_training_per_task_deadline_ends_a_stalled_backend) {
  StNode t;
  t.n->eval_task_timeout_s = 0.5;
  t.o.hang_ms = 4000;
  auto t0 = std::chrono::steady_clock::now();
  json r = t.send(basic_eval("dl"));
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(2500));
  CHECK(err_of(r) == SP("unavailable", "backend unavailable"));
}

TEST(self_training_backend_error_is_unavailable) {
  StNode t;
  t.o.gen_status = 500;
  CHECK(err_of(t.send(basic_eval("be"))) == SP("unavailable", "backend unavailable"));
  CHECK(wait_until([&] { return !t.n->eval_busy(); }));
}

TEST(self_training_stops_reading_a_backend_that_ignores_the_token_cap) {
  StNode t;
  t.o.endless = true;
  json r = t.send(basic_eval("en"));
  CHECK(is_ok(r));
  // 80 x "word ": the answer is trimmed before the cut, not after it.
  CHECK_EQ(r["eval"]["outputs"][0]["text"].get<std::string>().size(), EVAL_MAX_ANSWER_BYTES);
  CHECK(wait_until([&] { return t.o.endless_ended.load(); }));
  CHECK(t.o.endless_sent < 64 * 1024);  // the node hung up long before the backend would have stopped
}

TEST(self_training_running_eval_ends_on_shutdown_and_does_not_hold_it) {
  StNode t;
  t.o.hang_ms = 4000;
  t.g.push(eval_cmd("sd", D1, 8, {{"a1", "hello"}}));
  t.n->cycle();
  CHECK(wait_until([&] { return t.n->eval_busy() && !eval_gens(t.o).empty(); }));
  auto t0 = std::chrono::steady_clock::now();
  t.n->stop();
  CHECK_EQ(t.n->run(false), 0);  // the loop ends at once and drain() runs
  CHECK(t.n->drained());
  CHECK(!t.n->eval_busy());
  // Seen on the 100 ms poll, not on the next full probe (2 s with the default preempt_s).
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(1500));
  CHECK(err_of(t.g.result("sd")) == SP("aborted", "shutdown"));
}

TEST(self_training_shutdown_gives_up_on_an_eval_stuck_in_a_slow_probe) {
  // A GPU vendor tool that hangs inside the eval's own idle probe: shutdown waits only its grace period for the eval,
  // as it does for jobs stuck in Ollama, instead of blocking until the tool returns (CWE-400).
  StNode t;
  t.n->set_shutdown_grace(0.3);
  auto caller = std::this_thread::get_id();
  auto stuck = std::make_shared<std::atomic<bool>>(false);
  t.n->probe_hook = [caller, stuck](IdleProbe& p) {
    p.cpu_util_pct = 0;
    p.ram_util_pct = 0;
    p.temp_c = 0;
    p.user_input_known = false;
    p.on_battery = BATTERY_NO;
    // The admission check runs on the test thread; the probe before the first prompt runs on the eval's own.
    if (std::this_thread::get_id() != caller) {
      *stuck = true;
      std::this_thread::sleep_for(std::chrono::seconds(2));
    }
  };
  t.g.push(basic_eval("sp"));
  t.n->cycle();
  CHECK(wait_until([&] { return stuck->load(); }));
  auto t0 = std::chrono::steady_clock::now();
  t.n->stop();
  CHECK_EQ(t.n->run(false), 0);
  CHECK(!t.n->drained());  // the stuck eval is reported as abandoned
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(1500));
  // Once the probe returns the eval sees the stop flag and frees its slot (~Node also joins it).
  CHECK(wait_until([&] { return !t.n->eval_busy(); }, 5));
}

// ---- The embed command (src/embed.cpp, NODE-SPEC 3.2 "Embeddings"); same cases as the Go node's embed_test.go, the
// Python node's tests/test_embed.py, the TypeScript node's test/embed.test.ts and the Rust node's tests. SECURITY
// tests: hostile inputs and backend answers (CWE-20, CWE-400, CWE-209), policy parity with run_inference (CWE-284)
// and the job slot.
namespace {
json embed_cmd(const std::string& id, json body) {
  if (!body.contains("request_id")) body["request_id"] = "em_" + id;
  if (!body.contains("model_digest")) body["model_digest"] = D1;
  return {{"command_id", id}, {"type", "embed"}, {"embed", body}};
}
std::vector<float> unpack(const json& s, size_t dims) {
  std::vector<uint8_t> b;
  CHECK(base64_decode(s.get<std::string>(), b));
  CHECK_EQ(b.size(), 4 * dims);
  std::vector<float> v(dims);
  for (size_t j = 0; j < dims; j++) {
    uint32_t u = 0;
    for (int k = 0; k < 4; k++) u |= (uint32_t)b[4 * j + k] << (8 * k);
    std::memcpy(&v[j], &u, 4);
  }
  return v;
}
size_t embed_calls(MockOllama& o) { std::lock_guard<std::mutex> g(o.mu); return o.embeds.size(); }
json embed_answer(MockGateway& g, Node& n, const json& c) {
  std::string id = c["command_id"];
  g.push(c);
  n.cycle();
  CHECK(wait_until([&] { return g.result(id).contains("ok"); }));
  n.wait_jobs();
  return g.result(id);
}
}  // namespace

TEST(embed_vectors) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}});
  Node n(make_cfg(g, o));
  n.cycle();
  CHECK(g.last_caps()["features"] == json::array({"embed_v1", "model_info_v1"}));
  CHECK(g.last_caps()["engines"] == json::array({json{{"kind", "ollama"}}}));  // NR-9: only the lane it serves
  json r = embed_answer(g, n, embed_cmd("e1", {{"input", {"hello", "hi"}}, {"dimensions", 3}, {"truncate", true}, {"options", {{"context_tokens", 2048}}}}));
  CHECK(is_ok(r));
  const json& e = r["embed"];
  CHECK(e["dims"] == 3);
  CHECK(e["prompt_eval_count"] == 2);
  CHECK(unpack(e["vectors_b64"][0], 3) == std::vector<float>({5, 0.5f, -1}));
  CHECK(unpack(e["vectors_b64"][1], 3)[0] == 2.0f);
  // The node sends the model by its own name and passes only the allowed options.
  json want = {{"model", "llama3.2:1b"}, {"input", {"hello", "hi"}}, {"truncate", true}, {"dimensions", 3}, {"options", {{"num_ctx", 2048}}}};
  { std::lock_guard<std::mutex> lk(o.mu); CHECK(o.embeds.back() == want); }
  CHECK_EQ(n.exec->active_jobs(), 0u);
}

TEST(embed_refusals) {
  MockGateway g; MockOllama o;
  o.tags.push_back({"random-model:1", std::string(64, 'f')});
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}, {"random-model:1", std::string(64, 'f'), 1, 10}});
  Node n(make_cfg(g, o));
  n.cycle();
  json many = json::array();
  for (size_t i = 0; i <= EMBED_MAX_INPUTS; i++) many.push_back("x");
  std::string large(EMBED_MAX_INPUT_BYTES + 1, 'a');
  std::vector<std::tuple<std::string, json, std::string>> cases = {
      {"bad-id", {{"request_id", "has space"}, {"input", {"a"}}}, "invalid_argument"},
      {"no-input", {{"input", json::array()}}, "invalid_argument"},
      {"string-input", {{"input", "a"}}, "invalid_argument"},
      {"empty-item", {{"input", {"a", ""}}}, "invalid_argument"},
      {"token-ids", {{"input", {1}}}, "invalid_argument"},
      {"too-many", {{"input", many}}, "invalid_argument"},
      {"too-large", {{"input", {large}}}, "invalid_argument"},
      {"dims", {{"input", {"a"}}, {"dimensions", 0}}, "invalid_argument"},
      {"dims-bool", {{"input", {"a"}}, {"dimensions", true}}, "invalid_argument"},
      {"dims-fraction", {{"input", {"a"}}, {"dimensions", 2.5}}, "invalid_argument"},
      {"truncate", {{"input", {"a"}}, {"truncate", "yes"}}, "invalid_argument"},
      {"not-loaded", {{"input", {"a"}}, {"model_digest", D2}}, "permission_denied"},
      {"not-allowed", {{"input", {"a"}}, {"model_digest", std::string(64, 'f')}}, "permission_denied"},
      {"public-net", {{"input", {"a"}}, {"origin", "public_network"}}, "permission_denied"},
      {"ctx", {{"input", {"a"}}, {"options", {{"context_tokens", 1e9}}}}, "invalid_argument"},
  };
  for (auto& [cid, body, code] : cases) {
    json r = embed_answer(g, n, embed_cmd(cid, body));
    if (error_code(r) != code) throw std::runtime_error("embed_refusals " + cid + ": " + r.dump());
  }
  CHECK_EQ(embed_calls(o), 0u);  // a refused embed never reaches the backend
}

TEST(embed_backend_answer_checked) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}});
  Node n(make_cfg(g, o));
  n.cycle();
  std::vector<std::tuple<std::string, json, int, std::string>> cases = {
      {"one vector for two inputs", {{"embeddings", {{1, 2}}}}, 0, "internal"},
      {"unequal lengths", {{"embeddings", {{1, 2}, {1}}}}, 0, "internal"},
      {"does not fit a float32", {{"embeddings", {{1e39, 2}, {1, 2}}}}, 0, "internal"},
      {"empty vectors", {{"embeddings", {json::array(), json::array()}}}, 0, "internal"},
      {"not a number", {{"embeddings", {{true, 2}, {1, 2}}}}, 0, "internal"},
      {"not a list", {{"embeddings", "x"}}, 0, "internal"},
      {"backend error", json(), 500, "unavailable"},
      {"fine", {{"embeddings", {{1, 2}, {3, 4}}}}, 0, ""},
  };
  int i = 0;
  for (auto& [name, reply, status, code] : cases) {
    { std::lock_guard<std::mutex> lk(o.mu); o.embed_reply = reply; o.embed_status = status; }
    json r = embed_answer(g, n, embed_cmd("b" + std::to_string(i++), {{"input", {"a", "b"}}}));
    bool good = code.empty() ? is_ok(r) && r["embed"]["dims"] == 2 && unpack(r["embed"]["vectors_b64"][1], 2) == std::vector<float>({3, 4})
                             : !is_ok(r) && error_code(r) == code;
    // SECURITY: the backend's error is not echoed (CWE-209).
    if (!good || r.dump().find("backend failure") != std::string::npos) throw std::runtime_error("embed backend " + name + ": " + r.dump());
    CHECK_EQ(n.exec->active_jobs(), 0u);
  }
}

TEST(embed_counts_as_job) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}});
  Config c = make_cfg(g, o);
  c.max_concurrent_jobs = 0;
  Node n(c);
  n.cycle();
  CHECK_EQ(error_code(embed_answer(g, n, embed_cmd("busy", {{"input", {"a"}}}))), "resource_exhausted");
  CHECK_EQ(embed_calls(o), 0u);
  n.exec->shutdown();
  CHECK_EQ(error_code(embed_answer(g, n, embed_cmd("late", {{"input", {"a"}}}))), "unavailable");
}

// ---- The model_info command (src/model_info.cpp, NODE-SPEC 3.2 "Model metadata"); same cases as the Go node's
// model_info_test.go and the other nodes' tests. SECURITY tests: the allow-list (CWE-20, CWE-116, CWE-200), policy
// parity with run_inference (CWE-284) and fixed error messages (CWE-209).
namespace {
json info_cmd(const std::string& id, json body) {
  if (!body.contains("request_id")) body["request_id"] = "mi_" + id;
  if (!body.contains("model_digest")) body["model_digest"] = D1;
  return {{"command_id", id}, {"type", "model_info"}, {"model_info", body}};
}
}  // namespace

TEST(model_info_record) {
  MockGateway g; MockOllama o;
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}});
  Node n(make_cfg(g, o));
  n.cycle();
  json r = embed_answer(g, n, info_cmd("i1", json::object()));
  CHECK(is_ok(r));
  const json& mi = r["model_info"];
  CHECK(mi["details"] == json({{"format", "gguf"}, {"family", "llama"}, {"families", {"llama"}}, {"parameter_size", "1.2B"},
                               {"quantization_level", "Q8_0"}}));
  CHECK(mi["model_info"] == json({{"general.architecture", "llama"}, {"general.parameter_count", 1235814432},
                                  {"llama.context_length", 131072}, {"llama.embedding_length", 2048}}));
  CHECK(mi["capabilities"] == json::array({"completion", "tools"}));
  CHECK_EQ(mi.size(), 3u);
  { std::lock_guard<std::mutex> lk(o.mu); CHECK(o.shows.back() == json({{"model", "llama3.2:1b"}})); }
}

TEST(model_info_refusals) {
  MockGateway g; MockOllama o;
  o.tags.push_back({"random-model:1", std::string(64, 'f')});
  o.set_loaded({{"llama3.2:1b", D1, 1, 10}, {"random-model:1", std::string(64, 'f'), 1, 10}});
  Node n(make_cfg(g, o));
  n.cycle();
  std::vector<std::tuple<std::string, json, std::string>> cases = {
      {"bad-id", {{"request_id", "has space"}}, "invalid_argument"},
      {"not-loaded", {{"model_digest", D2}}, "permission_denied"},
      {"not-allowed", {{"model_digest", std::string(64, 'f')}}, "permission_denied"},
      {"public-net", {{"origin", "public_network"}}, "permission_denied"},
  };
  for (auto& [cid, body, code] : cases) {
    json r = embed_answer(g, n, info_cmd(cid, body));
    if (error_code(r) != code) throw std::runtime_error("model_info_refusals " + cid + ": " + r.dump());
  }
  { std::lock_guard<std::mutex> lk(o.mu); o.show_status = 500; }
  json r = embed_answer(g, n, info_cmd("down", json::object()));
  CHECK(r["error"] == json({{"code", "unavailable"}, {"message", "backend unavailable"}}));
}

TEST(model_info_reduce_hostile) {
  json big = json::object();
  for (int i = 0; i < 40; i++) big["a" + std::to_string(10 + i) + ".context_length"] = i;
  json out = reduce_model_info({{"details", {{"format", "GGUF\n"}, {"family", std::string(33, 'a')}, {"parameter_size", "1e9"},
                                             {"families", "llama"}}},
                                {"model_info", big}, {"capabilities", {"vision", "vision", 3, "Tools"}}});
  CHECK(out["details"] == json::object());
  CHECK_EQ(out["model_info"].size(), 16u);
  CHECK(out["capabilities"] == json::array({"vision"}));
  json half = reduce_model_info({{"model_info", {{"llama.context_length", 1.5}, {"llama.block_count", -1}, {"x.vocab_size", true},
                                                 {"a.b.context_length", 1}}}});
  CHECK(half["model_info"] == json::object());
  for (const json& v : {json(), json("x"), json::array(), json(3)})
    CHECK(reduce_model_info(v) == json({{"details", json::object()}, {"model_info", json::object()}, {"capabilities", json::array()}}));
}

// ---- Instant pickup (node.cpp cycle and run, NODE-SPEC 4): the same cases as the Go node's run_hold_test.go.
// Security: a gateway that claims a hold but answers at once with nothing cannot make the node spin, and a held
// heartbeat does not delay shutdown (CWE-400, CWE-835).
namespace {
// Runs n.run(false) until `enough` heartbeats arrived, then stops the node; returns the seconds the run took.
double run_until_beats(MockGateway& g, Node& n, int enough) {
  auto t0 = std::chrono::steady_clock::now();
  {
    Runner run(n);
    CHECK(wait_until([&] { return g.heartbeats.load() >= enough; }, 10));
    n.stop();
    CHECK(run.wait(5));
    CHECK_EQ(run.code.load(), 0);
  }
  return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}
}  // namespace

TEST(run_asks_for_a_hold_and_skips_the_sleep) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  // Interval 1 s, holds of 600 ms (still at least half the interval: a real hold). Six held beats take about 3.6 s;
  // the broken behaviour (sleeping between beats) takes at least 6 s. The 5 s bound leaves about 1.4 s of slack, so a
  // loaded Windows PC no longer trips it (local-ci 2026-11-21: 0.2 s / 150 ms with a 1.15 s bound failed under the
  // 24 h soak while the code was correct).
  c.heartbeat_interval_s = 1.0;
  g.hold = true; g.hold_ms = 600;
  Node n(c);
  double took = run_until_beats(g, n, 6);
  {
    std::lock_guard<std::mutex> l(g.mu);
    for (auto& b : g.heartbeat_bodies) CHECK(b.contains("wait_ms") && b["wait_ms"] == 1000);
  }
  if (took >= 5.0) std::fprintf(stderr, "held run took %.3f s for %d heartbeats\n", took, g.heartbeats.load());
  CHECK(took < 5.0);  // six held heartbeats of 600 ms with no sleep between them
}

TEST(run_sleeps_when_the_gateway_does_not_hold) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.heartbeat_interval_s = 0.2;  // an old gateway: wait_ms is ignored and no held comes back
  Node n(c);
  CHECK(run_until_beats(g, n, 4) >= 0.55);
}

TEST(run_does_not_spin_on_an_early_held_answer) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.heartbeat_interval_s = 0.2;
  g.hold = true;  // held: true at once, with no command: not a real hold
  Node n(c);
  CHECK(run_until_beats(g, n, 4) >= 0.55);
}

TEST(shutdown_cuts_a_held_heartbeat_short) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.heartbeat_interval_s = 5;
  g.hold = true; g.hold_ms = 5000;
  Node n(c);
  Runner run(n);
  CHECK(wait_until([&] { return g.heartbeats.load() >= 1; }, 10));
  std::this_thread::sleep_for(std::chrono::milliseconds(200));  // the heartbeat is now held by the gateway
  auto t0 = std::chrono::steady_clock::now();
  n.stop();
  CHECK(run.wait(5));
  CHECK_EQ(run.code.load(), 0);
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
}

TEST(cycle_and_once_never_ask_for_a_hold) {
  MockGateway g; MockOllama o;
  g.hold = true; g.hold_ms = 2000;
  Node n(make_cfg(g, o));
  n.cycle();
  CHECK_EQ(n.run(true), 0);
  std::lock_guard<std::mutex> l(g.mu);
  CHECK(g.heartbeat_bodies.size() >= 2);
  for (auto& b : g.heartbeat_bodies) CHECK(!b.contains("wait_ms"));
}

TEST(wait_ms_is_the_interval_capped) {
  CHECK_EQ(wait_ms_for(0.2), 200);
  CHECK_EQ(wait_ms_for(1), 1000);
  CHECK_EQ(wait_ms_for(5), 5000);
  CHECK_EQ(wait_ms_for(30), MAX_WAIT_MS);
  CHECK_EQ(MAX_WAIT_MS, 10000);
  CHECK_EQ(wait_ms_for(0.0004), 0);
}

// NODE-SPEC 7: the node reports its own job limits in its capabilities, so the gateway sends no more work than it
// would accept.
TEST(capabilities_report_the_job_limits) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.max_concurrent_jobs = 3;
  c.rate_limit_per_min = 90;
  Node n(c);
  n.cycle();
  std::lock_guard<std::mutex> l(g.mu);
  CHECK(!g.caps.empty());
  CHECK(g.caps.back().contains("limits"));
  CHECK_EQ(g.caps.back()["limits"]["max_concurrent_jobs"].get<int>(), 3);
  CHECK_EQ(g.caps.back()["limits"]["rate_limit_per_min"].get<int>(), 90);
}

// ---- backend circuit breaker (src/breaker.cpp) ----
// After a backend request that got no answer, every backend call fails at once until a probe reaches the backend
// again, and run_inference is refused with "unavailable" so the gateway fails over at once. The same cases as the Go
// node's backend_breaker_test.go. Security: bounded waits on a dead backend (NIST SC-5, CWE-400).

// A minimal backend: every GET answers `status` with {"models":[],"version":"x"}. start() returns false when the
// wanted port cannot be bound.
struct TinyBackend {
  httplib::Server s;
  std::thread th;
  int port = 0;
  bool start(int status, int want_port = 0) {
    s.Get(R"(/.*)", [status](const httplib::Request&, httplib::Response& r) {
      r.status = status;
      r.set_content(R"({"models":[],"version":"x"})", "application/json");
    });
    if (want_port) port = s.bind_to_port("127.0.0.1", want_port) ? want_port : -1;
    else port = s.bind_to_any_port("127.0.0.1");
    if (port <= 0) return false;
    th = std::thread([this] { s.listen_after_bind(); });
    s.wait_until_ready();
    return true;
  }
  void stop() { s.stop(); if (th.joinable()) th.join(); }
  ~TinyBackend() { stop(); }
};

TEST(backend_breaker_fails_fast_and_recovers) {
  g_breaker_probe_ms = 50;  // probe fast, so recovery is seen within the test
  TinyBackend b;
  CHECK(b.start(200));
  int port = b.port;
  Ollama o("http://127.0.0.1:" + std::to_string(port));
  CHECK(o.tags().empty());
  CHECK(!o.down());
  b.stop();  // the backend is gone
  bool threw = false;
  try { o.tags(); } catch (const HttpErr&) { threw = true; }
  CHECK(threw);
  CHECK(o.down());
  auto t0 = std::chrono::steady_clock::now();
  std::string msg;
  try { o.ps(); } catch (const HttpErr& e) { msg = e.what(); }
  CHECK_EQ(msg, std::string(BACKEND_DOWN));
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(50));  // no lookup or connect was tried
  CHECK(!o.alive());
  TinyBackend back;  // the backend comes back on the same address: the probe closes the breaker
  if (!back.start(200, port)) return;  // the port was taken meanwhile: recovery cannot be shown here
  CHECK(wait_until([&] { return !o.down(); }, 10));
  CHECK(o.tags().empty());
}

// An HTTP error from a live backend is an answer, not an outage: the breaker stays closed.
TEST(backend_breaker_ignores_http_errors) {
  TinyBackend b;
  CHECK(b.start(500));
  Ollama o("http://127.0.0.1:" + std::to_string(b.port));
  int status = -1;
  try { o.tags(); } catch (const HttpErr& e) { status = e.status; }
  CHECK_EQ(status, 500);
  CHECK(!o.down());
}

TEST(run_inference_is_unavailable_while_the_backend_is_down) {
  MockGateway g; MockOllama o;
  Config c = make_cfg(g, o);
  c.ollama_url = "http://127.0.0.1:" + std::to_string(free_port());  // nothing listens: like a backend that died
  Node n(c);
  n.cycle();  // registers; its backend calls get no answer and open the breaker
  CHECK(n.ollama->down());
  g.push(run_cmd("c1", "j1", D1, {{"prompt", "x"}}));
  auto t0 = std::chrono::steady_clock::now();
  n.cycle();
  CHECK_EQ(error_code(g.result("c1")), "unavailable");
  CHECK_EQ(st(g.result("c1")["error"], "message"), std::string(BACKEND_DOWN));
  CHECK_EQ(event_code(last_event(g, "j1")), "unavailable");
  CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(3));
}

// An address the NODE-SPEC 10.1 policy refused is a configuration (or DNS rebinding) problem, not an outage: the
// caller sees the policy error and the breaker stays closed. 192.0.2.1 (TEST-NET-1) is a remote address, refused for a
// plain-http local-only client before any connect.
TEST(backend_breaker_ignores_policy_refusals) {
  auto br = std::make_shared<BackendBreaker>([] { return true; });
  HttpClient c("http://192.0.2.1:11434", 5, {}, AddrPolicy{true, false});
  c.set_breaker(br);
  std::string msg;
  try { c.call("GET", "/api/tags", nullptr); } catch (const HttpErr& e) { msg = e.what(); }
  CHECK_EQ(msg, std::string(POLICY_REFUSED));
  CHECK(!br->is_open());
}
