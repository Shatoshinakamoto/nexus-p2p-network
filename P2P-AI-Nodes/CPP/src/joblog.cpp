// joblog.cpp - job log lines (NODE-SPEC section 12, request attribution), the C++ counterpart of the Go node's
// joblog.go: one line when a run_inference job is accepted, with the job id and the gateway's request id
// (gateway_request_id, the X-Request-Id the client got back), and one line when any job's terminal event is posted,
// with the outcome. With them an operator can follow one request from the client through the gateway's access log to
// this node.
//
// PRC-H-02: with JSON logs on (--log-json, via joblog_set_json) the accepted/ended lines are JSON objects carrying
// the structured fields event_id, peer_id, job_id, stage_id, model_digest and the timing fields of the ended line
// (duration_ms, load_duration_ns, prompt_eval_duration_ns, eval_duration_ns, tokens), matching the Go/Python/Rust
// nodes. The plain-text helpers (job_accepted_line/job_ended_line) are unchanged for text mode and the shared
// vectors, which pin the text format.
//
// Inputs / trust boundaries: values come from a verified (signed) gateway command but are treated as untrusted text.
// The Node stores each accepted job's allow-listed ids (JobNote) and the elapsed start ms under its own mutex; the
// free functions here only build the lines from values the caller passes.
//
// SECURITY controls:
//   - CWE-117 / CWE-113: the request id and stage id are kept only when they match ^[A-Za-z0-9._:-]{1,64}$ (checked
//     byte by byte, no regex engine, so no ReDoS); the model digest is kept only when it is 64 lower-case hex; the
//     job id and error code are cleaned of control and format characters and cut (activity_text). Only allow-listed
//     values are written to the JSON, so a peer-influenced id cannot add a key or break the line.
//   - CWE-532: only ids, outcome codes and non-negative integer timings, never a prompt, answer, file, tool argument,
//     key or token (NIST AU-3). The event id is a fresh random id so one record can be named in a report.
//   - The lines are built with std::string and printed with "%s", never as a format string (CWE-134).
//   - Shared vectors spec/vectors.json "job_log" keep all five nodes on the same rule.
//
// Dependencies: nlohmann/json (already used by the node).
#include "p2p.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

namespace p2p {

namespace {

std::atomic<bool> g_json_logs_on{false};
std::string g_peer_id;  // set once at registration, under the Node's jobs_ctx_mu_

// The allow-listed id characters the shared vectors allow for request/stage ids (CWE-117).
bool id_ok(const std::string& s) {
  if (s.empty() || s.size() > 64) return false;
  for (unsigned char c : s) {
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == ':' || c == '-';
    if (!ok) return false;
  }
  return true;
}

// 64 lower-case hex = a model digest (CWE-117 allow-list).
bool digest_ok(const std::string& s) {
  if (s.size() != 64) return false;
  for (unsigned char c : s)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}

// A fresh 16-hex event id so one log record can be named in a report (PRC-H-02, CWE-532: a label, not a secret).
std::string event_id() {
  // 8 CSPRNG bytes from the node's own CSPRNG helper (not a weak generator).
  const std::vector<uint8_t> b = random_bytes(8);
  static const char* hex = "0123456789abcdef";
  std::string s = "evt-";
  for (int i = 0; i < 8; ++i) { s += hex[b[i] >> 4]; s += hex[b[i] & 15]; }
  return s;
}

// The allow-listed ids and digest of an accepted command body (PRC-H-02).
Note parse_note(const json& body) {
  Note n{};
  n.start_ms = (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count();
  if (body.is_object()) {
    auto rid = body.find("gateway_request_id");
    if (rid != body.end() && rid->is_string()) n.rid = gateway_request_id(*rid);
    auto d = body.find("model_digest");
    if (d != body.end() && d->is_string() && digest_ok(d->get<std::string>())) n.digest = d->get<std::string>();
    auto s = body.find("stage_id");
    if (s != body.end() && s->is_string() && id_ok(s->get<std::string>())) n.stage = s->get<std::string>();
  }
  return n;
}

}  // namespace

bool joblog_json_enabled() { return g_json_logs_on.load(); }

void joblog_set_json(bool on) { g_json_logs_on = on; }

void joblog_set_peer_id(const std::string& peer_id) {
  g_peer_id = id_ok(peer_id) ? peer_id : std::string();
}

// The allow-listed ids and digest of an accepted command body (PRC-H-02); the Node stores this under jobs_ctx_mu_.
Note joblog_parse_note(const json& body) { return parse_note(body); }

// The JSON object of the accepted line: ids only (PRC-H-02, CWE-532: never a prompt, answer, key or token).
std::string job_accepted_json(const std::string& job, const json& body, const Note& n) {
  std::string msg = job_accepted_line(job, body);
  std::vector<std::pair<std::string, std::string>> str = {
      {"event_id", event_id()},
      {"peer_id", g_peer_id},
      {"job_id", activity_text(job, 64)},
  };
  if (!n.stage.empty()) str.push_back({"stage_id", n.stage});
  if (!n.digest.empty()) str.push_back({"model_digest", n.digest});
  if (!n.rid.empty()) str.push_back({"gateway_request_id", n.rid});
  return json_log_line_ext("info", msg, str, {});
}

// The JSON object of the ended line: the terminal event's timing numbers plus the recorded context (PRC-H-02).
std::string job_ended_json(const std::string& job, const json& ev, const Note& n, long long duration_ms) {
  std::string msg = job_ended_line(job, ev);
  std::vector<std::pair<std::string, std::string>> str = {
      {"event_id", event_id()},
      {"peer_id", g_peer_id},
      {"job_id", activity_text(job, 64)},
  };
  std::vector<std::pair<std::string, long long>> num;
  if (!n.stage.empty()) str.push_back({"stage_id", n.stage});
  if (!n.digest.empty()) str.push_back({"model_digest", n.digest});
  if (!n.rid.empty()) str.push_back({"gateway_request_id", n.rid});
  if (duration_ms > 0) num.push_back({"duration_ms", duration_ms});
  // Keep the terminal timing numbers only when they are non-negative integers (CWE-532).
  if (ev.is_object()) {
    // Accept signed non-negative integers too: JSON literals and parsed numbers are often signed (CWE-532: keep
    // only non-negative integers, reject negatives and non-numbers).
    auto put = [&](const char* key, const char* out) {
      auto it = ev.find(key);
      if (it == ev.end()) return;
      if (it->is_number_unsigned())
        num.push_back({out, (long long)it->get<unsigned long long>()});
      else if (it->is_number_integer()) {
        long long v = it->get<long long>();
        if (v >= 0) num.push_back({out, v});
      }
    };
    put("tokens", "tokens");
    put("load_duration", "load_duration_ns");
    put("prompt_eval_duration", "prompt_eval_duration_ns");
    put("eval_duration", "eval_duration_ns");
  }
  return json_log_line_ext("info", msg, str, num);
}

std::string gateway_request_id(const json& v) {
  if (!v.is_string()) return "";
  const std::string& s = v.get_ref<const std::string&>();
  return id_ok(s) ? s : "";
}

std::string job_accepted_line(const std::string& job, const json& body) {
  std::string rid = body.is_object() && body.contains("gateway_request_id") ? gateway_request_id(body["gateway_request_id"]) : "";
  return "job " + activity_text(job, 64) + " accepted (gateway request " + (rid.empty() ? "-" : rid) + ")";
}

std::string job_ended_line(const std::string& job, const json& ev) {
  std::string outcome = "completed";
  if (ev.is_object() && ev.contains("type") && ev["type"] == "error") {
    std::string code;
    if (ev.contains("error") && ev["error"].is_object() && ev["error"].contains("code") && ev["error"]["code"].is_string())
      code = activity_text(ev["error"]["code"].get<std::string>(), 40);
    outcome = "error " + (code.empty() ? std::string("unknown") : code);
  }
  return "job " + activity_text(job, 64) + " ended: " + outcome;
}

}  // namespace p2p