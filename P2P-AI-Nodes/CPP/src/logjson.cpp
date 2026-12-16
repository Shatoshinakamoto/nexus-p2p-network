// logjson.cpp -- opt-in JSON structured logs for the C++ node (PRC-B-17).
//
// Purpose: with --log-json (or P2P_NODE_LOG_JSON=1) log_line()/log_printf() write one JSON object per line to
// stderr: {"ts":RFC 3339 UTC,"level":"info|warn|error","msg":"..."}. Same flag/env and fields as the Go node.
// Off by default (plain text, unchanged).
// Trust boundary: messages may embed peer-influenced strings.
// SECURITY: json_escape() escapes quotes, backslash, every byte < 0x20, DEL, and the UTF-8 forms of U+2028/2029, so
// one call is always one line (CWE-117, NIST AU-3). Bytes >= 0x80 pass through (valid UTF-8 stays readable); invalid
// UTF-8 cannot break the line. Messages are unchanged from text mode, no secrets added (CWE-532).
// Dependencies: standard library only.
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include "p2p.hpp"

namespace p2p {

static std::atomic<bool> g_json_logs{false};

void set_json_logs(bool on) { g_json_logs = on; }

bool json_logs_wanted(bool flag_on, const char* env) { return flag_on || (env != nullptr && std::string(env) == "1"); }

std::string json_escape(const std::string& s) {
  std::string o;
  o.reserve(s.size() + 8);
  static const char* hex = "0123456789abcdef";
  for (size_t i = 0; i < s.size(); i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"') o += "\\\"";
    else if (c == '\\') o += "\\\\";
    else if (c < 0x20 || c == 0x7f) { o += "\\u00"; o += hex[c >> 4]; o += hex[c & 15]; }
    else if (c == 0xE2 && i + 2 < s.size() && (unsigned char)s[i + 1] == 0x80 && ((unsigned char)s[i + 2] == 0xA8 || (unsigned char)s[i + 2] == 0xA9)) {
      o += (unsigned char)s[i + 2] == 0xA8 ? "\\u2028" : "\\u2029";
      i += 2;
    } else o += (char)c;
  }
  return o;
}

// Heuristic level for the existing messages: "warning" prefix -> warn; "failed"/"error"/"could not" -> error.
static const char* level_of(const std::string& m) {
  if (m.rfind("warning", 0) == 0) return "warn";
  if (m.find("failed") != std::string::npos || m.find("error") != std::string::npos || m.find("could not") != std::string::npos) return "error";
  return "info";
}

std::string json_log_line(const char* level, const std::string& msg, int64_t secs, int millis) {
  std::time_t t = (std::time_t)secs;
  std::tm tmv{};
#ifdef _WIN32
  gmtime_s(&tmv, &t);
#else
  gmtime_r(&t, &tmv);
#endif
  char ts[96];  // roomy: bounded snprintf, no truncation warning (CWE-120)
  std::snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec, millis);
  return std::string("{\"ts\":\"") + ts + "\",\"level\":\"" + level + "\",\"msg\":\"" + json_escape(msg) + "\"}";
}

void log_line(const std::string& msg) {
  if (!g_json_logs) { std::fprintf(stderr, "%s\n", msg.c_str()); return; }
  auto now = std::chrono::system_clock::now();
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
  std::string l = json_log_line(level_of(msg), msg, (int64_t)(ms / 1000), (int)(ms % 1000)) + "\n";
  std::fwrite(l.data(), 1, l.size(), stderr);
}

// PRC-H-02: one JSON log line carrying ts/level/msg plus allow-listed structured fields (event_id, peer_id, job_id,
// stage_id, model_digest, gateway_request_id and the timing numbers of the ended line), mirroring the Rust and Go
// nodes. Only the fields the caller passes are added, and the values are already allow-listed/clean, so a
// peer-influenced id cannot add a key or break the line. Only ever called under --log-json.
std::string json_log_line_ext(const char* level, const std::string& msg,
                             const std::vector<std::pair<std::string, std::string>>& str_fields,
                             const std::vector<std::pair<std::string, long long>>& num_fields) {
  auto now = std::chrono::system_clock::now();
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
  std::ostringstream o;
  o << json_log_line(level, "", (int64_t)(ms / 1000), (int)(ms % 1000));
  // splice the fields in before the closing brace: json_log_line ends with '}' after the msg value.
  std::string s = o.str();
  std::string extra;
  for (const auto& kv : str_fields) {
    extra += ",\"" + kv.first + "\":\"" + json_escape(kv.second) + "\"";
  }
  for (const auto& kv : num_fields) {
    extra += ",\"" + kv.first + "\":" + std::to_string(kv.second);
  }
  // Insert the extra key/values just before the final '}'.
  if (!s.empty() && s.back() == '}') s.pop_back();
  s += extra;
  s += "}";
  return s;
}

void log_printf(const char* fmt, ...) {
  char buf[2048];
  va_list ap;
  va_start(ap, fmt);
  // SECURITY: vsnprintf is bounded by sizeof buf (CWE-120); a longer message is truncated, never overflows.
  std::vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  std::string m = buf;
  while (!m.empty() && (m.back() == '\n' || m.back() == '\r')) m.pop_back();
  log_line(m);
}

}  // namespace p2p
