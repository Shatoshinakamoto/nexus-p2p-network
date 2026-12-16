// Tests of the opt-in JSON logs (src/logjson.cpp, PRC-B-17): fields ts/level/msg, log injection (CR/LF, NUL, ESC,
// quotes, DEL, U+2028/2029) cannot forge a second line (CWE-117), only the flag or env "1" enables the mode.
#include <nlohmann/json.hpp>
#include "p2p.hpp"
#include "test.hpp"

TEST(logjson_fields_and_timestamp) {
  std::string l = p2p::json_log_line("warn", "hello", 86400 + 3661, 7);
  auto v = nlohmann::json::parse(l);
  CHECK_EQ(v["ts"].get<std::string>(), std::string("1970-01-02T01:01:01.007Z"));
  CHECK_EQ(v["level"].get<std::string>(), std::string("warn"));
  CHECK_EQ(v["msg"].get<std::string>(), std::string("hello"));
  CHECK_EQ(v.size(), (size_t)3);
}

TEST(logjson_injection_is_one_line) {
  std::string evil = std::string("a\"\r\n{\"ts\":\"x\",\"level\":\"error\",\"msg\":\"forged\"}") + '\0' + "\x1b[31m\xe2\x80\xa8\xe2\x80\xa9\x7f";
  std::string l = p2p::json_log_line("info", "peer said " + evil, 0, 0);
  for (unsigned char c : l) CHECK(c >= 0x20 && c != 0x7f);
  CHECK(l.find("\xe2\x80\xa8") == std::string::npos);
  CHECK(l.find("\xe2\x80\xa9") == std::string::npos);
  auto v = nlohmann::json::parse(l);  // round-trips: nothing dropped, nothing forged
  CHECK_EQ(v["msg"].get<std::string>(), "peer said " + evil);
}

TEST(logjson_wanted_allow_list) {
  CHECK(!p2p::json_logs_wanted(false, "yes"));
  CHECK(!p2p::json_logs_wanted(false, nullptr));
  CHECK(p2p::json_logs_wanted(false, "1"));
  CHECK(p2p::json_logs_wanted(true, nullptr));
}

// PRC-H-02: the structured job lines are JSON objects carrying the allow-listed ids and the timing numbers, and
// the text helpers still produce exactly the vectors (CWE-532: ids/codes/numbers only, never a prompt/answer).
TEST(joblog_structured_fields_in_json_mode) {
  p2p::joblog_set_json(true);
  p2p::joblog_set_peer_id("peer-cpp-01");

  const p2p::json body = {{"gateway_request_id", "req-a1b2c3"},
                         {"stage_id", "stage-01"},
                         {"model_digest", "4c9f45e346a2d7c1b8e0f9a6d2c3b4a5e6f708192a3b4c5d6e7f8091a2b3c4d5"},
                         {"messages", "SECRET PROMPT"}};
  const p2p::json ev = {{"type", "completed"},
                       {"tokens", 7},
                       {"load_duration", 1200},
                       {"prompt_eval_duration", 340},
                       {"eval_duration", 5000}};

  const p2p::Note n = p2p::joblog_parse_note(body);
  const std::string acc = p2p::job_accepted_json("jx", body, n);
  const std::string end = p2p::job_ended_json("jx", ev, n, 1234);

  auto a = nlohmann::json::parse(acc);
  auto e = nlohmann::json::parse(end);
  CHECK(a.contains("ts") && a["ts"].is_string());
  CHECK(a.contains("level") && a["level"] == "info");
  CHECK(a.contains("msg") && a["msg"].is_string());
  CHECK(e.contains("ts") && e["ts"].is_string());
  CHECK(e.contains("level") && e["level"] == "info");
  CHECK(e.contains("msg") && e["msg"].is_string());
  for (const auto& k : {"event_id", "peer_id", "job_id", "stage_id", "model_digest", "gateway_request_id"})
    CHECK(a.contains(k));
  CHECK(a["job_id"] == "jx");
  CHECK(a["peer_id"] == "peer-cpp-01");
  CHECK(a["stage_id"] == "stage-01");
  CHECK(a["model_digest"] == body["model_digest"].get<std::string>());
  CHECK(a["gateway_request_id"] == "req-a1b2c3");

  for (const auto* k : {"duration_ms", "load_duration_ns", "prompt_eval_duration_ns", "eval_duration_ns", "tokens"})
    CHECK(e.contains(k) && e[k].is_number());
  CHECK(e["tokens"] == 7);
  CHECK(e["load_duration_ns"] == 1200);
  CHECK(e["duration_ms"] == 1234);

  // CWE-532: the prompt never appears in either record.
  CHECK(acc.find("SECRET") == std::string::npos);
  CHECK(end.find("SECRET") == std::string::npos);

  // Text mode is unchanged and still pins the vectors (job_accepted_line/job_ended_line are the plain lines).
  p2p::joblog_set_json(false);
  CHECK(p2p::job_accepted_line("jx", body) == "job jx accepted (gateway request req-a1b2c3)");
  CHECK(p2p::job_ended_line("jx", ev) == "job jx ended: completed");
  const std::string t2 = p2p::job_ended_line("jx2", p2p::json{{"type", "error"}, {"error", {{"code", "resource_exhausted\nX"}, {"message", "SECRET"}}}});
  CHECK(t2 == "job jx2 ended: error resource_exhaustedX");  // CWE-117: the newline is dropped, no "SECRET" leaks
}
