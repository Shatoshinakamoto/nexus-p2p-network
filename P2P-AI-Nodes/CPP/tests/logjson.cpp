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
