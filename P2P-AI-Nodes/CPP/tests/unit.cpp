// Unit tests driven by the shared cross-language vectors (../spec/vectors.json).
#include <algorithm>
#include <cctype>
#include <cmath>
#include <atomic>
#include <cstdint>
#include <limits>
#include <chrono>
#include <cstdio>
#include <thread>
#include <fstream>
#include <sstream>
#include "../src/p2p.hpp"
#include "test.hpp"

using namespace p2p;

// A reference to the one parsed copy (as tests/selftrain.cpp). A vectors() that returned a copy made
// `for (auto& c : vectors()["activity"]["limit"])` iterate a destroyed temporary: the range-for keeps only the
// expression's result alive, not the copy it was reached through. Linux happened to survive it; the Windows (MinGW)
// build crashed with an access violation (2026-11-21).
static const json& vectors() {
  static const json v = [] {
    std::ifstream f(VECTORS_PATH, std::ios::binary);
    CHECK(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    return json::parse(ss.str());
  }();
  return v;
}
static std::vector<uint8_t> hx(const std::string& s) {
  std::vector<uint8_t> v;
  CHECK(hex_decode(s, v));
  return v;
}

TEST(peer_id_and_auth_vectors) {
  json v = vectors();
  Identity id(hx(st(v["peer_id"], "seed_hex")));
  CHECK_EQ(hex_encode(id.pub), st(v["peer_id"], "public_key_hex"));
  CHECK_EQ(id.peer_id, st(v["peer_id"], "peer_id"));
  json a = v["auth"];
  auto sb = auth_bytes(hx(st(a, "client_nonce_hex")), hx(st(a, "server_nonce_hex")), st(a, "gateway_id"));
  CHECK_EQ(hex_encode(sb), st(a, "signed_bytes_hex"));
  CHECK_EQ(hex_encode(id.sign(sb)), st(a, "signature_hex"));
}

TEST(envelope_vector_and_failures) {
  json v = vectors()["envelope"];
  auto pub = hx(st(v, "gateway_public_key_hex"));
  auto mk = [&] {
    return json{{"payload_b64", v["payload_b64"]}, {"signature_hex", v["signature_hex"]}, {"gateway_id", v["gateway_id"]},
                {"issued_at_unix", 1000}, {"expires_at_unix", 1100}, {"nonce_hex", v["nonce_hex"]}};
  };
  std::vector<uint8_t> payload;
  CHECK(base64_decode(st(v, "payload_b64"), payload));
  CHECK_EQ(hex_encode(envelope_bytes("gw-1", 1000, 1100, hx(st(v, "nonce_hex")), payload)), st(v, "signed_bytes_hex"));
  EnvelopeVerifier ver("gw-1", pub);
  json cmd;
  CHECK_EQ(ver.verify(mk(), 1010, cmd), "");
  CHECK_EQ(st(cmd, "type"), "health_check");
  CHECK_EQ(ver.verify(mk(), 1010, cmd), "replay");
  auto code = [&](const std::function<void(json&)>& m, int64_t now, const std::string& gid) {
    json e = mk();
    m(e);
    json c;
    std::string r = EnvelopeVerifier(gid, pub).verify(e, now, c);
    return r.empty() ? std::string("none") : r;
  };
  CHECK_EQ(code([](json&) {}, 1010, "other"), "untrusted_gateway");
  CHECK_EQ(code([](json&) {}, 1100, "gw-1"), "expired");
  CHECK_EQ(code([](json&) {}, 900, "gw-1"), "from_future");
  CHECK_EQ(code([](json& e) { e["expires_at_unix"] = 1500; }, 1010, "gw-1"), "ttl_too_long");
  CHECK_EQ(code([](json& e) { e["signature_hex"] = std::string(128, '0'); }, 1010, "gw-1"), "bad_signature");
  CHECK_EQ(code([](json& e) { e["payload_b64"] = "e30="; }, 1010, "gw-1"), "bad_signature");
  CHECK_EQ(code([](json& e) { e["nonce_hex"] = "zz"; }, 1010, "gw-1"), "invalid_argument");
}

// NODE-SPEC 3.1 parsing, shared with the other four nodes (vectors "envelope_cases"): each malformed field has its own
// error code, the TTL difference can't overflow, and the replay cache keys on the decoded nonce (CWE-294).
TEST(envelope_cases) {
  json ec = vectors()["envelope_cases"];
  auto pub = hx(st(ec, "gateway_public_key_hex"));
  int64_t now = ec["now"].get<int64_t>();
  auto with = [&](const json& set, const json& remove) {
    json e = ec["base"];
    for (auto it = set.begin(); it != set.end(); ++it) e[it.key()] = it.value();
    for (auto& k : remove) e.erase(k.get<std::string>());
    return e;
  };
  std::string failed;
  CHECK(ec["cases"].size() >= 30);
  for (auto& c : ec["cases"]) {
    EnvelopeVerifier ver(st(ec, "gateway_id"), pub);
    json cmd;
    if (c.contains("first") && !ver.verify(with(c["first"], json::array()), now, cmd).empty()) {
      failed += st(c, "name") + ": first envelope refused\n";
      continue;
    }
    std::string got = ver.verify(with(c["set"], c["remove"]), now, cmd);
    if (got.empty()) got = st(cmd, "type") == "health_check" ? "ok" : "wrong command";
    if (got != st(c, "expect")) failed += st(c, "name") + ": got " + got + ", want " + st(c, "expect") + "\n";
  }
  if (!failed.empty()) throw std::runtime_error(failed);
}

TEST(policy_vectors) {
  json v = vectors();
  for (auto& c : v["policy"]) {
    std::string got = authorize(Policy::from_json(c["policy"]), PRequest::from_json(c["request"]), PState::from_json(c["state"]));
    if (got != st(c, "expect")) throw std::runtime_error(st(c, "name") + ": got " + got + " want " + st(c, "expect"));
  }
}

TEST(catalog_and_select_vectors) {
  json v = vectors();
  auto& cat = v["default_catalog"];
  CHECK_EQ(cat.size(), DEFAULT_CATALOG.size());
  for (size_t i = 0; i < cat.size(); i++) {
    CHECK_EQ(st(cat[i], "name"), DEFAULT_CATALOG[i].name);
    CHECK(num(cat[i], "params_b") == DEFAULT_CATALOG[i].params_b && num(cat[i], "size_gb") == DEFAULT_CATALOG[i].size_gb);
  }
  for (auto& c : v["select"]) {
    Hardware hw;
    hw.cpu_cores = (size_t)num(c["hardware"], "cpu_cores");
    hw.ram_gb = num(c["hardware"], "ram_gb");
    for (auto& g : c["hardware"]["gpus"]) { Gpu x; x.vram_gb = num(g, "vram_gb"); hw.gpus.push_back(x); }
    auto got = select_models(hw, DEFAULT_CATALOG, (size_t)num(c, "max_models"));
    if (json(got) != c["expect"]) throw std::runtime_error(st(c, "name") + ": got " + json(got).dump());
  }
}

TEST(compression_vectors) {
  json c = vectors()["compression"];
  auto out = decompress_b64(st(c, "gzip_b64"), 1 << 20);
  CHECK_EQ(std::string(out.begin(), out.end()), st(c, "plain_utf8"));
  CHECK_EQ(sha256_hex(out), st(c, "plain_sha256"));
  CHECK(decompress_b64(compress_b64(bytes("abc")), 10) == bytes("abc"));
  bool threw = false;
  try { decompress_b64(st(c, "bomb_gzip_b64"), (size_t)num(c, "bomb_limit")); } catch (const std::exception&) { threw = true; }
  CHECK(threw);
  for (const char* bad : {"!!!", "bm90Z3ppcA=="}) {
    threw = false;
    try { decompress_b64(bad, 10); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
  }
}

TEST(prepare_prompt_rules) {
  json f = {{"name", "a.txt"}, {"gzip_b64", compress_b64(bytes("filedata"))}, {"sha256", sha256_hex(bytes("filedata"))}};
  std::string out = prepare_prompt({{"prompt", "hi"}, {"files", json::array({f})}}, 1000, 500);
  CHECK(out.rfind("hi", 0) == 0 && out.find("filedata") != std::string::npos);
  auto throws = [](const json& b) { try { prepare_prompt(b, 1000, 500); } catch (const std::exception&) { return true; } return false; };
  f["sha256"] = std::string(64, '0');
  CHECK(throws({{"prompt", "hi"}, {"files", json::array({f})}}));
  CHECK(throws({{"prompt", std::string(600, 'x')}}));
  CHECK(throws({{"prompt", "  "}}));
}

TEST(rate_limiter_refills) {
  double now = 0;
  RateLimiter r(2, [&] { return now; });
  CHECK(r.allow() && r.allow() && !r.allow());
  now = 30;
  CHECK(r.allow());
}

TEST(config_validation) {
  std::string good = R"({"node_name":"n","gateway_url":"http://x","gateway_id":"g","gateway_public_key_hex":")" + std::string(64, 'a') + "\"}";
  CHECK_EQ(parse_config(good).max_loaded_models, 2u);
  auto rep = [](std::string s, const std::string& a, const std::string& b) { size_t i = s.find(a); return s.replace(i, a.size(), b); };
  std::vector<std::string> bads = {"{}", "not json", rep(good, "http://x", "ftp://x"), rep(good, std::string(64, 'a'), "zz"),
                                   rep(good, "}", R"(,"mode":"X"})"), rep(good, "}", R"(,"rate_limit_per_min":0})"), rep(good, "}", R"(,"tls":{"pin_sha256":"abc"}})")};
  // https is only invalid in a build without OpenSSL (tests/tls.cpp covers the TLS build).
  if (!tls_supported()) bads.push_back(rep(good, "http://x", "https://x"));
  for (auto& b : bads) {
    bool threw = false;
    try { parse_config(b); } catch (const std::exception&) { threw = true; }
    if (!threw) throw std::runtime_error("accepted bad config: " + b);
  }
}

TEST(parse_nvidia_smi_rows) {
  auto g = parse_nvidia_smi("NVIDIA RTX 4090, 24564, 20000, 12, 45\ngarbage\n");
  CHECK_EQ(g.size(), 1u);
  CHECK_EQ((int)(g[0].vram_gb + 0.5), 24);
  CHECK(g[0].temp_c == 45);
  CHECK_EQ(g[0].vendor, "nvidia");
  CHECK_EQ(g[0].backend, "cuda");
}

TEST(parse_rocm_smi_mocked_amd) {
  const std::string rocm =
      "device,Card Series,Card Model,Card Vendor,VRAM Total Memory (B),VRAM Total Used Memory (B),GPU use (%),Temperature (Sensor edge) (C)\n"
      "card0,Radeon RX 7900 XTX,0x744c,Advanced Micro Devices,25753026560,1073741824,7,41\ngarbage,x\n";
  auto g = parse_rocm_smi(rocm);
  CHECK_EQ(g.size(), 1u);
  CHECK_EQ(g[0].vendor, "amd");
  CHECK_EQ(g[0].backend, "rocm");
  CHECK_EQ(g[0].model, "Radeon RX 7900 XTX");
  CHECK_EQ((int)(g[0].vram_gb + 0.5), 24);
  CHECK_EQ((int)(g[0].free_gb + 0.5), 23);
  CHECK(g[0].util_pct == 7 && g[0].temp_c == 41);
  CHECK(parse_rocm_smi("").empty() && parse_rocm_smi("a,b\n1,2\n").empty());
}

TEST(parse_wmi_and_vendor_neutral_helpers) {
  auto g = parse_wmi("AMD Radeon RX 6800|4293918720|Advanced Micro Devices, Inc.|31.0.1\nMicrosoft Basic Display Adapter|0|Microsoft|10\n");
  CHECK_EQ(g.size(), 1u);
  CHECK_EQ(g[0].vendor, "amd");
  CHECK_EQ(g[0].backend, "directml");
  CHECK_EQ(g[0].driver, "31.0.1");
  CHECK_EQ(vendor_from_text("NVIDIA RTX"), "nvidia");
  CHECK_EQ(vendor_from_text("Radeon RX"), "amd");
  CHECK_EQ(vendor_from_text("Intel Arc"), "intel");
  CHECK_EQ(vendor_from_text("x"), "other");
  CHECK_EQ(default_backend("amd"), "rocm");
  CHECK_EQ(default_backend("intel"), "vulkan");
  auto a = apple_gpu("darwin", "arm64", 16);
  CHECK(a.size() == 1 && a[0].backend == "metal" && a[0].vram_gb == 12);
  CHECK(apple_gpu("linux", "x86_64", 16).empty());
}

TEST(base64_and_sha256_basics) {
  CHECK_EQ(sha256_hex(bytes("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK_EQ(base64_encode(bytes("foob")), "Zm9vYg==");
  std::vector<uint8_t> o;
  CHECK(!base64_decode("Zm9v\n", o));
  CHECK(!base64_decode("Zm=v", o));
}

#ifndef _WIN32
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

namespace {
// Fresh private scratch directory per test; removed by the caller.
std::string scratch_dir(const char* tag) {
  auto d = std::filesystem::temp_directory_path() / (std::string("p2pnode-") + tag + "-" + std::to_string(::getpid()));
  std::filesystem::remove_all(d);
  std::filesystem::create_directories(d);
  return d.string();
}
mode_t mode_of(const std::string& p) {
  struct stat st{};
  return ::stat(p.c_str(), &st) == 0 ? (st.st_mode & 07777) : 0;
}
}  // namespace

// SECURITY: the identity key file is created owner-only and reloaded unchanged (CWE-732).
TEST(identity_key_file_created_0600_and_reloaded) {
  const std::string dir = scratch_dir("idkey");
  const std::string path = dir + "/node.key";
  const mode_t old_umask = ::umask(022);  // a typical umask must not widen the file
  Identity a = Identity::load_or_create(path);
  ::umask(old_umask);
  CHECK_EQ(mode_of(path), (mode_t)0600);
  std::ifstream f(path);
  std::string body((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  CHECK_EQ(body.size(), (size_t)65);  // 64 hex characters and a newline
  Identity b = Identity::load_or_create(path);
  CHECK_EQ(a.peer_id, b.peer_id);
  CHECK(a.pub == b.pub);
  std::filesystem::remove_all(dir);
}

// Upgrade path: a key file written by an older version with mode 0644 is tightened, not rejected.
TEST(identity_key_file_tightened_when_group_readable) {
  const std::string dir = scratch_dir("idkey-perm");
  const std::string path = dir + "/node.key";
  { std::ofstream o(path); o << std::string(64, 'a') << "\n"; }
  CHECK(::chmod(path.c_str(), 0644) == 0);
  Identity id = Identity::load_or_create(path);
  CHECK_EQ(mode_of(path), (mode_t)0600);
  CHECK_EQ(id.peer_id, Identity(std::vector<uint8_t>(32, 0xaa)).peer_id);
  std::filesystem::remove_all(dir);
}

// Fail closed on anything that is not a 64-hex-character regular file, and never follow a planted symlink.
TEST(identity_key_file_rejects_bad_files) {
  const std::string dir = scratch_dir("idkey-bad");
  const std::string path = dir + "/node.key";
  auto throws = [&](const std::string& p) {
    try { (void)Identity::load_or_create(p); } catch (const std::runtime_error&) { return true; }
    return false;
  };
  { std::ofstream o(path); o << "not hex"; }
  CHECK(::chmod(path.c_str(), 0600) == 0);
  CHECK(throws(path));
  { std::ofstream o(path); o << std::string(62, 'a'); }  // 31 bytes
  CHECK(throws(path));
  CHECK(throws(dir));  // a directory
  // SECURITY: a dangling symlink at the path must not make the node create its key at the link target (CWE-59).
  const std::string link = dir + "/link.key", target = dir + "/target.key";
  CHECK(::symlink(target.c_str(), link.c_str()) == 0);
  CHECK(throws(link));
  CHECK(!std::filesystem::exists(target));
  std::filesystem::remove_all(dir);
}
#endif

// enroll_token_file: read from its own file; malformed or missing files fail closed (CWE-798, CWE-113).
TEST(enroll_token_file_rules) {
  auto w = [](const std::string& name, const std::string& s) {
    std::string p = (std::filesystem::temp_directory_path() / ("p2pnode-enroll-" + name)).string();
    std::ofstream(p, std::ios::binary) << s;
    return p;
  };
  CHECK_EQ(p2p::read_enroll_token(""), std::string(""));
  CHECK_EQ(p2p::read_enroll_token(w("ok", "  enroll-token-0123456789\n")), std::string("enroll-token-0123456789"));
  for (const char* bad : {"short", "enroll token 0123456789", "enroll-token-0123\r\nX-Evil: 1"}) {
    bool threw = false;
    try { p2p::read_enroll_token(w("bad", bad)); } catch (...) { threw = true; }
    CHECK(threw);
  }
  bool threw = false;
  try { p2p::read_enroll_token("/nonexistent/p2pnode-enroll-token"); } catch (...) { threw = true; }
  CHECK(threw);
}

// Windows CPU utilisation math (NODE-SPEC 8.1), shared vectors.
TEST(cpu_util_windows_vectors) {
  json v = vectors();
  for (auto& c : v["cpu_util_windows"]) {
    auto t = [](const json& x) { return CpuTimes{x["idle"].get<uint64_t>(), x["kernel"].get<uint64_t>(), x["user"].get<uint64_t>()}; };
    double got = cpu_util_from_times(t(c["prev"]), t(c["cur"]));
    if (std::abs(got - c["expect"].get<double>()) > 1e-9) throw std::runtime_error("cpu vector failed: " + c["name"].get<std::string>());
  }
}

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <filesystem>

namespace {
// True when the file's DACL grants access to the well-known "Users" or "Everyone" groups.
bool readable_by_users(const std::string& p) {
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (GetNamedSecurityInfoA(p.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS)
    throw std::runtime_error("GetNamedSecurityInfo failed");
  bool open = dacl == nullptr;
  ACL_SIZE_INFORMATION info{};
  if (dacl && GetAclInformation(dacl, &info, sizeof info, AclSizeInformation))
    for (DWORD i = 0; i < info.AceCount; ++i) {
      void* ace = nullptr;
      if (GetAce(dacl, i, &ace) && static_cast<ACE_HEADER*>(ace)->AceType == ACCESS_ALLOWED_ACE_TYPE) {
        PSID sid = (PSID)&static_cast<ACCESS_ALLOWED_ACE*>(ace)->SidStart;
        if (IsWellKnownSid(sid, WinBuiltinUsersSid) || IsWellKnownSid(sid, WinWorldSid) || IsWellKnownSid(sid, WinAuthenticatedUserSid)) open = true;
      }
    }
  LocalFree(sd);
  return open;
}
std::string win_scratch(const char* tag) {
  auto d = std::filesystem::temp_directory_path() / (std::string("p2pnode-") + tag + "-" + std::to_string(GetCurrentProcessId()));
  std::filesystem::remove_all(d);
  std::filesystem::create_directories(d);
  return d.string();
}
}  // namespace

// SECURITY: on Windows the key file is created with a protected owner-only DACL and reloaded unchanged (CWE-732).
TEST(windows_identity_key_file_owner_only_acl) {
  const std::string dir = win_scratch("idkey-acl");
  const std::string path = dir + "\\node.key";
  Identity a = Identity::load_or_create(path);
  CHECK(!readable_by_users(path));
  Identity b = Identity::load_or_create(path);
  CHECK_EQ(a.peer_id, b.peer_id);
  std::filesystem::remove_all(dir);
}

// Upgrade path: a key file written by an older version (inherited ACL, often readable by Users) is tightened.
TEST(windows_identity_key_file_tightened_when_inherited_acl) {
  const std::string dir = win_scratch("idkey-acl-up");
  const std::string path = dir + "\\node.key";
  { std::ofstream o(path); o << std::string(64, 'a') << "\n"; }
  // Grant Everyone read so the test does not depend on the temp directory's inherited ACL.
  PSECURITY_DESCRIPTOR sd = nullptr;
  CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;FR;;;WD)(A;;FA;;;OW)", SDDL_REVISION_1, &sd, nullptr));
  BOOL present = FALSE, defaulted = FALSE;
  PACL dacl = nullptr;
  CHECK(GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted));
  CHECK(SetNamedSecurityInfoA(const_cast<char*>(path.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS);
  LocalFree(sd);
  CHECK(readable_by_users(path));
  Identity id = Identity::load_or_create(path);
  CHECK(!readable_by_users(path));
  CHECK_EQ(id.peer_id, Identity(std::vector<uint8_t>(32, 0xaa)).peer_id);
  std::filesystem::remove_all(dir);
}

// Fail closed on a directory, a bad body and an oversized file.
TEST(windows_identity_key_file_rejects_bad_files) {
  const std::string dir = win_scratch("idkey-bad");
  const std::string path = dir + "\\node.key";
  auto throws = [&](const std::string& p) {
    try { (void)Identity::load_or_create(p); } catch (const std::runtime_error&) { return true; }
    return false;
  };
  CHECK(throws(dir));
  { std::ofstream o(path); o << "not hex"; }
  CHECK(throws(path));
  { std::ofstream o(path); o << std::string(400, 'a'); }
  CHECK(throws(path));
  std::filesystem::remove_all(dir);
}

// Live check of the Windows GetSystemTimes path: with every core busy the node reports a real value.
TEST(windows_cpu_util_live) {
  (void)cpu_util_pct();
  std::atomic<bool> stop{false};
  std::vector<std::thread> ts;
  for (unsigned i = 0; i < std::max(1u, std::thread::hardware_concurrency()); ++i)
    ts.emplace_back([&stop] { volatile uint64_t x = 0; while (!stop.load()) x = x + 1; });
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  double got = cpu_util_pct();
  stop = true;
  for (auto& t : ts) t.join();
  std::printf("cpu_util_pct with all cores busy: %.1f\n", got);
  CHECK(got > 10.0 && got <= 100.0);
}
#endif

// --- Output-token cap (NODE-SPEC 7, vectors max_tokens; CWE-770) ---
TEST(max_tokens_vectors) {
  auto v = vectors();
  CHECK(v.contains("max_tokens") && !v["max_tokens"].empty());
  for (auto& c : v["max_tokens"]) {
    const std::string name = c["name"];
    if (c["expect"] == "invalid_argument") {
      bool threw = false;
      try { output_token_limit(c["options"], c["limit"].get<uint64_t>()); } catch (const std::invalid_argument&) { threw = true; }
      if (!threw) throw std::runtime_error("accepted: " + name);
    } else if (output_token_limit(c["options"], c["limit"].get<uint64_t>()) != c["expect"].get<uint64_t>()) {
      throw std::runtime_error("wrong limit: " + name);
    }
  }
  CHECK_EQ(output_token_limit(json(), 7), 7u);
  for (const json& bad : {json::array(), json("x"), json(3)}) {
    bool threw = false;
    try { output_token_limit(bad, 7); } catch (const std::invalid_argument&) { threw = true; }
    CHECK(threw);
  }
}

TEST(meminfo_vectors) {
  json m = vectors()["meminfo"];
  for (auto& c : m["linux"]) {
    auto r = parse_meminfo(c["text"].get<std::string>());
    if (r.first != c["expect"]["total_bytes"].get<int64_t>() || r.second != c["expect"]["available_bytes"].get<int64_t>())
      throw std::runtime_error("meminfo linux " + c["name"].get<std::string>());
  }
  for (auto& c : m["vm_stat"])
    if (parse_vm_stat(c["text"].get<std::string>()) != c["expect_available_bytes"].get<int64_t>())
      throw std::runtime_error("meminfo vm_stat " + c["name"].get<std::string>());
  for (auto& c : m["reading"]) {
    auto r = ram_reading(c["total_bytes"].get<int64_t>(), c["available_bytes"].get<int64_t>());
    if (std::fabs(r.first - c["expect"]["ram_util_pct"].get<double>()) > 1e-9 || r.second != c["expect"]["available_bytes"].get<int64_t>())
      throw std::runtime_error("meminfo reading " + c["name"].get<std::string>());
  }
}

TEST(ram_status_live_and_mem_free) {
  auto r = ram_status(int64_t(16) << 30);
  CHECK((r.second == -1 && r.first == 0.0) || (r.second > 0 && r.first >= 0.0 && r.first <= 100.0));
  std::vector<Gpu> g(4);
  g[0].backend = "cuda"; g[0].free_gb = 2;
  g[1].backend = "rocm"; g[1].free_gb = 1;
  g[2].backend = "metal"; g[2].free_gb = 8;
  g[3].backend = "directml"; g[3].free_gb = 4;
  CHECK_EQ(mem_free_bytes(1000, 0, g), 1000 + (int64_t(3) << 30));  // static VRAM values are not counted
  CHECK_EQ(mem_free_bytes(1000, 600, {}), int64_t(600));  // capped at the reported RAM (memory-limited Ollama)
  CHECK_EQ(mem_free_bytes(-1, 600, g), int64_t(-1));
}

// tls.pin_sha256: one pin or up to four (current plus backups), colons and spaces allowed; anything else throws.
TEST(config_pin_list) {
  const std::string a(64, 'a'), b(64, 'b');
  CHECK_EQ(normalize_pins(""), std::string());
  CHECK_EQ(normalize_pins("  "), std::string());
  std::string upper(64, 'A');
  CHECK_EQ(normalize_pins(upper.substr(0, 2) + ":" + upper.substr(2) + " , " + b), a + "," + b);
  CHECK_EQ(normalize_pins(a + "," + a + "," + a + "," + a).size(), 4 * 64 + 3u);
  for (const std::string& bad : {a + ",", a + ",bad", a + "," + a + "," + a + "," + a + "," + a, a.substr(1), a + "0", std::string("zz")}) {
    bool threw = false;
    try { normalize_pins(bad); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
  }
}

// CPU, GPU and temperature limits: never negative; a value above any reading becomes the bound (CWE-1284).
TEST(config_load_limits_bounded) {
  std::string base = R"({"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":")" + std::string(64, '0') + "\"";
  auto with = [&](const char* key, const char* v) { return parse_config(base + ",\"" + key + "\":" + v + "}"); };
  CHECK(with("max_cpu_util_pct", "950").max_cpu_util_pct == 100);
  CHECK(with("max_gpu_util_pct", "100.5").max_gpu_util_pct == 100);
  CHECK(with("max_temp_c", "950").max_temp_c == 110);
  CHECK(with("max_temp_c", "80").max_temp_c == 80);
  CHECK(with("max_cpu_util_pct", "0").max_cpu_util_pct == 0);
  for (const char* key : {"max_cpu_util_pct", "max_gpu_util_pct", "max_temp_c"}) {
    bool threw = false;
    try { with(key, "-1"); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
  }
}

TEST(config_max_ram_util_pct) {
  std::string base = R"({"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":")" + std::string(64, '0') + "\"";
  CHECK(parse_config(base + "}").max_ram_util_pct == 95);
  CHECK(parse_config(base + R"(,"max_ram_util_pct":null})").max_ram_util_pct == 95);  // null = not set, as in Go and Rust
  for (std::string ok : {"100", "1.5", "1"}) parse_config(base + ",\"max_ram_util_pct\":" + ok + "}");
  for (std::string bad : {"0", "0.5", "101", "-1", "\"90\"", "true", "[90]"}) {
    bool threw = false;
    try { parse_config(base + ",\"max_ram_util_pct\":" + bad + "}"); } catch (const std::exception&) { threw = true; }
    if (!threw) throw std::runtime_error("accepted max_ram_util_pct " + bad);
  }
}

TEST(config_serve_public_network_is_strict) {
  std::string base = R"({"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":")" + std::string(64, '0') + "\"";
  CHECK(!parse_config(base + "}").serve_public_network);
  CHECK(parse_config(base + R"(,"serve_public_network":true})").serve_public_network);
  for (std::string bad : {"\"true\"", "1", "[true]"}) {
    bool threw = false;
    try { parse_config(base + ",\"serve_public_network\":" + bad + "}"); } catch (const std::exception&) { threw = true; }
    if (!threw) throw std::runtime_error("accepted serve_public_network " + bad);
  }
}

TEST(config_max_output_tokens) {
  std::string base = R"({"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":")" + std::string(64, '0') + "\"";
  CHECK_EQ(parse_config(base + "}").max_output_tokens, 4096u);
  CHECK_EQ(parse_config(base + R"(,"max_output_tokens":256})").max_output_tokens, 256u);
  for (std::string bad : {"0", "-1", "1.5", "\"4096\"", "true", "1048577", "[4096]", "1e30"}) {
    bool threw = false;
    try { parse_config(base + ",\"max_output_tokens\":" + bad + "}"); } catch (const std::exception&) { threw = true; }
    if (!threw) throw std::runtime_error("accepted max_output_tokens " + bad);
  }
}

// NODE-SPEC 11, vectors "backoff": jittered reconnect delay, doubling backoff, the retry rule and the constants.
// NODE-SPEC 3.3: only whole numbers in [0, 2^53-1] are forwarded, as integers; the rest is left out (CWE-20).
TEST(backend_timings_bounds) {
  auto all = [](const json& v) { return json{{"load_duration", v}, {"prompt_eval_duration", v}, {"eval_duration", v}}; };
  for (const json& v : {json(1500000), json(0), json(kMaxTimingNs), json(2.5e9)}) {
    json got = backend_timings(all(v));
    CHECK(got.size() == 3);
    for (auto& [k, x] : got.items()) CHECK(x.is_number_unsigned() && x.get<uint64_t>() == v.get<uint64_t>());
  }
  for (const json& v : {json(-1), json(1.5), json(kMaxTimingNs + 1), json(std::pow(2.0, 54)), json(UINT64_MAX),
                        json(std::numeric_limits<double>::infinity()), json("1500000"), json(true), json(nullptr),
                        json::object({{"ns", 1}}), json::array({1})}) {
    CHECK(backend_timings(all(v)).empty());
  }
  CHECK(backend_timings(json("done")).empty() && backend_timings(json{{"done", true}}).empty());
}

TEST(backoff_vectors) {
  json v = vectors()["backoff"];
  CHECK(!v["delay"].empty() && !v["retry"].empty());
  for (auto& c : v["delay"]) CHECK(std::fabs(backoff_delay(c["backoff_s"].get<double>(), c["r"].get<double>()) - c["delay_s"].get<double>()) < 1e-9);
  for (auto& c : v["next"]) CHECK_EQ(next_backoff(c["backoff_s"].get<double>()), c["next_s"].get<double>());
  for (auto& c : v["retry"]) CHECK_EQ(retryable(c["status"].get<int>()), c["retry"].get<bool>());
  CHECK_EQ(RETRY_ATTEMPTS, v["attempts"].get<int>());
  CHECK(v["retry_delays_s"] == json::array({RETRY_DELAYS_S[0], RETRY_DELAYS_S[1]}));
  CHECK_EQ(SHUTDOWN_GRACE_S, v["shutdown_grace_s"].get<double>());
  for (int i = 0; i < 200; i++) {
    double d = jittered(60);
    CHECK(d >= 30 && d < 60);
  }
  CHECK(is_terminal({{"type", "completed"}}) && is_terminal({{"type", "error"}}));
  CHECK(!is_terminal({{"type", "token"}}) && !is_terminal({{"type", 1}}) && !is_terminal(json::array()));
}

// send_with_retry: at most 3 attempts on network errors, 429 and 5xx; any other 4xx is final; nothing is retried
// once the node is stopping. (Uses the real 0.5 s / 1 s waits.)
TEST(send_with_retry_is_bounded_and_final_on_4xx) {
  struct Case { std::vector<int> fails; bool stopping; int status, calls; };
  const std::vector<Case> cases = {{{503}, false, 200, 2}, {{0, 429}, false, 200, 3}, {{503, 503, 503}, false, 503, 3},
                                   {{404}, false, 404, 1},  {{401}, false, 401, 1},    {{503}, true, 503, 1}};
  for (auto& c : cases) {
    int calls = 0, status = 200;
    try {
      send_with_retry([&] {
        calls++;
        if (calls <= (int)c.fails.size()) {
          int s = c.fails[calls - 1];
          if (s == 0) throw std::runtime_error("connection refused");  // not an HttpErr: counts as a network error
          throw HttpErr(s, "http status");
        }
      }, [&] { return c.stopping; });
    } catch (const HttpErr& e) {
      status = e.status;
    }
    CHECK_EQ(status, c.status);
    CHECK_EQ(calls, c.calls);
  }
}

// platform_file (NODE-SPEC section 10): every node accepts and refuses the same files.
// Security: oversized and malformed records fail closed at start-up (CWE-20, CWE-770).
TEST(platform_file_vectors) {
  json v = vectors();
  CHECK(v.contains("platform_file") && !v["platform_file"].empty());
  int i = 0;
  for (const auto& c : v["platform_file"]) {
    std::string p = (std::filesystem::temp_directory_path() / ("p2pnode-platform-" + std::to_string(i++) + ".json")).string();
    std::ofstream(p, std::ios::binary) << c["content"].get<std::string>();
    bool threw = false;
    json rec;
    try { rec = p2p::read_platform(p); } catch (...) { threw = true; }
    if (c["ok"].get<bool>()) CHECK(!threw && rec.is_object());
    else CHECK(threw);
  }
  CHECK(p2p::read_platform("").is_null());
  bool threw = false;
  try { p2p::read_platform("/nonexistent/p2pnode-platform.json"); } catch (...) { threw = true; }
  CHECK(threw);
}

TEST(pull_quota_vectors) {
  json v = vectors()["pull_quota"];
  CHECK(v.size() >= 20);
  for (auto& c : v) {
    PullQuota q(c["quota_bytes"].get<int64_t>(), c["used_bytes"].get<int64_t>());
    std::string got = q.start();
    int stop = -1;
    if (got.empty())
      for (size_t i = 0; i < c["events"].size(); i++)
        if (!(got = q.feed(c["events"][i])).empty()) { stop = (int)i; break; }
    if (got.empty()) {
      CHECK(!c["used_after"].is_null());
      got = q.finish(c["used_after"].get<int64_t>());
    }
    std::string want = st(c, "expect");
    if (want == "ok") want = "";
    if (got != want) throw std::runtime_error("pull_quota vector " + st(c, "name") + ": got '" + got + "' want '" + want + "'");
    if (c["stop_at"].is_null()) { if (stop != -1) throw std::runtime_error(st(c, "name") + ": stopped early"); }
    else if (stop != c["stop_at"].get<int>()) throw std::runtime_error(st(c, "name") + ": wrong stop index");
  }
}

TEST(pull_quota_sizes_and_config) {
  CHECK_EQ(quota_bytes(1.5), 1610612736);
  CHECK_EQ(quota_bytes(0), 0);
  CHECK_EQ(quota_bytes(-1), 0);
  CHECK_EQ(used_bytes({{"a", "d", 5}, {"b", "d", 0}, {"c", "d", -3}}), 5);
  CHECK_EQ(used_bytes({{"a", "d", INT64_MAX}, {"b", "d", INT64_MAX}}), 2 * PQ_TOTAL_CAP);  // each size counts at most 2^51
  CHECK_EQ(used_bytes(std::vector<Tag>(5000, Tag{"a", "d", INT64_MAX})), PQ_USED_CAP);       // the sum saturates
  std::string good = R"({"node_name":"n","gateway_url":"http://x","gateway_id":"g","gateway_public_key_hex":")" + std::string(64, 'a') + "\"";
  CHECK_EQ(parse_config(good + "}").max_model_disk_gb, 0.0);
  CHECK_EQ(parse_config(good + R"(,"max_model_disk_gb":12.5})").max_model_disk_gb, 12.5);
  CHECK_EQ(parse_config(good + R"(,"max_model_disk_gb":1048576})").max_model_disk_gb, 1048576.0);
  for (const char* bad : {"-1", "1048577", "true", "\"5\"", "1e30"}) {
    bool threw = false;
    try { parse_config(good + ",\"max_model_disk_gb\":" + bad + "}"); } catch (const std::exception&) { threw = true; }
    if (!threw) throw std::runtime_error(std::string("accepted max_model_disk_gb ") + bad);
  }
}

// NODE-SPEC 9.1 activity list, driven by the shared vectors ("activity"): the same cleaning, outcome mapping, kept
// fields and limit parsing as the Go, Python, TypeScript and Rust nodes.
// Percent-encodes a decoded query value ("+" in a raw query string would mean a space).
static std::string enc(const std::string& s) {
  static const char* hex = "0123456789ABCDEF";
  std::string o;
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') o += static_cast<char>(c);
    else { o += '%'; o += hex[c >> 4]; o += hex[c & 15]; }
  }
  return o;
}

TEST(activity_text_and_outcome_vectors) {
  json a = vectors()["activity"];
  for (auto& c : a["text"]) CHECK_EQ(activity_text(st(c, "in"), static_cast<size_t>(num(c, "n"))), st(c, "out"));
  for (auto& c : a["outcome"]) {
    auto got = activity_outcome(c["ok"].get<bool>(), st(c, "code"));
    CHECK_EQ(got.first, st(c, "outcome"));
    CHECK_EQ(got.second, st(c, "code_out"));
  }
}

TEST(activity_begin_vectors) {
  for (auto& c : vectors()["activity"]["begin"]) {
    Activity a;
    a.begin("c", st(c, "type"), c["body"]);
    a.end("c", true, "");
    uint64_t total = 0;
    json l = a.list(1, total);
    CHECK(total == 1 && l.size() == 1);
    json e = l[0];
    CHECK(st(e, "outcome") == "ok" && e["time"].is_number_integer() && e["ms"].is_number_integer());
    json kept = json::object();
    for (const char* k : {"command", "tool", "path", "workspace", "model"})
      if (e.contains(k)) kept[k] = e[k];
    CHECK_EQ(kept, c["entry"]);
    // SECURITY: nothing beyond the listed metadata (CWE-200).
    for (auto it = e.begin(); it != e.end(); ++it) {
      static const std::vector<std::string> ok = {"time", "command", "tool", "path", "workspace", "model", "outcome", "code", "ms"};
      CHECK(std::find(ok.begin(), ok.end(), it.key()) != ok.end());
    }
  }
}

TEST(activity_limit_vectors) {
  Activity a;
  for (int i = 0; i < 600; i++) {
    a.begin(std::to_string(i), "health_check", json());
    a.end(std::to_string(i), true, "");
  }
  for (auto& c : vectors()["activity"]["limit"]) {
    std::string q = c["q"].is_null() ? "" : "limit=" + enc(c["q"].get<std::string>());
    uint64_t total = 0;
    json got = a.list(activity_parse_limit(q), total);
    CHECK_EQ(static_cast<int64_t>(got.size()), static_cast<int64_t>(num(c, "count")));
    CHECK(total == 600);
  }
  for (const char* q : {"limit=%C2%B2", "limit=1e3", "limit=0x10", "limit=--3", "limit=%207%20", "x=1", "limit=%", "limit=%4"})
    CHECK_EQ(activity_parse_limit(q), ACTIVITY_DEFAULT_LIMIT);
  CHECK_EQ(activity_parse_limit("limit=" + std::string(5000, '9')), ACTIVITY_DEFAULT_LIMIT);
  CHECK_EQ(activity_parse_limit("limit=7&limit=9"), 7);
  CHECK_EQ(activity_parse_limit("a=1&limit=%2B5"), 5);
}

TEST(activity_ring_pending_and_refused) {
  Activity a;
  // SECURITY: the waiting map is bounded (CWE-770); the oldest waiting command is recorded as forwarded.
  for (size_t i = 0; i <= ACTIVITY_WAIT; i++) a.begin("w" + std::to_string(i), "run_inference", json::object());
  uint64_t total = 0;
  json l = a.list(10, total);
  CHECK(total == 1 && st(l[0], "outcome") == "forwarded");
  a.end("w0", true, "");  // already evicted: ignored
  a.settle("w1");
  a.end("w2", false, "deadline_exceeded");
  a.refused("unverified", "unauthenticated\nforged");
  l = a.list(10, total);
  CHECK(total == 4);
  CHECK(st(l[0], "command") == "unverified" && st(l[0], "outcome") == "refused");
  CHECK(st(l[0], "code").find('\n') == std::string::npos);
  CHECK(st(l[1], "outcome") == "failed" && st(l[1], "code") == "deadline_exceeded");
  CHECK(st(l[2], "outcome") == "forwarded");
  // The ring keeps the last ACTIVITY_CAP entries.
  Activity r;
  for (size_t i = 0; i < ACTIVITY_CAP + 20; i++) r.refused("x", "");
  CHECK(r.list(500, total).size() == ACTIVITY_CAP && total == ACTIVITY_CAP + 20);
}

// NODE-SPEC 12 job log lines: the shared "job_log" vectors (which gateway request ids are kept, CWE-117/CWE-113),
// ids and outcomes only (CWE-532), and a forged newline cannot start a fake line.
TEST(job_log_vectors_and_lines) {
  for (auto& c : vectors()["job_log"]["gateway_request_id"]) CHECK_EQ(gateway_request_id(c[0]), c[1].get<std::string>());
  std::vector<std::string> lines = {
      job_accepted_line("j1", {{"gateway_request_id", "req-0123456789abcdef"}, {"messages", "SECRET PROMPT"}}),
      job_accepted_line("j2\nFAKE", {{"gateway_request_id", "bad id\n"}}),
      job_ended_line("j1", {{"type", "completed"}, {"tokens", 3}}),
      job_ended_line("j2", {{"type", "error"}, {"error", {{"code", "resource_exhausted\nX"}, {"message", "SECRET"}}}}),
      job_ended_line("j3", {{"type", "error"}}),
  };
  std::vector<std::string> want = {
      "job j1 accepted (gateway request req-0123456789abcdef)",
      "job j2FAKE accepted (gateway request -)",
      "job j1 ended: completed",
      "job j2 ended: error resource_exhaustedX",
      "job j3 ended: error unknown",
  };
  CHECK(lines == want);
  for (auto& l : lines) CHECK(l.find("SECRET") == std::string::npos);
}
