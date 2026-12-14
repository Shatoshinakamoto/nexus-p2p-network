// Crypto: hex/base64, SHA-256, Ed25519 (Monocypher, SHA-512 variant = RFC 8032), signed envelope verification.
// SECURITY: CWE-345 verify-before-use, CWE-294 replay cache, CWE-330 OS CSPRNG for keys/nonces. The identity key
// file is created owner-only (0600) with O_EXCL, checked with fstat on load (CWE-732, CWE-367), and the seed
// and signing key are wiped after use (CWE-226). On Windows the file gets a protected owner-only DACL at creation
// (current user + SYSTEM), reparse points are refused, and on load an unsafe DACL is tightened (if this user owns
// the file) or refused (NIST SP 800-57, AC-6; CWE-732, CWE-59).
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <monocypher.h>
#include <monocypher-ed25519.h>
#include "p2p.hpp"
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <cstdio>
#include <memory>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#endif

namespace p2p {

std::string hex_encode(const uint8_t* d, size_t n) {
  static const char* H = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) { s += H[d[i] >> 4]; s += H[d[i] & 15]; }
  return s;
}
std::string hex_encode(const std::vector<uint8_t>& v) { return hex_encode(v.data(), v.size()); }
bool hex_decode(const std::string& s, std::vector<uint8_t>& out) {
  out.clear();
  if (s.size() % 2) return false;
  auto nib = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
  for (size_t i = 0; i < s.size(); i += 2) {
    int a = nib(s[i]), b = nib(s[i + 1]);
    if (a < 0 || b < 0) return false;
    out.push_back((uint8_t)(a * 16 + b));
  }
  return true;
}

static const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string base64_encode(const std::vector<uint8_t>& b) {
  std::string o;
  size_t i = 0;
  for (; i + 2 < b.size(); i += 3) {
    uint32_t v = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
    o += B64[v >> 18]; o += B64[(v >> 12) & 63]; o += B64[(v >> 6) & 63]; o += B64[v & 63];
  }
  if (i + 1 == b.size()) {
    uint32_t v = b[i] << 16;
    o += B64[v >> 18]; o += B64[(v >> 12) & 63]; o += "==";
  } else if (i + 2 == b.size()) {
    uint32_t v = (b[i] << 16) | (b[i + 1] << 8);
    o += B64[v >> 18]; o += B64[(v >> 12) & 63]; o += B64[(v >> 6) & 63]; o += '=';
  }
  return o;
}
// Strict standard base64 with padding (rejects whitespace/garbage).
bool base64_decode(const std::string& s, std::vector<uint8_t>& out) {
  out.clear();
  if (s.size() % 4) return false;
  auto val = [](char c) -> int { const char* p = strchr(B64, c); return (c && p) ? (int)(p - B64) : -1; };
  for (size_t i = 0; i < s.size(); i += 4) {
    int pad = 0;
    uint32_t v = 0;
    for (int j = 0; j < 4; j++) {
      char c = s[i + j];
      if (c == '=') {
        if (i + 4 != s.size() || j < 2) return false;
        pad++;
        v <<= 6;
      } else {
        if (pad) return false;
        int x = val(c);
        if (x < 0) return false;
        v = (v << 6) | (uint32_t)x;
      }
    }
    out.push_back((v >> 16) & 255);
    if (pad < 2) out.push_back((v >> 8) & 255);
    if (pad < 1) out.push_back(v & 255);
  }
  return true;
}

// ---- SHA-256 (FIPS 180-4) ----
static std::vector<uint8_t> sha256(const std::vector<uint8_t>& m) {
  static const uint32_t K[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  std::vector<uint8_t> d = m;
  uint64_t bits = (uint64_t)m.size() * 8;
  d.push_back(0x80);
  while (d.size() % 64 != 56) d.push_back(0);
  for (int i = 7; i >= 0; i--) d.push_back((uint8_t)(bits >> (i * 8)));
  auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
  for (size_t off = 0; off < d.size(); off += 64) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (d[off + 4 * i] << 24) | (d[off + 4 * i + 1] << 16) | (d[off + 4 * i + 2] << 8) | d[off + 4 * i + 3];
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], dd = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
      uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      hh = g; g = f; f = e; e = dd + t1; dd = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += dd; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  std::vector<uint8_t> o;
  for (int i = 0; i < 8; i++) for (int j = 3; j >= 0; j--) o.push_back((uint8_t)(h[i] >> (j * 8)));
  return o;
}
std::string sha256_hex(const std::vector<uint8_t>& b) { return hex_encode(sha256(b)); }

std::vector<uint8_t> random_bytes(size_t n) {
  std::vector<uint8_t> v(n);
#ifdef _WIN32
  if (BCryptGenRandom(nullptr, v.data(), (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) throw std::runtime_error("CSPRNG failure");
#else
  std::ifstream f("/dev/urandom", std::ios::binary);
  if (!f.read((char*)v.data(), (std::streamsize)n)) throw std::runtime_error("CSPRNG failure");
#endif
  return v;
}

static void put(std::vector<uint8_t>& o, const std::string& s) { o.insert(o.end(), s.begin(), s.end()); }
static void be(std::vector<uint8_t>& o, uint64_t v, int n) { for (int i = n - 1; i >= 0; i--) o.push_back((uint8_t)(v >> (i * 8))); }

std::vector<uint8_t> auth_bytes(const std::vector<uint8_t>& cn, const std::vector<uint8_t>& sn, const std::string& gid) {
  std::vector<uint8_t> o;
  put(o, "P2PNODE-AUTH-V1");
  o.insert(o.end(), cn.begin(), cn.end());
  o.insert(o.end(), sn.begin(), sn.end());
  put(o, gid);
  return o;
}
std::vector<uint8_t> envelope_bytes(const std::string& gid, int64_t issued, int64_t expires, const std::vector<uint8_t>& nonce, const std::vector<uint8_t>& payload) {
  std::vector<uint8_t> o;
  put(o, "P2PNODE-CMD-V1");
  be(o, gid.size(), 2);
  put(o, gid);
  be(o, (uint64_t)issued, 8);
  be(o, (uint64_t)expires, 8);
  be(o, nonce.size(), 2);
  o.insert(o.end(), nonce.begin(), nonce.end());
  o.insert(o.end(), payload.begin(), payload.end());
  return o;
}

bool verify_signature(const std::vector<uint8_t>& pub, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
  if (pub.size() != 32 || sig.size() != 64) return false;
  return crypto_ed25519_check(sig.data(), pub.data(), msg.data(), msg.size()) == 0;
}

Identity::Identity(const std::vector<uint8_t>& seed) {
  if (seed.size() != 32) throw std::runtime_error("identity key must be 32 bytes");
  uint8_t s[32], pk[32];
  memcpy(s, seed.data(), 32);  // key_pair wipes its seed argument
  crypto_ed25519_key_pair(sk_, pk, s);
  pub.assign(pk, pk + 32);
  peer_id = sha256_hex(pub).substr(0, 40);
}
Identity::~Identity() { crypto_wipe(sk_, sizeof sk_); }  // SECURITY: no signing key left in freed memory (CWE-226)

namespace {
// Wipes a buffer that held secret material; crypto_wipe is not optimized away (CWE-226, CWE-14).
void wipe(std::string& s) { if (!s.empty()) crypto_wipe(&s[0], s.size()); }
void wipe(std::vector<uint8_t>& v) { if (!v.empty()) crypto_wipe(v.data(), v.size()); }
#ifndef _WIN32
// Closes a POSIX file descriptor when it goes out of scope.
struct FdCloser {
  int fd;
  ~FdCloser() { if (fd >= 0) ::close(fd); }
};
#else
// ---- Windows identity-key file protection ----
struct HandleCloser {
  HANDLE h;
  ~HandleCloser() { if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h); }
};
struct LocalFreer {
  void operator()(void* p) const { if (p) LocalFree(p); }
};

std::wstring widen(const std::string& u8) {
  if (u8.empty()) return L"";
  const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, u8.data(), (int)u8.size(), nullptr, 0);
  if (n <= 0) throw std::runtime_error("identity key path is not valid UTF-8");
  std::wstring w((size_t)n, L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, u8.data(), (int)u8.size(), &w[0], n);
  return w;
}

// The SID of the account this process runs as (token user), as an owned buffer.
std::vector<uint8_t> current_user_sid() {
  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) throw std::runtime_error("cannot open process token");
  HandleCloser tc{tok};
  DWORD len = 0;
  GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
  std::vector<uint8_t> buf(len ? len : 1);
  if (!GetTokenInformation(tok, TokenUser, buf.data(), len, &len)) throw std::runtime_error("cannot read process token user");
  PSID sid = reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid;
  std::vector<uint8_t> out(GetLengthSid(sid));
  if (!CopySid((DWORD)out.size(), out.data(), sid)) throw std::runtime_error("cannot copy user SID");
  return out;
}

bool is_well_known(PSID sid, WELL_KNOWN_SID_TYPE t) { return IsWellKnownSid(sid, t) != FALSE; }

// SECURITY: a protected DACL (no inherited ACEs) granting full control to the current user and SYSTEM only.
// "P" = protected; FA = file all access. Built from the SID string, so no untrusted input reaches SDDL.
std::unique_ptr<void, LocalFreer> owner_only_sd(const std::vector<uint8_t>& user) {
  LPSTR sid_str = nullptr;
  if (!ConvertSidToStringSidA((PSID)user.data(), &sid_str)) throw std::runtime_error("cannot format user SID");
  std::unique_ptr<void, LocalFreer> sid_holder(sid_str);
  const std::string sddl = std::string("D:P(A;;FA;;;") + sid_str + ")(A;;FA;;;SY)";
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
    throw std::runtime_error("cannot build owner-only security descriptor");
  return std::unique_ptr<void, LocalFreer>(sd);
}

// True when every allow ACE names the current user, SYSTEM or Administrators (the OpenSSH private-key rule).
// A NULL DACL (everyone full access) or any other allow-type ACE is unsafe. Deny ACEs are always fine.
bool dacl_is_owner_only(PACL dacl, const std::vector<uint8_t>& user) {
  if (dacl == nullptr) return false;
  ACL_SIZE_INFORMATION info{};
  if (!GetAclInformation(dacl, &info, sizeof info, AclSizeInformation)) return false;
  for (DWORD i = 0; i < info.AceCount; ++i) {
    void* ace = nullptr;
    if (!GetAce(dacl, i, &ace)) return false;
    const auto* hdr = static_cast<ACE_HEADER*>(ace);
    if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) continue;
    if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;  // object/callback/conditional ACEs: refuse
    PSID sid = (PSID)&static_cast<ACCESS_ALLOWED_ACE*>(ace)->SidStart;
    if (EqualSid(sid, (PSID)user.data()) || is_well_known(sid, WinLocalSystemSid) || is_well_known(sid, WinBuiltinAdministratorsSid))
      continue;
    return false;
  }
  return true;
}

// Owner is acceptable when it is this user or Administrators (elevated tokens own new files as Administrators).
bool owner_is_us(PSID owner, const std::vector<uint8_t>& user) {
  return owner != nullptr && (EqualSid(owner, (PSID)user.data()) || is_well_known(owner, WinBuiltinAdministratorsSid));
}
#endif
}  // namespace

Identity Identity::load_or_create(const std::string& path) {
#ifndef _WIN32
  // SECURITY: the seed is this node's signing secret (NIST SP 800-57 key protection, CWE-522/CWE-732).
  // Load: open first and check the opened file with fstat, so the checked file is the read file (CWE-367).
  // O_NONBLOCK keeps a FIFO at the path from blocking before the regular-file check.
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  const int open_errno = errno;
  if (fd >= 0) {
    FdCloser closer{fd};
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) throw std::runtime_error("identity key file is not a regular file");
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
      // Older versions created the file with the process umask (often 0644). Tighten a file this user owns,
      // so upgrades keep working, and say so; refuse one owned by someone else (deny by default).
      if (st.st_uid != ::geteuid())
        throw std::runtime_error("identity key file is accessible by group or others and owned by another user (chmod 600 it)");
      if (::fchmod(fd, S_IRUSR | S_IWUSR) != 0)
        throw std::runtime_error("cannot restrict identity key file permissions (chmod 600 it)");
      log_printf(
                   "warning: identity key file %s was accessible by group or others; permissions set to 0600. "
                   "If other users could read it, rotate the key (this changes the node's peer id).\n",
                   path.c_str());
    }
    if (st.st_size > 256) throw std::runtime_error("identity key file too large");
    std::string t(256, '\0');
    size_t len = 0;
    while (len < t.size()) {
      const ssize_t r = ::read(fd, &t[len], t.size() - len);
      if (r < 0 && errno == EINTR) continue;
      if (r < 0) { wipe(t); throw std::runtime_error("cannot read identity key file"); }
      if (r == 0) break;
      len += static_cast<size_t>(r);
    }
    while (len > 0 && isspace(static_cast<unsigned char>(t[len - 1]))) --len;  // trailing newline from editors
    std::string hexs = t.substr(0, len);
    wipe(t);
    std::vector<uint8_t> seed;
    seed.reserve(32);  // no reallocation, so no stray copies of the seed in freed memory
    const bool ok = hex_decode(hexs, seed) && seed.size() == 32;
    wipe(hexs);
    if (!ok) { wipe(seed); throw std::runtime_error("identity key file must hold 64 hex characters"); }
    Identity id(seed);
    wipe(seed);
    return id;
  }
  if (open_errno != ENOENT) throw std::runtime_error("cannot open identity key file");

  // Create: O_CREAT|O_EXCL never follows or overwrites anything already at the path, including a symlink
  // planted there (CWE-59, CWE-367), and mode 0600 is applied atomically at creation (the umask can only
  // remove bits). The seed comes from the OS CSPRNG (CWE-330).
  auto seed = random_bytes(32);
  std::string hex = hex_encode(seed);
  hex.push_back('\n');
  const int wfd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
  if (wfd < 0) { wipe(seed); wipe(hex); throw std::runtime_error("cannot create identity key file"); }
  {
    FdCloser closer{wfd};
    size_t off = 0;
    while (off < hex.size()) {
      const ssize_t w = ::write(wfd, hex.data() + off, hex.size() - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { wipe(seed); wipe(hex); ::unlink(path.c_str()); throw std::runtime_error("cannot write identity key file"); }
      off += static_cast<size_t>(w);
    }
    // Durable before use: a node that crashed right after first start must not come back with a new identity.
    if (::fsync(wfd) != 0) { wipe(seed); wipe(hex); ::unlink(path.c_str()); throw std::runtime_error("cannot sync identity key file"); }
  }
  wipe(hex);
  Identity id(seed);
  wipe(seed);
  return id;
#else
  // SECURITY: the seed is this node's signing secret (NIST SP 800-57 key protection, CWE-522/CWE-732).
  const std::wstring wpath = widen(path);
  const std::vector<uint8_t> user = current_user_sid();
  // Load: open the path itself, never what a reparse point (symlink/junction) points at (CWE-59), and check the
  // opened handle, so the checked file is the read file (CWE-367). WRITE_DAC lets us tighten an unsafe ACL.
  HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ | READ_CONTROL | WRITE_DAC, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED)  // not allowed WRITE_DAC: read-only check
    h = CreateFileW(wpath.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  const DWORD open_err = h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
  if (h != INVALID_HANDLE_VALUE) {
    HandleCloser hc{h};
    BY_HANDLE_FILE_INFORMATION fi{};
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
      throw std::runtime_error("identity key file is not a regular file");
    if (fi.nFileSizeHigh != 0 || fi.nFileSizeLow > 256) throw std::runtime_error("identity key file too large");
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sdp = nullptr;
    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &dacl,
                        nullptr, &sdp) != ERROR_SUCCESS)
      throw std::runtime_error("cannot read identity key file permissions");
    std::unique_ptr<void, LocalFreer> sd_holder(sdp);
    if (!dacl_is_owner_only(dacl, user)) {
      // Older versions created the file with inherited ACLs (often readable by Users). Tighten a file this user
      // owns, so upgrades keep working, and say so; refuse one owned by someone else (deny by default).
      if (!owner_is_us(owner, user))
        throw std::runtime_error("identity key file is readable by other accounts and owned by another user (fix its ACL)");
      auto sd = owner_only_sd(user);
      BOOL present = FALSE, defaulted = FALSE;
      PACL new_dacl = nullptr;
      if (!GetSecurityDescriptorDacl(sd.get(), &present, &new_dacl, &defaulted) ||
          SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr,
                          new_dacl, nullptr) != ERROR_SUCCESS)
        throw std::runtime_error("cannot restrict identity key file permissions (set an owner-only ACL)");
      log_printf(
                   "warning: identity key file %s was readable by other accounts; its ACL is now owner-only. "
                   "If other users could read it, rotate the key (this changes the node's peer id).\n",
                   path.c_str());
    }
    std::string t(256, '\0');
    DWORD got = 0;
    if (!ReadFile(h, &t[0], (DWORD)t.size(), &got, nullptr)) { wipe(t); throw std::runtime_error("cannot read identity key file"); }
    size_t len = got;
    while (len > 0 && isspace(static_cast<unsigned char>(t[len - 1]))) --len;  // trailing newline from editors
    std::string hexs = t.substr(0, len);
    wipe(t);
    std::vector<uint8_t> seed;
    seed.reserve(32);
    const bool ok = hex_decode(hexs, seed) && seed.size() == 32;
    wipe(hexs);
    if (!ok) { wipe(seed); throw std::runtime_error("identity key file must hold 64 hex characters"); }
    Identity id(seed);
    wipe(seed);
    return id;
  }
  if (open_err != ERROR_FILE_NOT_FOUND) throw std::runtime_error("cannot open identity key file");

  // Create: CREATE_NEW never opens or overwrites anything already at the path (including a planted reparse
  // point), and the owner-only protected DACL is applied atomically at creation (CWE-59, CWE-367, CWE-732).
  auto sd = owner_only_sd(user);
  SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd.get(), FALSE};
  HANDLE w = CreateFileW(wpath.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
  if (w == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot create identity key file");
  auto seed = random_bytes(32);
  std::string hex = hex_encode(seed);
  hex.push_back('\n');
  {
    HandleCloser wc{w};
    DWORD put = 0;
    // Durable before use: a node that crashed right after first start must not come back with a new identity.
    if (!WriteFile(w, hex.data(), (DWORD)hex.size(), &put, nullptr) || put != hex.size() || !FlushFileBuffers(w)) {
      wipe(seed); wipe(hex);
      CloseHandle(w); wc.h = INVALID_HANDLE_VALUE;
      DeleteFileW(wpath.c_str());
      throw std::runtime_error("cannot write identity key file");
    }
  }
  wipe(hex);
  Identity id(seed);
  wipe(seed);
  return id;
#endif
}
std::vector<uint8_t> Identity::sign(const std::vector<uint8_t>& msg) const {
  std::vector<uint8_t> sig(64);
  crypto_ed25519_sign(sig.data(), sk_, msg.data(), msg.size());
  return sig;
}

std::string EnvelopeVerifier::verify(const json& env, int64_t now, json& cmd) {
  const char* BAD = "invalid_argument";
  auto s = [&](const char* k, std::string& o) { auto it = env.find(k); if (it == env.end() || !it->is_string()) return false; o = it->get<std::string>(); return true; };
  // SECURITY: an integer in the signed 64-bit range. nlohmann stores values above INT64_MAX as unsigned, and get<int64_t>
  // would wrap them to negative numbers (CWE-190, CWE-20; NODE-SPEC 3.1).
  auto n = [&](const char* k, int64_t& o) {
    auto it = env.find(k);
    if (it == env.end() || !it->is_number_integer()) return false;
    if (it->is_number_unsigned() && it->get<uint64_t>() > static_cast<uint64_t>(INT64_MAX)) return false;
    o = it->get<int64_t>();
    return true;
  };
  std::string gid, nonce_hex, sig_hex, payload_b64;
  int64_t issued, expires;
  if (!env.is_object() || !s("gateway_id", gid) || !n("issued_at_unix", issued) || !n("expires_at_unix", expires) || !s("nonce_hex", nonce_hex) ||
      !s("signature_hex", sig_hex) || !s("payload_b64", payload_b64))
    return BAD;
  std::vector<uint8_t> nonce, sig, payload;
  if (!hex_decode(nonce_hex, nonce) || !hex_decode(sig_hex, sig) || !base64_decode(payload_b64, payload)) return BAD;
  // Canonical base64 only: base64_decode also accepts non-zero padding bits, which Go and Rust refuse (NODE-SPEC 3.1).
  if (base64_encode(payload) != payload_b64) return BAD;
  if (gid != gid_) return "untrusted_gateway";
  // SECURITY: the envelope is not authenticated yet, and a signed int64 difference that overflows is undefined
  // behaviour (CWE-190); with issued = INT64_MIN it wrapped and passed this check. When expires > issued the true
  // difference is below 2^64, so the unsigned difference is exact.
  if (expires <= issued || static_cast<uint64_t>(expires) - static_cast<uint64_t>(issued) > static_cast<uint64_t>(MAX_TTL))
    return "ttl_too_long";
  if (issued > now + MAX_SKEW) return "from_future";
  if (now >= expires) return "expired";
  if (nonce.size() < 8 || !verify_signature(pub_, envelope_bytes(gid, issued, expires, nonce, payload), sig)) return "bad_signature";
  {
    // SECURITY: key the replay cache on the decoded nonce, not the received text. Hex is case-insensitive, so the
    // same signed envelope with "A1B2..." in place of "a1b2..." would otherwise be accepted again (CWE-294).
    std::string key = hex_encode(nonce);
    std::lock_guard<std::mutex> g(mu_);
    if (seen_.count(key)) return "replay";
    seen_.insert(key);
    order_.push_back(key);
    while (order_.size() > 4096) { seen_.erase(order_.front()); order_.pop_front(); }
  }
  json p = json::parse(payload.begin(), payload.end(), nullptr, false);
  if (!p.is_object()) return BAD;
  cmd = std::move(p);
  return "";
}
}  // namespace p2p
