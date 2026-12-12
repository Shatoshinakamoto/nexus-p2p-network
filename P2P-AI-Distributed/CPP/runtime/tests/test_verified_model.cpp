// test_verified_model.cpp -- PRC-D-06: the model is hashed and loaded from ONE open file (CWE-367).
// Purpose: proves VerifiedModelFile hashes the open descriptor, that a path swap AFTER the hash cannot change what
//   the loader reads (read_at and stable_path), that an in-place rewrite is detected by recheck(), and that size
//   caps, non-regular files and wrong digests fail closed. Also checks the validate_gguf_for_inference overload.
// Trust boundary: none (test-only); files live in a per-run temp directory and are removed afterwards.
// Security: CWE-367, CWE-345, CWE-770, CWE-59. The swap tests are POSIX-only (Windows denies the swap instead).
#include <sodium.h>

#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "p2pgpu/gguf_inference.hpp"
#include "p2pgpu/verified_model.hpp"

using namespace p2pgpu;
namespace fs = std::filesystem;

static int g_fail = 0, g_pass = 0;
#define CHECK(c) do { if (c) ++g_pass; else { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

static std::string sha_hex(const std::string& data) {
  unsigned char out[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(out, reinterpret_cast<const unsigned char*>(data.data()), data.size());
  static const char* hex = "0123456789abcdef";
  std::string s;
  for (unsigned char b : out) { s.push_back(hex[b >> 4]); s.push_back(hex[b & 15]); }
  return s;
}
static void write_file(const fs::path& p, const std::string& d) {
  std::ofstream f(p, std::ios::binary | std::ios::trunc);
  f.write(d.data(), static_cast<std::streamsize>(d.size()));
}
// Used only by the POSIX TOCTOU case below (#ifndef _WIN32); [[maybe_unused]] keeps the Windows -Werror build green.
[[maybe_unused]] static std::string read_path(const fs::path& p) {
  std::ifstream f(p, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

int main() {
  if (sodium_init() < 0) return 2;
  // SECURITY: unique scratch directory (mkdtemp-style) so parallel ctest runs never share files.
  fs::path dir = fs::temp_directory_path() / ("p2pgpu_vm_" + std::to_string(randombytes_random()));
  fs::create_directories(dir);
  const std::string good(3 * 1024 * 1024 + 17, 'g');  // > one 1 MiB hash chunk, odd size
  const std::string evil(good.size(), 'E');           // same size, different content
  const fs::path model = dir / "model.bin";
  write_file(model, good);

  // 1. Digest is of the open file and matches an independent computation.
  auto ok = VerifiedModelFile::open(model, sha_hex(good), 1ull << 30);
  CHECK(ok.ok());
  if (ok.ok()) {
    CHECK(ok.value().sha256() == sha_hex(good));
    CHECK(ok.value().size() == good.size());
    std::string buf(100, 0);
    CHECK(ok.value().read_at(5, buf.data(), buf.size()).ok());
    CHECK(buf == good.substr(5, 100));
    CHECK(ok.value().read_at(good.size() - 10, buf.data(), 11).error().code == ErrorCode::Truncated);   // past end
    CHECK(ok.value().read_at(~0ull, buf.data(), 2).error().code == ErrorCode::Truncated);              // overflow
    CHECK(ok.value().recheck().ok());
  }
  // Upper-case pin accepted; wrong or malformed pin refused.
  std::string upper = sha_hex(good);
  for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  CHECK(VerifiedModelFile::open(model, upper, 1ull << 30).ok());
  CHECK(VerifiedModelFile::open(model, std::string(64, '0'), 1ull << 30).error().code == ErrorCode::ChecksumMismatch);
  CHECK(VerifiedModelFile::open(model, "abc", 1ull << 30).error().code == ErrorCode::InvalidArgument);
  // 2. Size cap before hashing; missing file; directory is not a regular file.
  CHECK(VerifiedModelFile::open(model, "", 1024).error().code == ErrorCode::ResourceExhausted);
  CHECK(VerifiedModelFile::open(dir / "nope", "", 1ull << 30).error().code == ErrorCode::InvalidArgument);
  CHECK(VerifiedModelFile::open(dir, "", 1ull << 30).error().code == ErrorCode::InvalidArgument);

#ifndef _WIN32
  // 3. THE TOCTOU: verify, then an attacker renames a different file over the path, then the loader runs.
  {
    auto vm = VerifiedModelFile::open(model, sha_hex(good), 1ull << 30);
    CHECK(vm.ok());
    const fs::path attacker = dir / "attacker.bin";
    write_file(attacker, evil);
    fs::rename(attacker, model);                      // the swap, after the hash
    CHECK(read_path(model) == evil);                   // opening by path now yields the WRONG content (the old bug)
    if (vm.ok()) {
      // A loader that opens by the stable path still gets the verified inode, and read_at too.
      CHECK(read_path(vm.value().stable_path()) == good);
      std::string b(64, 0);
      CHECK(vm.value().read_at(0, b.data(), b.size()).ok());
      CHECK(b == good.substr(0, 64));
      // rename-over drops the old inode's link count, which bumps its ctime: recheck() conservatively reports a
      // change, so a swapped name makes the load fail closed (a DoS at worst), never load the wrong bytes.
      CHECK(vm.value().recheck().error().code == ErrorCode::InvalidTransition);
      // The validator's overload parses and hashes via the same inode: a bad-magic file is rejected for its
      // structure, never validated against the swapped bytes.
      InferenceConfig cfg;
      cfg.expected_sha256 = sha_hex(good);
      CHECK(validate_gguf_for_inference(vm.value(), cfg).error().code == ErrorCode::BadMagic);
    }
  }
  // 4. In-place rewrite of the verified inode is detected by recheck().
  {
    write_file(model, good);
    auto vm = VerifiedModelFile::open(model, sha_hex(good), 1ull << 30);
    CHECK(vm.ok());
    if (vm.ok()) {
      CHECK(vm.value().recheck().ok());
      { std::fstream f(model, std::ios::in | std::ios::out | std::ios::binary); f.seekp(10); f.write("ZZ", 2); }
      CHECK(vm.value().recheck().error().code == ErrorCode::InvalidTransition);
    }
  }
  // 5. A FIFO planted at the path must not hang open() (O_NONBLOCK) and is not a regular file.
  {
    const fs::path fifo = dir / "fifo";
    if (mkfifo(fifo.c_str(), 0600) == 0) CHECK(VerifiedModelFile::open(fifo, "", 1ull << 30).error().code == ErrorCode::InvalidArgument);
  }
#endif
  // 6. The path overload still validates a bad file with the same precedence as before (structure before pin).
  {
    write_file(model, good);
    InferenceConfig cfg;
    cfg.expected_sha256 = std::string(64, '0');
    CHECK(validate_gguf_for_inference(model, cfg).error().code == ErrorCode::BadMagic);
  }

  std::error_code ec;
  fs::remove_all(dir, ec);
  std::printf("test_verified_model: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
