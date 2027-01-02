// session_checkpoint.cpp -- implementation of session_checkpoint.hpp (sealed checkpoints and recovery loop).
// Trust boundaries and controls: see the header; SECURITY comments mark where each one is applied.
// Dependencies: libsodium (AEAD, CSPRNG, wiping); POSIX open/fsync/rename, or CreateFile/MoveFileEx on Windows.
#include "p2pgpu/session_checkpoint.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdio>
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace p2pgpu {
namespace {
// File: magic "P2CKPT1\n" | 24-byte nonce | ciphertext + 16-byte tag. The magic is authenticated as associated data.
constexpr std::array<uint8_t, 8> kCkptMagic{'P', '2', 'C', 'K', 'P', 'T', '1', '\n'};
constexpr size_t kNonce = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr size_t kTag = crypto_aead_xchacha20poly1305_ietf_ABYTES;
constexpr size_t kHead = 64 + 12;  // digest text | max_new | prompt count | generated count
constexpr size_t kMaxSealed = kCkptMagic.size() + kNonce + kTag + kHead + 4 * (kMaxCheckpointTokens + 4096);

void put32(std::vector<uint8_t>& o, uint32_t v) {
  for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
uint32_t get32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 |
         static_cast<uint32_t>(p[3]) << 24;
}

Status validate(const SessionCheckpoint& c) {
  bool hex = c.model_digest.size() == 64;
  for (char ch : c.model_digest) hex = hex && ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
  if (!hex) return Err(ErrorCode::InvalidArgument, "checkpoint model digest");
  if (c.prompt.empty() || c.prompt.size() > kMaxCheckpointTokens || c.max_new_tokens == 0 || c.max_new_tokens > 4096 ||
      c.generated.size() > c.max_new_tokens)
    return Err(ErrorCode::InvalidArgument, "checkpoint size");
  auto neg = [](int32_t t) { return t < 0; };
  if (std::any_of(c.prompt.begin(), c.prompt.end(), neg) || std::any_of(c.generated.begin(), c.generated.end(), neg))
    return Err(ErrorCode::InvalidArgument, "checkpoint token");
  return Ok();
}
}  // namespace

CheckpointKey::CheckpointKey(CheckpointKey&& o) noexcept : k(o.k) { sodium_memzero(o.k.data(), o.k.size()); }
CheckpointKey::~CheckpointKey() { sodium_memzero(k.data(), k.size()); }  // CWE-226

Result<std::vector<uint8_t>> seal_checkpoint(const SessionCheckpoint& c, const CheckpointKey& key) {
  if (auto s = validate(c); !s.ok()) return s.error();
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init");
  std::vector<uint8_t> plain(c.model_digest.begin(), c.model_digest.end());
  plain.reserve(kHead + 4 * (c.prompt.size() + c.generated.size()));
  put32(plain, c.max_new_tokens);
  put32(plain, static_cast<uint32_t>(c.prompt.size()));
  put32(plain, static_cast<uint32_t>(c.generated.size()));
  for (int32_t t : c.prompt) put32(plain, static_cast<uint32_t>(t));
  for (int32_t t : c.generated) put32(plain, static_cast<uint32_t>(t));
  std::vector<uint8_t> out(kCkptMagic.size() + kNonce + plain.size() + kTag);
  std::copy(kCkptMagic.begin(), kCkptMagic.end(), out.begin());
  uint8_t* nonce = out.data() + kCkptMagic.size();
  // SECURITY: a fresh random 192-bit nonce per save; collisions are negligible for any number of saves (CWE-323).
  randombytes_buf(nonce, kNonce);
  unsigned long long n = 0;
  const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(nonce + kNonce, &n, plain.data(), plain.size(), kCkptMagic.data(),
                                                            kCkptMagic.size(), nullptr, nonce, key.k.data());
  sodium_memzero(plain.data(), plain.size());  // the prompt's token ids (CWE-226)
  if (rc != 0) return Err(ErrorCode::InvalidArgument, "checkpoint encryption");
  return out;
}

Result<SessionCheckpoint> open_checkpoint(const std::vector<uint8_t>& s, const CheckpointKey& key) {
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init");
  if (s.size() > kMaxSealed) return Err(ErrorCode::PayloadTooLarge, "checkpoint");
  const size_t over = kCkptMagic.size() + kNonce + kTag;
  if (s.size() < over + kHead) return Err(ErrorCode::Truncated, "checkpoint");
  if (!std::equal(kCkptMagic.begin(), kCkptMagic.end(), s.begin())) return Err(ErrorCode::InvalidArgument, "not a checkpoint file");
  std::vector<uint8_t> p(s.size() - over);
  const uint8_t* nonce = s.data() + kCkptMagic.size();
  // SECURITY: nothing is parsed before the tag verifies (CWE-345).
  if (crypto_aead_xchacha20poly1305_ietf_decrypt(p.data(), nullptr, nullptr, nonce + kNonce, s.size() - kCkptMagic.size() - kNonce,
                                                 kCkptMagic.data(), kCkptMagic.size(), nonce, key.k.data()) != 0)
    return Err(ErrorCode::BadSignature, "checkpoint does not verify (wrong key or changed file)");
  SessionCheckpoint c;
  c.model_digest.assign(p.begin(), p.begin() + 64);
  c.max_new_tokens = get32(p.data() + 64);
  const uint64_t np = get32(p.data() + 68), ng = get32(p.data() + 72);
  const bool fits = p.size() == kHead + 4 * (np + ng);  // 64-bit sum of two 32-bit counts: no overflow (CWE-190)
  if (fits) {
    for (uint64_t i = 0; i < np + ng; ++i)
      (i < np ? c.prompt : c.generated).push_back(static_cast<int32_t>(get32(p.data() + kHead + 4 * i)));
  }
  sodium_memzero(p.data(), p.size());
  if (!fits) return Err(ErrorCode::InvalidArgument, "checkpoint length");
  if (auto v = validate(c); !v.ok()) return v.error();
  return c;
}

Status write_checkpoint_file(const std::string& path, const std::vector<uint8_t>& sealed) {
  if (path.empty()) return Err(ErrorCode::InvalidArgument, "checkpoint path");
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init");
  // A random name in the same directory, created exclusively: neither a symlink planted there nor another head's
  // temporary file is ever written through (CWE-59, CWE-377).
  const std::string tmp = path + "." + std::to_string(randombytes_random()) + ".tmp";
#ifdef _WIN32
  // The content is encrypted; the file inherits the directory's ACL. The Win32 calls are used, not fopen's exclusive
  // mode "x": msvcrt.dll, the C library of many MinGW builds, refuses that mode, so every save would fail there.
  // SECURITY: CREATE_NEW fails when the name exists, and FILE_FLAG_OPEN_REPARSE_POINT makes a planted link count as
  // existing instead of being followed (CWE-59, CWE-377). No sharing, and no handle inheritance (null attributes).
  const HANDLE h = CreateFileA(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE) return Err(ErrorCode::InvalidArgument, "checkpoint file not writable");
  size_t off = 0;
  while (off < sealed.size()) {
    // WriteFile takes a 32-bit length, so a larger buffer goes in parts (CWE-190).
    const DWORD part = static_cast<DWORD>(std::min<size_t>(sealed.size() - off, size_t{1} << 30));
    DWORD n = 0;
    if (!WriteFile(h, sealed.data() + off, part, &n, nullptr) || n == 0) break;
    off += n;
  }
  // On disk before the rename, like fsync below: a power cut leaves the old checkpoint or the new one, never half.
  const bool ok = off == sealed.size() && FlushFileBuffers(h) != 0;
  if (!CloseHandle(h) || !ok || !MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    (void)DeleteFileA(tmp.c_str());
    return Err(ErrorCode::InvalidArgument, "checkpoint file not written");
  }
#else
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
  if (fd < 0) return Err(ErrorCode::InvalidArgument, "checkpoint file not writable");
  size_t off = 0;
  while (off < sealed.size()) {
    const ssize_t n = ::write(fd, sealed.data() + off, sealed.size() - off);
    if (n <= 0) break;
    off += static_cast<size_t>(n);
  }
  const bool ok = off == sealed.size() && ::fsync(fd) == 0;
  if (::close(fd) != 0 || !ok || std::rename(tmp.c_str(), path.c_str()) != 0) {
    (void)::unlink(tmp.c_str());
    return Err(ErrorCode::InvalidArgument, "checkpoint file not written");
  }
#endif
  return Ok();
}

Result<StageGeneration> generate_with_recovery(SessionCheckpoint& c, const RecoveryConfig& cfg,
                                               const SessionAttempt& attempt) {
  if (auto s = validate(c); !s.ok()) return s.error();
  if (!attempt || cfg.max_attempts == 0 || cfg.max_attempts > kMaxRecoveryAttempts)
    return Err(ErrorCode::InvalidArgument, "recovery config");
  auto event = [&](const std::string& m) { if (cfg.on_event) cfg.on_event(m); };
  auto save = [&] {
    if (!cfg.save) return;
    if (auto s = cfg.save(c); !s.ok()) event(std::string("event=checkpoint_failed code=") + to_string(s.error().code));
  };
  StageGeneration total;
  Error last = Err(ErrorCode::InvalidArgument, "no attempt");
  for (uint32_t a = 0; a < cfg.max_attempts; ++a) {
    if (c.generated.size() >= c.max_new_tokens) { total.tokens = c.generated; return total; }  // already complete
    std::vector<int32_t> prompt = c.prompt;
    prompt.insert(prompt.end(), c.generated.begin(), c.generated.end());
    const uint32_t left = c.max_new_tokens - static_cast<uint32_t>(c.generated.size());
    uint32_t since_save = 0, fresh = 0;
    auto r = attempt(a, prompt, left, [&](int32_t t) {
      // SECURITY: never more than asked for, whatever the session does (CWE-770).
      if (fresh >= left || t < 0) return;
      ++fresh;
      c.generated.push_back(t);
      if (cfg.on_token) cfg.on_token(t);
      if (cfg.checkpoint_every != 0 && ++since_save >= cfg.checkpoint_every) { since_save = 0; save(); }
    });
    if (r.ok()) {
      total.remote_steps += r.value().remote_steps;
      total.hit_eos = r.value().hit_eos;
      total.cancelled = r.value().cancelled;
      total.tokens = c.generated;
      if (total.cancelled) save();  // planned stop: another head can take over from here
      return total;
    }
    last = r.error();
    save();
    event("event=session_lost attempt=" + std::to_string(a + 1) + " code=" + to_string(last.code) +
          " tokens_kept=" + std::to_string(c.generated.size()));
  }
  return last;
}

}  // namespace p2pgpu
