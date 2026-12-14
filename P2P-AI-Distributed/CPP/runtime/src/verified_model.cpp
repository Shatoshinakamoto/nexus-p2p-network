// verified_model.cpp -- see verified_model.hpp. One open descriptor is hashed, then reused or re-addressed by
// inode for loading, so the digest check and the load cannot see two different files (CWE-367).
// Inputs: model path, optional digest pin, size cap. Outputs: VerifiedModelFile or an Error without file bytes.
// Security: CWE-367, CWE-345, CWE-770, CWE-125, CWE-59; NIST SI-7. Dependency: libsodium SHA-256.
#include "p2pgpu/verified_model.hpp"

#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace p2pgpu {

struct VerifiedModelFile::Impl {
#ifdef _WIN32
  HANDLE h = INVALID_HANDLE_VALUE;
  FILETIME mtime{};
#else
  int fd = -1;
  struct timespec mtime{}, ctime{};
  dev_t dev = 0;
  ino_t ino = 0;
#endif
  uint64_t size = 0;
};

namespace {
std::string hex_lower(const unsigned char* p, size_t n) {
  static const char* hex = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; ++i) { s.push_back(hex[p[i] >> 4]); s.push_back(hex[p[i] & 15]); }
  return s;
}
}  // namespace

VerifiedModelFile::~VerifiedModelFile() {
  if (!impl_) return;
#ifdef _WIN32
  if (impl_->h != INVALID_HANDLE_VALUE) CloseHandle(impl_->h);
#else
  if (impl_->fd >= 0) ::close(impl_->fd);
#endif
  delete impl_;
}

VerifiedModelFile::VerifiedModelFile(VerifiedModelFile&& o) noexcept
    : impl_(o.impl_), sha256_(std::move(o.sha256_)), size_(o.size_), stable_(std::move(o.stable_)) {
  o.impl_ = nullptr;
}

VerifiedModelFile& VerifiedModelFile::operator=(VerifiedModelFile&& o) noexcept {
  if (this != &o) {
    this->~VerifiedModelFile();
    impl_ = o.impl_; sha256_ = std::move(o.sha256_); size_ = o.size_; stable_ = std::move(o.stable_);
    o.impl_ = nullptr;
  }
  return *this;
}

Result<VerifiedModelFile> VerifiedModelFile::open(const std::filesystem::path& path,
                                                  const std::string& expected_sha256, uint64_t max_bytes) {
  // SECURITY: validate the pin text first so a malformed pin never turns into "no pin" (fail closed, CWE-754).
  std::string want;
  if (!expected_sha256.empty()) {
    want = expected_sha256;
    for (char& c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (want.size() != 64 || !std::all_of(want.begin(), want.end(), [](unsigned char c) { return std::isxdigit(c); }))
      return Err(ErrorCode::InvalidArgument, "expected_sha256 must be 64 hex characters");
  }
  if (sodium_init() < 0) return Err(ErrorCode::InvalidArgument, "libsodium init failed");

  VerifiedModelFile v;
  v.impl_ = new Impl();
  crypto_hash_sha256_state st;
  crypto_hash_sha256_init(&st);
  std::vector<unsigned char> buf(1u << 20);

#ifdef _WIN32
  // SECURITY: FILE_SHARE_READ only (no WRITE/DELETE share): while we hold the handle nobody can write, rename
  // over or delete the file, so the swap is impossible, not merely detected (CWE-367).
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return Err(ErrorCode::InvalidArgument, "cannot open model file");
  v.impl_->h = h;
  if (GetFileType(h) != FILE_TYPE_DISK) return Err(ErrorCode::InvalidArgument, "model is not a regular file");
  LARGE_INTEGER li;
  if (!GetFileSizeEx(h, &li) || li.QuadPart < 0) return Err(ErrorCode::InvalidArgument, "cannot stat model file");
  v.impl_->size = static_cast<uint64_t>(li.QuadPart);
  FILETIME ct, at, wt;
  if (GetFileTime(h, &ct, &at, &wt)) v.impl_->mtime = wt;
  v.stable_ = path;
#else
  // SECURITY: O_CLOEXEC keeps the descriptor out of child processes (CWE-403); O_NONBLOCK stops a FIFO planted
  // at the path from hanging open() (CWE-400); the regular-file test below is on the OPENED object (CWE-59).
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return Err(ErrorCode::InvalidArgument, "cannot open model file");
  v.impl_->fd = fd;
  struct stat sb;
  if (::fstat(fd, &sb) != 0) return Err(ErrorCode::InvalidArgument, "cannot stat model file");
  if (!S_ISREG(sb.st_mode)) return Err(ErrorCode::InvalidArgument, "model is not a regular file");
  v.impl_->size = static_cast<uint64_t>(sb.st_size);
  v.impl_->mtime = sb.st_mtim;
  v.impl_->ctime = sb.st_ctim;
  v.impl_->dev = sb.st_dev;
  v.impl_->ino = sb.st_ino;
#ifdef __linux__
  v.stable_ = std::filesystem::path("/proc/self/fd/" + std::to_string(fd));
#else
  v.stable_ = path;  // SECURITY-WARNING: no procfs; later opens by name are not pinned to this inode.
#endif
#endif
  // SECURITY: size cap before reading anything (CWE-770).
  if (v.impl_->size > max_bytes) return Err(ErrorCode::ResourceExhausted, "model file exceeds max_model_bytes");
  v.size_ = v.impl_->size;

  // Hash FROM THE DESCRIPTOR, in bounded chunks, never trusting the size alone (the file may be growing).
  uint64_t off = 0;
  while (off < v.size_) {
    const size_t want_n = static_cast<size_t>(std::min<uint64_t>(buf.size(), v.size_ - off));
    if (auto s = v.read_at(off, buf.data(), want_n); !s.ok()) return Err(ErrorCode::Truncated, "read error while hashing model");
    crypto_hash_sha256_update(&st, buf.data(), want_n);
    off += want_n;
  }
  unsigned char out[crypto_hash_sha256_BYTES];
  crypto_hash_sha256_final(&st, out);
  v.sha256_ = hex_lower(out, sizeof out);
  if (!want.empty() && v.sha256_ != want)
    return Err(ErrorCode::ChecksumMismatch, "model SHA-256 does not match the pinned digest");
  // A file that grew while hashing is not what was verified: refuse (best effort, same check as recheck()).
  if (auto s = v.recheck(); !s.ok()) return s.error();
  return v;
}

Status VerifiedModelFile::read_at(uint64_t offset, void* buf, size_t n) const {
  if (!impl_) return Err(ErrorCode::InvalidArgument, "model file not open");
  // SECURITY: range check against the verified size, overflow-safe (CWE-125, CWE-190).
  if (offset > impl_->size || n > impl_->size - offset) return Err(ErrorCode::Truncated, "read outside verified file");
  auto* p = static_cast<unsigned char*>(buf);
  size_t done = 0;
  while (done < n) {
#ifdef _WIN32
    OVERLAPPED ov{};
    const uint64_t o = offset + done;
    ov.Offset = static_cast<DWORD>(o & 0xFFFFFFFFu);
    ov.OffsetHigh = static_cast<DWORD>(o >> 32);
    DWORD got = 0;
    const DWORD chunk = static_cast<DWORD>(std::min<size_t>(n - done, 1u << 30));
    if (!ReadFile(impl_->h, p + done, chunk, &got, &ov) || got == 0) return Err(ErrorCode::Truncated, "model read");
    done += got;
#else
    const ssize_t r = ::pread(impl_->fd, p + done, n - done, static_cast<off_t>(offset + done));
    if (r <= 0) return Err(ErrorCode::Truncated, "model read");
    done += static_cast<size_t>(r);
#endif
  }
  return Ok();
}

Status VerifiedModelFile::recheck() const {
  if (!impl_) return Err(ErrorCode::InvalidArgument, "model file not open");
#ifdef _WIN32
  LARGE_INTEGER li;
  FILETIME ct, at, wt;
  if (!GetFileSizeEx(impl_->h, &li) || !GetFileTime(impl_->h, &ct, &at, &wt))
    return Err(ErrorCode::InvalidTransition, "model file changed after verification");
  if (static_cast<uint64_t>(li.QuadPart) != impl_->size || wt.dwLowDateTime != impl_->mtime.dwLowDateTime ||
      wt.dwHighDateTime != impl_->mtime.dwHighDateTime)
    return Err(ErrorCode::InvalidTransition, "model file changed after verification");
#else
  struct stat sb;
  if (::fstat(impl_->fd, &sb) != 0 || static_cast<uint64_t>(sb.st_size) != impl_->size || sb.st_dev != impl_->dev ||
      sb.st_ino != impl_->ino || sb.st_mtim.tv_sec != impl_->mtime.tv_sec ||
      sb.st_mtim.tv_nsec != impl_->mtime.tv_nsec || sb.st_ctim.tv_sec != impl_->ctime.tv_sec ||
      sb.st_ctim.tv_nsec != impl_->ctime.tv_nsec)
    return Err(ErrorCode::InvalidTransition, "model file changed after verification");
#endif
  return Ok();
}

}  // namespace p2pgpu
