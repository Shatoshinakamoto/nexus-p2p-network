// verified_model.hpp -- hash and load the SAME open model file (closes the model-file TOCTOU, PRC-D-06).
// Purpose: before this, the worker hashed the model by PATH and llama.cpp / the stage loader then opened the path
//   AGAIN, so a local user who can replace the path between the two steps could get unverified weights loaded
//   under a verified digest. VerifiedModelFile opens the file ONCE, hashes that open descriptor, and hands every
//   later reader either pread-style access on the same descriptor (read_at) or a path that resolves to the SAME
//   inode no matter what happens to the original name (stable_path).
// Trust boundary: the model path and its bytes are untrusted; the digest pin comes from the signed plan or the
//   operator. A regular file is required, size is capped before hashing.
// Security controls: CWE-367 (TOCTOU: one open, hash and load share the inode), CWE-345 (digest-verified content
//   is what is loaded), CWE-770 (size cap before any read), CWE-59 (only a regular file is accepted after fstat of
//   the opened object, not of the path), NIST SP 800-53 SI-7 (software integrity), SA-12/SR-4 (supply chain).
// Platform behaviour:
//   POSIX   open(O_RDONLY|O_CLOEXEC), fstat on the descriptor, stable_path() = /proc/self/fd/<n> (Linux) so a
//           later open by a library reaches the same inode even if the name was renamed or replaced.
//   Windows CreateFileW with FILE_SHARE_READ only: writers, renames and deletes of the file are refused while the
//           handle is open, so the swap cannot happen at all. NOTE: this branch was written but not compiled or
//           run in the PRC-D-06 session (Linux host); verify on the owner's Windows PC before relying on it.
// Residual risk (not closed): a user with WRITE permission can still modify the bytes of the same inode in place
//   between the hash and a library's later read on POSIX. recheck() detects this best effort (size and mtime/ctime
//   change) and must be called after the library finished loading; keep the model directory writable by the
//   operator only (THREAT-MODEL.md, Accepted Risks).
// Dependencies: libsodium (SHA-256, already linked), C++20 standard library, POSIX/Win32 file APIs.
#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include "result.hpp"

namespace p2pgpu {

class VerifiedModelFile {
 public:
  ~VerifiedModelFile();
  VerifiedModelFile(VerifiedModelFile&&) noexcept;
  VerifiedModelFile& operator=(VerifiedModelFile&&) noexcept;
  VerifiedModelFile(const VerifiedModelFile&) = delete;
  VerifiedModelFile& operator=(const VerifiedModelFile&) = delete;

  // Opens `path` once, requires a regular file of at most max_bytes, hashes the open descriptor with SHA-256 and,
  // when expected_sha256 is non-empty (64 hex chars, any case), refuses a different digest (ChecksumMismatch).
  // Errors: InvalidArgument (cannot open, not a regular file, bad digest text), ResourceExhausted (size cap),
  // Truncated (read error), ChecksumMismatch. Error text never contains file contents.
  static Result<VerifiedModelFile> open(const std::filesystem::path& path, const std::string& expected_sha256,
                                        uint64_t max_bytes);

  const std::string& sha256() const { return sha256_; }  // lowercase hex of the bytes hashed from this descriptor
  uint64_t size() const { return size_; }

  // A path for libraries that insist on opening by name. POSIX/Linux: /proc/self/fd/<n>, which opens the SAME
  // inode that was hashed even after the original name is swapped. Valid only while this object lives.
  // Other POSIX without procfs: the original path (weaker; recheck() is then the only guard).
  const std::filesystem::path& stable_path() const { return stable_; }

  // Reads exactly n bytes at offset from the verified descriptor (no second open, CWE-367). Bounds-checked
  // against the size recorded at hash time (CWE-125). Truncated on short read or out-of-range request.
  Status read_at(uint64_t offset, void* buf, size_t n) const;

  // Best-effort check that the file was not modified in place since hashing: size and modification/change
  // times (ctime also moves when the name is renamed over or unlinked, so that fails closed too) of the open descriptor are compared with those taken during hashing. Returns InvalidTransition
  // ("model file changed after verification") on any difference. Call after the library finished loading.
  Status recheck() const;

 private:
  VerifiedModelFile() = default;
  struct Impl;
  Impl* impl_ = nullptr;  // owned; defined in the .cpp (holds the descriptor/handle and the identity snapshot)
  std::string sha256_;
  uint64_t size_ = 0;
  std::filesystem::path stable_;
};

}  // namespace p2pgpu
