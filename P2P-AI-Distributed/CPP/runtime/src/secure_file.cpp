// secure_file.cpp -- implementation of secure_file.hpp (POSIX and Windows).
//
// Purpose, trust boundaries and controls: see secure_file.hpp. Every check is made on the handle that is then
// read, never on the path a second time (CWE-367).
// Dependencies: POSIX open/fstat/read; on Windows kernel32 (CreateFileW, GetFileInformationByHandle, ReadFile)
//   and advapi32 (GetSecurityInfo, GetAce, EqualSid, IsWellKnownSid, IsValidSid). Both DLLs are KnownDLLs, loaded from
//   System32 only (CWE-427).
#include "p2pgpu/secure_file.hpp"

#include <algorithm>
#include <cstdint>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <vector>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace p2pgpu {

#ifdef _WIN32
namespace {

struct HandleCloser {
  HANDLE h;
  ~HandleCloser() { if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h); }
};

// UTF-8 to UTF-16 for the W API. An invalid UTF-8 path is refused (MB_ERR_INVALID_CHARS), never guessed.
bool widen(const std::string& s, std::wstring& out) {
  if (s.empty() || s.size() > 32767) return false;
  const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
  if (n <= 0) return false;
  out.assign(static_cast<size_t>(n), L'\0');
  return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), &out[0], n) == n;
}

// The SID of the account this process runs as.
bool current_user_sid(std::vector<uint8_t>& out) {
  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
  HandleCloser tc{tok};
  DWORD len = 0;
  GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
  if (len == 0 || len > 65536) return false;
  std::vector<uint8_t> buf(len);
  if (!GetTokenInformation(tok, TokenUser, buf.data(), len, &len)) return false;
  PSID sid = reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid;
  out.assign(GetLengthSid(sid), 0);
  return CopySid(static_cast<DWORD>(out.size()), out.data(), sid) != FALSE;
}

// Rights that let another account change the file or its protection.
constexpr DWORD kWriteRights = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                               WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED;

// True when sid is this account, SYSTEM or Administrators: the accounts that may hold a secret.
bool trusted_sid(PSID sid, const std::vector<uint8_t>& user) {
  return EqualSid(sid, (PSID)user.data()) || IsWellKnownSid(sid, WinLocalSystemSid) ||
         IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

// SECURITY: deny by default. Every allow entry must name this account, SYSTEM or Administrators; for
// NotWritableByOthers another account may hold read-type rights only. A NULL DACL (everyone, full access) and
// any ACE type other than plain allow/deny (object, callback, conditional) are refused (CWE-732).
// OWNER RIGHTS (S-1-3-4) stands for whoever owns the file, so it counts as trusted only when the owner is itself
// one of those accounts (owner_trusted). Python 3.13+ mkdtemp() on Windows gives folders exactly that ACL
// (SYSTEM, Administrators, OWNER RIGHTS), which is owner-only; found on the maintainer PC on 2026-11-23.
bool dacl_ok(PACL dacl, FileRule rule, const std::vector<uint8_t>& user, bool owner_trusted) {
  if (dacl == nullptr) return false;
  ACL_SIZE_INFORMATION info{};
  if (!GetAclInformation(dacl, &info, sizeof info, AclSizeInformation)) return false;
  for (DWORD i = 0; i < info.AceCount; ++i) {
    void* ace = nullptr;
    if (!GetAce(dacl, i, &ace)) return false;
    const auto* hdr = static_cast<ACE_HEADER*>(ace);
    if (hdr->AceFlags & INHERIT_ONLY_ACE) continue;  // applies to children only, not to this file
    if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) continue;
    if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
    const auto* allow = static_cast<ACCESS_ALLOWED_ACE*>(ace);
    PSID sid = (PSID)&allow->SidStart;
    if (trusted_sid(sid, user)) continue;
    if (owner_trusted && IsWellKnownSid(sid, WinCreatorOwnerRightsSid)) continue;
    if (rule == FileRule::OwnerOnly) return false;
    if (allow->Mask & kWriteRights) return false;
  }
  return true;
}

}  // namespace

FileReadError read_checked_file(const std::string& path, size_t max_bytes, FileRule rule, std::string& out) {
  std::wstring wpath;
  if (!widen(path, wpath)) return FileReadError::Open;
  // SECURITY: one handle for every check and the read (CWE-367). Not inherited by child processes (the default
  // for a null SECURITY_ATTRIBUTES), CWE-403. FILE_SHARE_READ only: nobody can write the file while it is read.
  HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return FileReadError::Open;
  HandleCloser hc{h};
  BY_HANDLE_FILE_INFORMATION fi{};
  if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &fi) ||
      (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
    return FileReadError::NotRegular;
  if (rule != FileRule::Any) {
    std::vector<uint8_t> user;
    if (!current_user_sid(user)) return FileReadError::Permissions;
    PACL dacl = nullptr;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    // SECURITY: owner and DACL come from the same handle that is read (CWE-367).
    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr,
                        &dacl, nullptr, &sd) != ERROR_SUCCESS)
      return FileReadError::Permissions;
    const bool owner_trusted = owner != nullptr && IsValidSid(owner) && trusted_sid(owner, user);
    const bool ok = dacl_ok(dacl, rule, user, owner_trusted);
    LocalFree(sd);
    if (!ok) return FileReadError::Permissions;
  }
  const unsigned long long size = (static_cast<unsigned long long>(fi.nFileSizeHigh) << 32) | fi.nFileSizeLow;
  if (size > max_bytes) return FileReadError::TooLarge;
  out.assign(max_bytes + 1, '\0');  // one allocation; reads land here directly (CWE-226)
  size_t got = 0;
  while (got < out.size()) {
    const DWORD want = static_cast<DWORD>(std::min<size_t>(out.size() - got, 1u << 20));
    DWORD n = 0;
    if (!ReadFile(h, &out[got], want, &n, nullptr)) { out.resize(got); return FileReadError::Read; }
    if (n == 0) break;
    got += n;
  }
  out.resize(got);  // shrinking never reallocates
  if (got > max_bytes) return FileReadError::TooLarge;  // the file grew after the size check
  return FileReadError::None;
}

const char* permission_fix(FileRule rule) {
  return rule == FileRule::OwnerOnly
             ? "must be accessible only by this account, SYSTEM and Administrators (Command Prompt: icacls FILE /reset, then icacls FILE /inheritance:r /grant:r \"%USERNAME%:F\"; PowerShell: the same with \"${env:USERNAME}:F\"; then icacls FILE must list only your account)"
             : "must be writable only by this account, SYSTEM and Administrators (Command Prompt: icacls FILE /reset, then icacls FILE /inheritance:r /grant:r \"%USERNAME%:F\"; PowerShell: the same with \"${env:USERNAME}:F\"; then icacls FILE must list only your account)";
}

#else  // POSIX

const char* permission_fix(FileRule rule) {
  return rule == FileRule::OwnerOnly ? "must not be accessible by group or others (chmod 600)"
                                     : "must not be writable by group or others (chmod 644 or stricter)";
}

FileReadError read_checked_file(const std::string& path, size_t max_bytes, FileRule rule, std::string& out) {
  // SECURITY: open, then check the opened descriptor with fstat (CWE-367). O_NONBLOCK: a FIFO at the path cannot
  // block before the regular-file check. O_CLOEXEC: never inherited by a child (CWE-403).
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return FileReadError::Open;
  struct FdCloser { int fd; ~FdCloser() { ::close(fd); } } closer{fd};
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return FileReadError::NotRegular;
  // SECURITY: like ssh for keys; integrity-only for trust files (CWE-732, NIST AC-6).
  if (rule == FileRule::OwnerOnly && (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) return FileReadError::Permissions;
  if (rule == FileRule::NotWritableByOthers && (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return FileReadError::Permissions;
  if (st.st_size < 0 || static_cast<unsigned long long>(st.st_size) > max_bytes) return FileReadError::TooLarge;
  out.assign(max_bytes + 1, '\0');  // one allocation; reads land here directly (CWE-226)
  size_t got = 0;
  while (got < out.size()) {
    const ssize_t r = ::read(fd, &out[got], out.size() - got);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) { out.resize(got); return FileReadError::Read; }
    if (r == 0) break;
    got += static_cast<size_t>(r);
  }
  out.resize(got);  // shrinking never reallocates
  if (got > max_bytes) return FileReadError::TooLarge;  // the file grew after fstat
  return FileReadError::None;
}

#endif

}  // namespace p2pgpu
