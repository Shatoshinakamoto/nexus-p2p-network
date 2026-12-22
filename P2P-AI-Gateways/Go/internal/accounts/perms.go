// File: perms.go — owner-only checks and settings for the account service's data directory and files,
// shared by store.go, tokens.go, server.go and hub.go.
//
// Inputs: paths and open files of the data directory, the state file and key files.
// Outputs: an error when another account could read or write them; restrictive permissions on new ones.
// Trust boundary: the local file system. Other local users must not read refresh-token digests, the
// signing and pairwise keys, or the admin and hub keys (CWE-732, CWE-276, NIST AC-3, AC-6).
// Security controls:
//   - POSIX (perms_unix.go): files 0600 and the directory 0700; group or other bits refuse the file.
//   - Windows (perms_windows.go): POSIX bits do not exist there (Go reports 0666/0777), so the checks read
//     the file's DACL instead. Access may be allowed only to the current user, SYSTEM and Administrators,
//     the rule OpenSSH for Windows uses for private keys. New files and a new directory get a protected
//     DACL for the current user and SYSTEM only, so inherited entries cannot widen them.
//   - Files are checked through the open handle, not the path, so a swap between check and read is
//     not possible (CWE-367).
//
// Dependencies: Go standard library; golang.org/x/sys/windows on Windows only (already in go.sum as a
// dependency of go-redis; maintained by the Go team).
package accounts

import (
	"errors"
	"fmt"
	"os"
)

// CheckPrivateDir creates dir owner-only, or refuses an existing one that others can use (CWE-732).
func CheckPrivateDir(dir string) error {
	st, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		// SECURITY: on Windows MkdirAll ignores the mode and inherits the parent's DACL; replace it.
		return restrictDir(dir)
	}
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := dirIsPrivate(dir, st); err != nil {
		return fmt.Errorf("%s must be owner-only (chmod 700, or on Windows only you, SYSTEM and Administrators): %w", dir, err)
	}
	return nil
}

// CreatePrivateTemp creates a new, empty temporary file in dir that only the current user (and, on
// Windows, SYSTEM) can open, for callers outside this package that write a file and rename it into
// place. pattern is an os.CreateTemp pattern ("*" becomes random digits) and must be a base name.
//
// Security: POSIX mode 0600 set explicitly; on Windows a protected owner-only DACL is given by
// CreateFile itself, so the file never carries the folder's inherited entries, not even briefly
// (CWE-732, CWE-276, NIST AC-3/AC-6). os.CreateTemp alone gives no such guarantee on Windows.
func CreatePrivateTemp(dir, pattern string) (*os.File, error) {
	return createPrivateTempPattern(dir, pattern)
}

// RestrictDir makes an existing directory owner-only: 0700 on POSIX; on Windows a protected DACL for
// the current user and SYSTEM that new files and folders inside inherit (CWE-732). Unlike
// CheckPrivateDir it repairs a loose directory instead of refusing it, for data folders the gateway
// owns outright (re-applied at every start, so a folder made by an older build is fixed too).
func RestrictDir(dir string) error { return restrictDir(dir) }

// CheckPrivateFile refuses an open file that others can read or write: group/other bits on POSIX,
// any DACL entry beyond the current user, SYSTEM and Administrators on Windows (CWE-732). Used by
// tests in other packages to prove their files are owner-only.
func CheckPrivateFile(f *os.File) error { return checkPrivateFile(f) }

// OwnFile reports whether path is a regular file, not a link, that belongs to the user this program runs as (on
// Windows also to the Administrators group, which owns what an elevated program creates). Anything unclear is false.
// It is for callers that delete leftovers in a folder shared with others (CWE-59, NIST AC-6).
func OwnFile(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && ownFile(path, st)
}

// checkPrivateFile refuses an open file that others can read or write.
func checkPrivateFile(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := fileIsPrivate(f, st); err != nil {
		return fmt.Errorf("%s must be owner-only (chmod 600, or on Windows only you, SYSTEM and Administrators): %w", f.Name(), err)
	}
	return nil
}
