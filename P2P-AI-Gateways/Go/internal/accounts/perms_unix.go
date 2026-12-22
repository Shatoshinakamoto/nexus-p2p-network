//go:build !windows

// File: perms_unix.go — POSIX permission bits for perms.go (see its header for the security notes).
package accounts

import (
	"errors"
	"os"
	"syscall"
)

var errLooseMode = errors.New("group or other permission bits are set")

// createPrivateTemp creates a new temporary file in dir and sets it to 0600 before anything is written
// (CreateTemp already uses 0600; the Chmod makes it explicit and independent of the umask).
func createPrivateTemp(dir string) (*os.File, error) { return createPrivateTempPattern(dir, ".tmp-*") }

// createPrivateTempPattern is createPrivateTemp with an os.CreateTemp name pattern.
func createPrivateTempPattern(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

// restrictPath sets an existing file to 0600 (tests and repairs).
func restrictPath(path string) error { return os.Chmod(path, 0o600) }

// restrictDir sets a directory to 0700 (MkdirAll's mode is reduced by the umask, never widened).
func restrictDir(dir string) error { return os.Chmod(dir, 0o700) }

// fileIsPrivate: SECURITY: any group or other bit refuses the file (CWE-732).
func fileIsPrivate(_ *os.File, st os.FileInfo) error {
	if st.Mode().Perm()&0o077 != 0 {
		return errLooseMode
	}
	return nil
}

// ownFile compares the file's owner with the effective user.
func ownFile(_ string, st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int64(sys.Uid) == int64(os.Geteuid())
}

// dirIsPrivate: SECURITY: any group or other bit refuses the directory (CWE-732).
func dirIsPrivate(_ string, st os.FileInfo) error {
	if st.Mode().Perm()&0o077 != 0 {
		return errLooseMode
	}
	return nil
}
