//go:build windows

package benchprov

// workspace_windows.go — the lock of workspace.go with LockFileEx. As on Unix it belongs to the open file, ends with the
// program, and a runner does not inherit it (Go's handles are not inheritable).
//
// SECURITY: a link (reparse point) in place of the lock file is refused, and the file that was checked is the file that
// is used (CWE-59, CWE-367). Not run on Windows yet: it compiles; see docs/commands/p2pbench.md, open checks.
// Dependencies: Go standard library, golang.org/x/sys/windows.

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// openLock opens the lock file path; flags are added to read and write access. Only a regular file is accepted.
func openLock(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|flags, 0o600)
	if err != nil {
		return nil, err
	}
	named, err := os.Lstat(path)
	if err == nil && named.Mode().IsRegular() {
		if st, err := f.Stat(); err == nil && os.SameFile(named, st) {
			return f, nil
		}
	}
	_ = f.Close()
	return nil, errors.New("not a regular file")
}

// tryLock asks once for the exclusive lock of f. busy means that another open file has it. Neither of the two means
// that the file system has no locks.
func tryLock(f *os.File) (locked, busy bool) {
	c, err := f.SyscallConn()
	if err != nil {
		return false, false
	}
	var answer error
	err = c.Control(func(h uintptr) {
		answer = windows.LockFileEx(windows.Handle(h), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0, 1, 0, new(windows.Overlapped))
	})
	if err != nil {
		return false, false
	}
	return answer == nil, errors.Is(answer, windows.ERROR_LOCK_VIOLATION) || errors.Is(answer, windows.ERROR_IO_PENDING)
}
