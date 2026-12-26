//go:build !windows

package benchprov

// workspace_unix.go — the lock of workspace.go with flock(2). The lock belongs to the open file and not to the process,
// so it also holds between two jobs of one program, and a runner never inherits it: Go closes the file on exec.
//
// Security: O_NOFOLLOW, a link in place of the lock file is refused (CWE-59).
// Dependencies: Go standard library, golang.org/x/sys/unix.

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openLock opens the lock file path; flags are added to read and write access. Only a regular file is accepted.
func openLock(path string, flags int) (*os.File, error) {
	// SECURITY: O_NONBLOCK, so that a named pipe can't make a start wait (CWE-400); it has no effect on a file.
	f, err := os.OpenFile(path, os.O_RDWR|flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// tryLock asks once for the exclusive lock of f. busy means that another open file has it. Neither of the two means
// that the file system has no locks.
func tryLock(f *os.File) (locked, busy bool) {
	c, err := f.SyscallConn()
	if err != nil {
		return false, false
	}
	var answer error
	if err := c.Control(func(fd uintptr) { answer = unix.Flock(int(fd), unix.LOCK_EX|unix.LOCK_NB) }); err != nil {
		return false, false
	}
	return answer == nil, errors.Is(answer, unix.EWOULDBLOCK) || errors.Is(answer, unix.EINTR)
}
