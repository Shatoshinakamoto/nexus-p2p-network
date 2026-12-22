//go:build !windows

package filelock

// filelock_unix.go — the lock of filelock.go with flock(2), which belongs to the open file and not to the process.
//
// Dependencies: Go standard library only.

import (
	"os"
	"syscall"
)

// try asks once for the lock. busy says that somebody else has it.
func try(f *os.File) (locked, busy bool) {
	err := flock(f, syscall.LOCK_EX|syscall.LOCK_NB)
	return err == nil, err == syscall.EWOULDBLOCK || err == syscall.EINTR
}

func release(f *os.File) { _ = flock(f, syscall.LOCK_UN) }

func flock(f *os.File, how int) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var answer error
	if err := c.Control(func(fd uintptr) { answer = syscall.Flock(int(fd), how) }); err != nil {
		return err // the file is closed
	}
	return answer
}
