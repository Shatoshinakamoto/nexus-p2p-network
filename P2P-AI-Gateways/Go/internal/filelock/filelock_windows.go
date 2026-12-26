//go:build windows

package filelock

// filelock_windows.go — the lock of filelock.go with LockFileEx.
//
// Windows enforces such a lock: nobody else can read or write the locked bytes. So this locks one byte far behind the end
// of any file, and the content stays free for everybody.
//
// Dependencies: Go standard library, golang.org/x/sys/windows.

import (
	"os"

	"golang.org/x/sys/windows"
)

// place is where the locked byte lies.
func place() *windows.Overlapped { return &windows.Overlapped{OffsetHigh: 0x7fffffff} }

// try asks once for the lock. busy says that somebody else has it.
func try(f *os.File) (locked, busy bool) {
	err := control(f, func(h windows.Handle) error {
		return windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, place())
	})
	return err == nil, err == windows.ERROR_LOCK_VIOLATION || err == windows.ERROR_IO_PENDING
}

func release(f *os.File) {
	_ = control(f, func(h windows.Handle) error { return windows.UnlockFileEx(h, 0, 1, 0, place()) })
}

func control(f *os.File, do func(windows.Handle) error) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var answer error
	if err := c.Control(func(h uintptr) { answer = do(windows.Handle(h)) }); err != nil {
		return err // the file is closed
	}
	return answer
}
