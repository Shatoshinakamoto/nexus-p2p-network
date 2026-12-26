//go:build windows

package fleet

// keeper_windows.go -- the Windows half of keeper.go: opening the log file and the cross-process lock.
//
// Security controls: CWE-59 (a reparse point at the path is refused), CWE-362 (LockFileEx on a lock file beside the
// log; the lock file is never removed), CWE-400 (bounded wait). There are no POSIX modes on Windows: the file gets
// the ACL of its folder, so keep the log in a folder only this account can read (docs/commands/p2pnode-fleet.md).
// NOT verified on a Windows PC yet (plan check SHP-PC-N1).
// Dependencies: Go standard library, golang.org/x/sys/windows.

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

var errNotPlain = errors.New("the fleet log file is not a regular file")

// openOwnerOnly opens path for reading after checking that it is a regular file and not a link.
// A missing file gives os.ErrNotExist.
//
// While another program replaces the file, Windows can for a moment refuse to open it, show no file, or hand out the old one
// under the new name, so those answers are asked for again (at most about a second). Every try checks everything anew.
func openOwnerOnly(path string) (f *os.File, err error) {
	for try := 0; ; try++ {
		f, err = openOnce(path)
		if err == nil || errors.Is(err, errNotPlain) || try >= 100 || try >= 3 && errors.Is(err, os.ErrNotExist) {
			return f, err
		}
		time.Sleep(time.Duration(min(try+1, 10)) * time.Millisecond)
	}
}

func openOnce(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, errors.New("cannot open the fleet log file")
	}
	if !st.Mode().IsRegular() {
		return nil, errNotPlain
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the fleet log file")
	}
	if st2, err := f.Stat(); err != nil || !os.SameFile(st, st2) {
		_ = f.Close()
		return nil, errors.New("the fleet log file changed while it was opened") // SECURITY: CWE-367
	}
	return f, nil
}

func lockFile(path string, wait time.Duration) (func(), error) {
	return lockFileMode(path, wait, true)
}

// lockFileMode takes an exclusive lock on path (creating it when create is true), waiting at most wait.
func lockFileMode(path string, wait time.Duration, create bool) (func(), error) {
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if !create && os.IsNotExist(err) {
			return nil, err
		}
		return nil, errors.New("cannot open the fleet log lock file")
	}
	h := windows.Handle(f.Fd())
	deadline := time.Now().Add(wait)
	for {
		ol := new(windows.Overlapped)
		err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
		if err == nil {
			return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, new(windows.Overlapped)); _ = f.Close() }, nil
		}
		if (err != windows.ERROR_LOCK_VIOLATION && err != windows.ERROR_IO_PENDING) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, errors.New("the fleet log file is locked by another program")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
