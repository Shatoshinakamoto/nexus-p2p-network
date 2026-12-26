//go:build !windows

package fleet

// keeper_unix.go -- the POSIX half of keeper.go: opening the log file owner-only and the cross-process lock.
//
// Security controls: CWE-59 (O_NOFOLLOW: a link at the path is refused, and the checks and the read use the one open
// handle, CWE-367), CWE-732 (regular file, owned by this user, no group or other bits), CWE-362 (flock on a lock file
// beside the log; the lock file is never removed, so two processes always lock the same inode), CWE-400 (bounded wait).
// Dependencies: Go standard library, golang.org/x/sys/unix.

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// openOwnerOnly opens path for reading after checking that it is this user's own regular file, closed to others.
// A missing file gives os.ErrNotExist.
func openOwnerOnly(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, errors.New("cannot open the fleet log file (a link is not followed)")
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("the fleet log file is not a regular file")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != os.Geteuid() {
		_ = f.Close()
		return nil, errors.New("the fleet log file is not owned by this user")
	}
	if st.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, errors.New("the fleet log file must not be accessible by group or others (chmod 600)")
	}
	return f, nil
}

// createOwnerOnly makes a new file with a random name in dir, mode 0600, never through a link (os.CreateTemp, CWE-377).
func createOwnerOnly(dir string) (*os.File, error) { return os.CreateTemp(dir, ".fleet-log-*") }

func lockFile(path string, wait time.Duration) (func(), error) {
	return lockFileMode(path, wait, true)
}

// lockFileMode takes an exclusive lock on path (creating it when create is true), waiting at most wait.
func lockFileMode(path string, wait time.Duration, create bool) (func(), error) {
	flags := os.O_RDWR | unix.O_NOFOLLOW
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
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
		}
		if (err != unix.EWOULDBLOCK && err != unix.EINTR) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, errors.New("the fleet log file is locked by another program")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
