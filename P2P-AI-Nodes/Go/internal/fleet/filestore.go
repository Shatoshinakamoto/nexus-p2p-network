package fleet

// filestore.go -- the keeper's two file rules, for the other stores of this module that two programs may use at the same
// time (internal/teleport). Node module only, like keeper.go.
//
// Security controls: see keeper_unix.go and keeper_windows.go: CWE-59 / CWE-732 (this user's own regular file, closed to
// others, never through a link), CWE-362 (one lock across processes on a lock file that is never removed), CWE-400
// (bounded wait). Dependencies: none beyond the keeper's.

import (
	"os"
	"time"
)

// OpenOwnerOnly opens an existing store file for reading after the checks above. A missing file gives os.ErrNotExist.
func OpenOwnerOnly(path string) (*os.File, error) { return openOwnerOnly(path) }

// LockFile takes the lock file at path, creating it when needed, and returns the function that gives it back. wait bounds
// the time another program may hold it; 0 tries once.
func LockFile(path string, wait time.Duration) (unlock func(), err error) {
	return lockFileMode(path, wait, true)
}

// TryLockExisting takes the lock file at path without creating it when missing, returning immediately if locked.
func TryLockExisting(path string) (unlock func(), err error) {
	return lockFileMode(path, 0, false)
}
