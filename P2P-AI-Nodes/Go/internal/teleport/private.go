package teleport

// private.go -- the private folders this package works in.
//
// Purpose: the copies of a person's files that a pack is made from, git's empty home, and the half-built checkout of an
// arriving workspace lie in a folder that only this account can enter and that is gone when the run ends. A run that was
// killed cannot clean up, so the next one does it.
//
// Security controls: CWE-377 / CWE-379 / CWE-732 (random name, 0700, never an existing folder), CWE-459 / CWE-212 (nothing
// stays behind), CWE-59 (no link is followed), CWE-362 (a mark and a lock tell a living run from a dead one).
// Dependencies: Go standard library; internal/fleet for the lock.

import (
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// tempPrefix starts the name of every folder this package works in; no workspace may be called like that.
const tempPrefix = ".teleport-"

var leftoverName = regexp.MustCompile(`^\.teleport-[0-9]+$`)

// Two files in every private folder. Nothing else in it has one of these names.
const (
	lockName  = "lock"  // locked as long as its run lives
	readyName = "ready" // written once the run has the lock
)

// privateFolder makes a folder for one run in parent; done removes it. It also removes what killed runs left there.
//
// Security: a run marks its folder as ready only after it has the lock in it, and keeps the lock as long as it lives. So a
// marked folder whose lock is free belongs to nobody any more, and only such folders are removed: never the one of a
// living run, also not in the moment when it is made (CWE-362).
func privateFolder(parent string) (dir string, done func(), err error) {
	for _, d := range leftovers(parent) {
		unlock, lerr := fleet.TryLockExisting(filepath.Join(d, lockName))
		if lerr != nil && os.IsNotExist(lerr) {
			// Abandoned folders created without a lock file still need cleanup if readyName is still present.
			if st, rerr := os.Lstat(filepath.Join(d, readyName)); rerr == nil && st.Mode().IsRegular() {
				unlock, lerr = fleet.LockFile(filepath.Join(d, lockName), 0)
			}
		}
		if lerr == nil {
			discardLocked(d, unlock)
		}
	}
	if dir, err = os.MkdirTemp(parent, tempPrefix); err == nil { // 0700, random name
		var unlock func()
		if unlock, err = fleet.LockFile(filepath.Join(dir, lockName), 0); err == nil {
			if err = os.WriteFile(filepath.Join(dir, readyName), nil, 0o600); err == nil {
				return dir, func() { discardLocked(dir, unlock) }, nil
			}
			unlock()
		}
		_ = os.RemoveAll(dir)
	}
	return "", nil, refuse(RefusedFailed, "cannot make a private folder in %s: is the disk full, or the folder read-only?", parent)
}

// leftovers lists this account's marked folders in parent: of runs that are still going, and of ones that were killed.
func leftovers(parent string) []string {
	var out []string
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if !e.IsDir() || !leftoverName.MatchString(e.Name()) {
			continue
		}
		if st, err := e.Info(); err != nil || !mine(st) { // SECURITY: /tmp is shared: only this account's own (CWE-283)
			continue
		}
		d := filepath.Join(parent, e.Name())
		if st, err := os.Lstat(filepath.Join(d, readyName)); err == nil && st.Mode().IsRegular() {
			out = append(out, d)
		}
	}
	return out
}

// discardLocked removes everything inside dir while holding its lock: payload first, then readyName so no sibling
// process can observe a marked leftover after unlock, then releases the lock and deletes lockName and dir (Windows
// refuses to unlink an open lock handle or one momentarily opened by a concurrent leftover scan).
func discardLocked(dir string, unlock func()) {
	entries, err := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != readyName && e.Name() != lockName {
			if rerr := os.RemoveAll(filepath.Join(dir, e.Name())); rerr != nil && err == nil {
				err = rerr
			}
		}
	}
	if err == nil {
		err = os.Remove(filepath.Join(dir, readyName))
		if os.IsNotExist(err) {
			err = nil
		}
	}
	unlock()
	if err == nil {
		for range 200 {
			if rerr := os.RemoveAll(dir); rerr == nil || os.IsNotExist(rerr) {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
}
