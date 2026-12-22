package teleport

// private.go -- the private folders this package works in.
//
// Purpose: the copies of a person's files that a pack is made from, git's empty home, and the half-built checkout of an
// arriving workspace lie in a folder that only this account can enter and that is gone when the run ends. A run that was
// killed cannot clean up, so the next one does it.
//
// Security controls: CWE-377 / CWE-379 / CWE-732 (random name, 0700, never an existing folder), CWE-459 / CWE-212 (nothing
// stays behind), CWE-59 (no link is followed), CWE-362 (a lock tells a living run from a dead one). Dependencies: Go
// standard library; internal/fleet for the lock.

import (
	"os"
	"path/filepath"
	"regexp"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// tempPrefix starts the name of every folder this package works in; no workspace may be called like that.
const tempPrefix = ".teleport-"

var leftoverName = regexp.MustCompile(`^\.teleport-[0-9]+$`)

// privateFolder makes a folder for one run in parent; done removes it. It also removes what killed runs left there.
//
// Security: a run holds the lock on the file "lock" in its folder as long as it lives, so only abandoned folders are
// removed, and only ones with this package's name and lock file. In a folder shared with other accounts (/tmp), theirs
// cannot be entered or removed by this one.
func privateFolder(parent string) (dir string, done func(), err error) {
	for _, d := range leftovers(parent) {
		if unlock, err := fleet.LockFile(filepath.Join(d, "lock"), 0); err == nil {
			unlock()
			_ = os.RemoveAll(d)
		}
	}
	for try := 0; try < 3; try++ { // another run may take a new folder for an abandoned one before its lock is on
		if dir, err = os.MkdirTemp(parent, tempPrefix); err != nil { // 0700, random name
			break
		}
		if unlock, lerr := fleet.LockFile(filepath.Join(dir, "lock"), 0); lerr == nil {
			return dir, func() { unlock(); _ = os.RemoveAll(dir) }, nil
		}
		_ = os.RemoveAll(dir)
	}
	return "", nil, refuse(RefusedFailed, "cannot make a private folder in %s: is the disk full, or the folder read-only?", parent)
}

// leftovers lists the folders of this package in parent: of runs that are still going, and of ones that were killed.
func leftovers(parent string) []string {
	var out []string
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if !e.IsDir() || !leftoverName.MatchString(e.Name()) {
			continue
		}
		d := filepath.Join(parent, e.Name())
		if st, err := os.Lstat(filepath.Join(d, "lock")); err == nil && st.Mode().IsRegular() {
			out = append(out, d)
		}
	}
	return out
}
