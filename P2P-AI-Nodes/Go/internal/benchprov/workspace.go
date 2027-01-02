package benchprov

// workspace.go — the folder one benchmark job runs in, and the lock that says that a program still works there.
//
// Several p2pbench programs may share one scratch folder: `run`, `own` and `swarm-work` on one machine. Each of them
// removes leftovers of crashed runs when it starts (owner rule: providers keep nothing), so it must be able to tell a
// leftover from a job that another program is running right now. The lock file `nexus-bench-<16 hex>.lock` beside the
// folder answers that: the program that made the workspace holds the lock of this file until the job is over, and the
// operating system gives the lock back by itself when the program ends, however that happens.
//
// Trust boundary: the scratch folder belongs to the operator. Nothing in this file reads input from the network.
//
// Security controls: random names, folders 0700 and lock files 0600 that must not exist before (CWE-377, CWE-732);
// deleted on every path and swept at the next start (CWE-459); links are never followed (CWE-59); a lock instead of a
// guess by age, so a start can't destroy a running job (CWE-362, CWE-367; NIST SC-4, SC-5).
//
// Dependencies: Go standard library, golang.org/x/sys (locks: workspace_unix.go, workspace_windows.go).

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	workspacePrefix = "nexus-bench-"
	lockSuffix      = ".lock"
)

var workspaceRe = regexp.MustCompile(`^` + workspacePrefix + `[0-9a-f]{16}$`)

// workspace is the folder of one job together with the lock that keeps other programs from removing it.
type workspace struct {
	dir  string
	lock *os.File
}

// makeWorkspace creates an empty workspace in root. The caller must call remove when the job is over.
func makeWorkspace(root string) (*workspace, error) {
	for range 5 {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil { // SECURITY: unpredictable name (CWE-377)
			return nil, errors.New("random source failed")
		}
		dir := filepath.Join(root, workspacePrefix+hex.EncodeToString(b))
		// The lock comes first: a folder without one counts as a leftover. O_EXCL never reuses a file.
		f, err := openLock(dir+lockSuffix, os.O_CREATE|os.O_EXCL)
		if err != nil {
			return nil, errors.New("cannot create a workspace in the scratch folder")
		}
		if !owns(f) {
			_ = f.Close() // a program that is just starting took the new file for a leftover: use another name
			continue
		}
		if err := os.Mkdir(dir, 0o700); err != nil { // fails if the name exists: never reuses a folder
			dropLock(f)
			return nil, errors.New("cannot create a workspace in the scratch folder")
		}
		return &workspace{dir: dir, lock: f}, nil
	}
	return nil, errors.New("cannot lock a workspace in the scratch folder")
}

// owns takes the lock of the new lock file f and says whether the file is still in its place. A sweep of another
// program can take and remove it in the moment between its creation and the lock (CWE-367).
//
// On a file system without locks, such as some network drives, this is true as well: programs can't see each other
// there, so each of them needs its own scratch folder (docs/commands/p2pbench.md).
func owns(f *os.File) bool {
	if _, busy := tryLock(f); busy {
		return false
	}
	mine, err := f.Stat()
	if err != nil {
		return false
	}
	there, err := os.Lstat(f.Name())
	return err == nil && os.SameFile(mine, there)
}

// remove deletes the workspace with everything in it, then its lock file. After an error the folder stays, without a
// lock, and the next start removes it.
func (w *workspace) remove() error {
	defer dropLock(w.lock)
	return os.RemoveAll(w.dir)
}

// dropLock removes the lock file and gives the lock back, in this order, so that nobody can take the lock of a file
// that is about to vanish. Windows removes no open file: there it happens after the close, and fails as long as
// another program has the file open.
func dropLock(f *os.File) {
	err := os.Remove(f.Name())
	_ = f.Close()
	if err != nil {
		_ = os.Remove(f.Name())
	}
}

// SweepStale removes the workspaces that crashed runs left behind and returns how many there were. A workspace that
// another running program holds the lock of stays. Only names that this package makes are touched, and links are never
// followed (CWE-59).
func (c *Config) SweepStale() int {
	ents, err := os.ReadDir(c.ScratchRoot)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		// A lock file without a folder is left when a program dies in the moment between the two.
		if name := strings.TrimSuffix(e.Name(), lockSuffix); workspaceRe.MatchString(name) {
			if sweep(filepath.Join(c.ScratchRoot, name)) {
				n++
			}
		}
	}
	return n
}

// sweep removes the workspace dir and its lock file unless a program is working there. It says whether a folder went.
func sweep(dir string) bool {
	st, err := os.Lstat(dir)
	there := err == nil
	if there && !st.IsDir() {
		return false // SECURITY: a link or a file of that name is not from this package (CWE-59)
	}
	f, err := openLock(dir+lockSuffix, 0)
	switch {
	case err == nil:
		if _, busy := tryLock(f); busy {
			_ = f.Close()
			return false
		}
		defer dropLock(f) // after the folder: see makeWorkspace for the order
	case !errors.Is(err, os.ErrNotExist):
		return false // not a file this package made
	}
	return there && os.RemoveAll(dir) == nil
}
