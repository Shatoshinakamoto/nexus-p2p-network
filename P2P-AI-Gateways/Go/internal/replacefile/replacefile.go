// Package replacefile puts a finished temporary file in the place of another file, and opens files that are replaced
// in that way.
//
// A rename does this in one step on every system: a reader sees the old file or the new one, never half of one
// (CWE-362). Windows, however, refuses the rename while anybody has one of the two files open: another request that
// reads it, a virus scanner, a backup program. It can also refuse to open a file at the moment it is replaced. Such a
// moment lasts milliseconds, but it was enough to end an index build as failed. The functions here therefore try again on
// Windows for up to two seconds. The go command does the same for its own files (golang.org/issue/31247).
//
// SECURITY: only the time changes. The new file keeps the access rights of the temporary file, a refusal that lasts is
// returned as it is (CWE-636), and the wait has a limit (CWE-400).
package replacefile

import (
	"os"
	"time"
)

// patience is how long Rename, Open and OpenFile try again while the file is in use.
const patience = 2 * time.Second

// Rename is os.Rename for a file that may be open somewhere else at the moment.
func Rename(from, to string) error {
	return whileBusy(func() error { return os.Rename(from, to) })
}

// Open is os.Open for a file that Rename may replace at the moment.
func Open(path string) (*os.File, error) { return OpenFile(path, os.O_RDONLY, 0) }

// OpenFile is os.OpenFile for a file that Rename may replace at the moment, or that has just been put in place: a virus
// scanner that looks at the new file can refuse everybody else for a moment.
func OpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	var f *os.File
	err := whileBusy(func() (err error) {
		f, err = os.OpenFile(path, flag, perm)
		return err
	})
	return f, err
}

// whileBusy calls try until it succeeds, fails for another reason than a file in use, or the patience is over. It
// returns the last answer of try.
func whileBusy(try func() error) error {
	end := time.Now().Add(patience)
	for wait := time.Millisecond; ; wait = min(2*wait, 50*time.Millisecond) {
		err := try()
		if err == nil || !inUse(err) || time.Now().Add(wait).After(end) {
			return err
		}
		time.Sleep(wait)
	}
}
