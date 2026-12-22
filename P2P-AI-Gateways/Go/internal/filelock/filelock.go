// Package filelock lets programs that write to the same file take turns.
//
// A lock belongs to the open file. The system gives it back when the file is closed or the program ends, however that
// happens, so nothing stays behind that somebody would have to remove. It only concerns programs that ask for it:
// whoever just reads the file, for example an editor or a backup program, is never held up.
//
// SECURITY: nobody else can write between a look at the end of a file and the write there (CWE-362, CWE-367), and the
// wait for the other program has a limit (CWE-400, NIST SC-5).
//
// Dependencies: Go standard library, and golang.org/x/sys on Windows, which the gateway uses already.
package filelock

import (
	"os"
	"time"
)

// step is the time between two attempts.
const step = 5 * time.Millisecond

// Lock waits up to limit for the exclusive lock on the open file f and returns the function that gives it back. ok is
// false when somebody else has had the lock all the time; unlock does nothing then. The same open file must not be locked
// twice.
//
// A file system without locks, for example some network drives, gives ok as well. Programs there cannot see each other.
func Lock(f *os.File, limit time.Duration) (unlock func(), ok bool) {
	for end := time.Now().Add(limit); ; time.Sleep(step) {
		locked, busy := try(f)
		if locked {
			return func() { release(f) }, true
		}
		if !busy || time.Now().After(end) {
			return func() {}, !busy
		}
	}
}
