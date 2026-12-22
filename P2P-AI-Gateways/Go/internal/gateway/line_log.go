package gateway

// line_log.go — the one write step of this gateway's signed append-only files: the benchmark queue (bench_queue.go,
// bench_shared.go) and the payment ledger (pay_settle.go, pay_served.go, pay_paid.go, pay_session.go).
//
// Purpose: both files are read and checked line by line at the next start, and one line that does not parse or verify
// refuses the whole file (fail closed, CWE-636). A write that stops half way, for example on a full disk, must not
// leave its half line behind: the next line would follow it, and from then on the file could not be loaded any more.
//
// Inputs / trust boundaries: the callers build and sign each line and hold the lock of their file; this file handles
// bytes only. The path is the operator's setting, opened and checked by the caller (regular file, CWE-59).
//
// Security: NIST AU-9 (a record is on the disk before the answer leaves, or it is not in the file at all); CWE-636
// (a file that could not be put right takes no more lines); CWE-754 (a short write is handled, not ignored).
//
// Dependencies: Go standard library only.

import (
	"errors"
	"fmt"
	"os"
)

// errTornLine says that a failed write may have left part of a line in the file and that it could not be cut off
// again. The caller must write nothing more to this file: every further line would be lost with it at the next start.
var errTornLine = errors.New("a line was written only in part and could not be taken back")

// lineFile is what appendLine needs from an open file; *os.File has it all, and a test can pass one on a full disk.
type lineFile interface {
	Name() string
	Write(p []byte) (int, error)
	Sync() error
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
}

// appendLine writes line, newline included, behind the size bytes that f holds and syncs it: all of it or nothing.
//
// After an error the file has size bytes again, so the next line can follow. Only errTornLine means that this did not
// work. A closed file gives os.ErrClosed and is left alone.
func appendLine(f lineFile, size int64, line []byte) error {
	_, err := f.Write(line)
	if err == nil {
		err = f.Sync() // SECURITY: on the disk before the answer (NIST AU-9)
	}
	if err == nil || errors.Is(err, os.ErrClosed) {
		return err
	}
	st, serr := f.Stat()
	if serr == nil && st.Size() == size {
		return err // nothing arrived
	}
	// SECURITY: cut off this call's own bytes and never more. A file of any other length holds something that this
	// gateway did not write, and that is not ours to remove.
	if serr != nil || st.Size() < size || st.Size() > size+int64(len(line)) {
		return fmt.Errorf("%w: %v", errTornLine, err)
	}
	// On Windows a file opened for appending cannot be shortened through its own handle, so the name is tried next.
	if f.Truncate(size) != nil && os.Truncate(f.Name(), size) != nil {
		return fmt.Errorf("%w: %v", errTornLine, err)
	}
	_ = f.Sync() // best effort: the disk has just refused a write, and the error below is reported either way
	return err
}

// endLines returns the length of f, a file of complete and checked lines opened for reading and appending. When the
// last newline is missing, which happens when somebody repairs the file in an editor, it is added first: otherwise the
// next line would continue the last one and the file could not be loaded again.
func endLines(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return 0, err
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], st.Size()-1); err != nil {
		return 0, err
	}
	if last[0] == '\n' {
		return st.Size(), nil
	}
	if err := appendLine(f, st.Size(), []byte{'\n'}); err != nil {
		return 0, err
	}
	return st.Size() + 1, nil
}
