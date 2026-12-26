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
// (a file that could not be put right takes no more lines); CWE-754 (a short write is handled, not ignored); CWE-362
// (two gateways on the same file do not write into each other's lines).
//
// Dependencies: Go standard library only.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
)

// errTornLine says that the file does not end with the last line of this gateway: a failed write left part of a line
// that could not be cut off again, or another program has written to the file. The caller must write nothing more to
// it: every further line would make the whole file unreadable at the next start.
var errTornLine = errors.New("the file does not end with the last line that this gateway wrote")

// lineFile is what appendLine needs from an open file; *os.File has it all, and a test can pass one on a full disk.
type lineFile interface {
	Name() string
	Write(p []byte) (int, error)
	ReadAt(p []byte, off int64) (int, error)
	Sync() error
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
}

// appendLine writes line, newline included, behind the size bytes that f holds and syncs it: all of it or nothing.
//
// After an error the file has size bytes again, so the next line can follow. Only errTornLine means that this did not
// work, or that the file had another length to begin with. A closed file gives os.ErrClosed and is left alone.
//
// The caller holds the lock of the file (filelock), so that no other gateway writes between the look and the write.
func appendLine(f lineFile, size int64, line []byte) error {
	// SECURITY: a second gateway that was started on the same files too early would put its lines between ours, and
	// each of the two would break the chain of the other (CWE-362, NIST AU-9). The one that writes second stops here,
	// and the file stays readable. A failed Stat says nothing about the length; the write then reports what is wrong.
	if st, err := f.Stat(); err == nil && st.Size() != size {
		return fmt.Errorf("%w: it has %d bytes and not %d, so another program writes to it", errTornLine, st.Size(), size)
	}
	_, err := f.Write(line)
	if err == nil {
		err = f.Sync() // SECURITY: on the disk before the answer (NIST AU-9)
	}
	if err == nil || errors.Is(err, os.ErrClosed) {
		return err
	}
	if !cutBack(f, size, line) {
		return fmt.Errorf("%w: %v", errTornLine, err)
	}
	return err
}

// cutBack removes what a write of line has put behind the first size bytes of f, all of it or its beginning, and reports
// whether f ends there again.
func cutBack(f lineFile, size int64, line []byte) bool {
	st, err := f.Stat()
	if err != nil || st.Size() == size {
		return err == nil // nothing arrived
	}
	if st.Size() < size || st.Size() > size+int64(len(line)) {
		return false
	}
	// SECURITY: only what this call wrote is ours to remove. On a file system without locks another gateway may have added
	// its record in the same moment, and on a full disk that one can be all that is there (CWE-362, NIST AU-9).
	tail := make([]byte, st.Size()-size)
	if _, err := f.ReadAt(tail, size); err != nil || !bytes.HasPrefix(line, tail) {
		return false
	}
	// On Windows a file opened for appending cannot be shortened through its own handle, so the name is tried next.
	if f.Truncate(size) != nil && os.Truncate(f.Name(), size) != nil {
		return false
	}
	_ = f.Sync() // best effort: the disk may have just refused a write
	return true
}

// roomFor finds out whether n lines of length bytes fit into f behind the first size bytes: it writes them as blank lines,
// syncs them and cuts them off again. Only a real write knows about quotas and reserved blocks. Use it only for a file
// whose reader skips blank lines, because they stay when the program ends at that moment. The errors are those of
// appendLine.
func roomFor(f lineFile, size int64, n, length int) error {
	blank := bytes.Repeat(append(bytes.Repeat([]byte{' '}, length-1), '\n'), n)
	if err := appendLine(f, size, blank); err != nil {
		return err
	}
	cutBack(f, size, blank) // when this does not work the blank lines stay, and nothing is wrong with the file
	return nil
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
