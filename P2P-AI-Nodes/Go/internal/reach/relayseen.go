package reach

// relayseen.go: remembering the highest relay list version seen per publisher (SHP-N4 rollback protection).
//
// The file is append-only text, one record per line: "<publisher base64> <version> <SHA-256 of the signed text>".
// Appending one short line is a single write, so `serve` and `dial` on one machine can share the file without a lock:
// neither can put an older version back over a newer one (CWE-362, CWE-367). A record per publisher means a person can
// change from one publisher to another and back without being locked out and without losing the protection.
//
// Inputs / trust boundaries: the file is this machine's own state. Whoever can write it can switch the protection off,
// so on POSIX systems a file that group or others can write is refused (CWE-732). Outputs: accept or refuse.
//
// Security controls: CWE-294 (an older list, or a second list of the same version, is refused); fail closed on a
// damaged, oversized, unwritable or non-regular file (CWE-636); the record is on disk before the list is used.
//
// Dependencies: Go standard library only.

import (
	"errors"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// maxSeenBytes bounds the file; at about 125 bytes a record it holds some 8000 list versions (CWE-400).
const maxSeenBytes = 1 << 20

var seenLineRe = regexp.MustCompile(`^([A-Za-z0-9+/]{43}=) ([1-9][0-9]{0,15}) ([0-9a-f]{64})$`)

// checkSeen refuses l when a newer list of its publisher, or another list of the same version, was seen before. With
// record it then stores l as seen when it is new; without, the file is only read and may be missing.
func checkSeen(path string, l *RelayList, record bool) error {
	flags := os.O_RDONLY
	if record {
		flags = os.O_RDWR | os.O_CREATE | os.O_APPEND
	}
	// SECURITY: a link is not followed to some other file (CWE-59).
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return errors.New("reach: the seen file is not a regular file")
	} else if errors.Is(err, os.ErrNotExist) && !record {
		return nil
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return errors.New("reach: cannot open the seen file that protects against older relay lists (choose a writable place for it)")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || (runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0) {
		return errors.New("reach: the seen file must be a regular file that group and others cannot write")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSeenBytes+1))
	if err != nil || len(b) > maxSeenBytes {
		return errors.New("reach: the seen file is too large or unreadable")
	}
	var high int64
	var digests []string // of the highest version
	text := string(b)
	if text != "" && !strings.HasSuffix(text, "\n") {
		return errors.New("reach: the seen file is damaged")
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if text == "" {
			break
		}
		m := seenLineRe.FindStringSubmatch(line)
		if m == nil {
			return errors.New("reach: the seen file is damaged")
		}
		v, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil {
			return errors.New("reach: the seen file is damaged")
		}
		if m[1] != l.Publisher || v < high {
			continue
		}
		if v > high {
			high, digests = v, nil
		}
		digests = append(digests, m[3])
	}
	switch {
	case l.Version < high:
		return ErrRelayListRollback
	case l.Version == high:
		for _, d := range digests {
			if d != l.digest() {
				return ErrRelayListConflict
			}
		}
		return nil
	case !record:
		return nil
	}
	if _, err := f.WriteString(l.Publisher + " " + strconv.FormatInt(l.Version, 10) + " " + l.digest() + "\n"); err != nil {
		return errors.New("reach: cannot write the seen file")
	}
	if err := f.Sync(); err != nil {
		return errors.New("reach: cannot write the seen file")
	}
	return nil
}

// CheckRelayListSeen reports whether l passes the rollback check of the seen file at path, without changing the file.
func CheckRelayListSeen(path string, l *RelayList) error { return checkSeen(path, l, false) }
