package gateway

// line_log_test.go — tests for line_log.go, the write step of the benchmark queue and the payment ledger (NIST AU-9,
// CWE-636, CWE-754): a write that fails half way or cannot be synced leaves the file as it was, also when the open
// handle may not shorten it (Windows); bytes that are not this call's own are never removed; a file that another
// program has changed or closed is left alone (CWE-362); a look for free space leaves nothing behind; a last line
// without a newline gets one before the next line follows.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// fullDisk is an open file whose next write stops after `room` bytes and fails, and whose sync can fail as well.
type fullDisk struct {
	*os.File
	room     int   // bytes that still fit; -1 = no limit
	syncErr  error // what Sync answers
	noTrunc  bool  // the handle may not shorten the file, as on Windows
	otherTxt string
	name     string
}

func (f *fullDisk) Name() string {
	if f.name != "" {
		return f.name
	}
	return f.File.Name()
}

func (f *fullDisk) Write(p []byte) (int, error) {
	if f.otherTxt != "" { // somebody else writes into the same file at the same time
		if _, err := f.File.WriteString(f.otherTxt); err != nil {
			return 0, err
		}
	}
	if f.room < 0 || f.room >= len(p) {
		return f.File.Write(p)
	}
	n, err := f.File.Write(p[:f.room])
	if err == nil {
		err = syscall.ENOSPC
	}
	return n, err
}

func (f *fullDisk) Sync() error {
	if f.syncErr != nil {
		return f.syncErr
	}
	return f.File.Sync()
}

func (f *fullDisk) Truncate(size int64) error {
	if f.noTrunc {
		return errors.New("access is denied")
	}
	return f.File.Truncate(size)
}

// openLines makes a file with the given text, open for reading and appending like the queue and the ledger.
func openLines(t *testing.T, text string) (*os.File, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lines.jsonl")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, path
}

func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAppendLineAllOrNothing(t *testing.T) {
	const old, line = "{\"n\":1}\n", "{\"n\":2}\n"
	eio := errors.New("input/output error")
	for name, tc := range map[string]struct {
		disk fullDisk
		torn bool   // errTornLine is expected
		want string // what the file holds afterwards; "" = the old text
	}{
		"half a line":                 {disk: fullDisk{room: 3}},
		"nothing fits":                {disk: fullDisk{room: 0}},
		"not synced":                  {disk: fullDisk{room: -1, syncErr: eio}},
		"half a line, Windows handle": {disk: fullDisk{room: 5, noTrunc: true}},
		"cannot be cut off":           {disk: fullDisk{room: 3, noTrunc: true, name: "no-such-folder/no-such-file"}, torn: true, want: old + line[:3]},
		"bytes of somebody else": {disk: fullDisk{room: 3, otherTxt: "{\"from\":\"another program\"}\n"}, torn: true,
			want: old + "{\"from\":\"another program\"}\n" + line[:3]},
		// Not one byte of this call has arrived, and what is there is as long as its line.
		"a record of somebody else": {disk: fullDisk{room: 0, otherTxt: "{\"m\":2}\n"}, torn: true, want: old + "{\"m\":2}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f, path := openLines(t, old)
			d := tc.disk
			d.File = f
			err := appendLine(&d, int64(len(old)), []byte(line))
			if err == nil || errors.Is(err, errTornLine) != tc.torn {
				t.Fatalf("error %v, torn wanted: %v", err, tc.torn)
			}
			want := tc.want
			if want == "" {
				want = old
			}
			if got := readText(t, path); got != want {
				t.Fatalf("file holds %q, want %q", got, want)
			}
			if tc.torn {
				return
			}
			// With space again the next line follows directly.
			if err := appendLine(f, int64(len(old)), []byte(line)); err != nil || readText(t, path) != old+line {
				t.Fatalf("next line: %v, file %q", err, readText(t, path))
			}
		})
	}
}

// TestAppendLineStopsWhenTheFileIsNotItsOwn: two gateways on the same files, for example because the new one was
// started before the old one had ended. The second writer must stop, and the file must stay readable.
func TestAppendLineStopsWhenTheFileIsNotItsOwn(t *testing.T) {
	const line = "{\"n\":2}\n"
	for name, text := range map[string]string{
		"another program added a line": "{\"n\":1}\n{\"other\":2}\n",
		"another program cut it":       "",
	} {
		t.Run(name, func(t *testing.T) {
			f, path := openLines(t, text)
			const own = int64(len("{\"n\":1}\n"))
			for what, err := range map[string]error{
				"line": appendLine(f, own, []byte(line)),
				"room": roomFor(f, own, 2, 50),
			} {
				if !errors.Is(err, errTornLine) {
					t.Errorf("%s: %v", what, err)
				}
			}
			if got := readText(t, path); got != text {
				t.Fatalf("the file of the other program became %q", got)
			}
		})
	}
}

// TestRoomForLeavesNothingBehind: the look for free space writes a line and removes it, whatever the answer is.
func TestRoomForLeavesNothingBehind(t *testing.T) {
	const old, other = "{\"n\":1}\n", "{\"n\":\"of another gateway\"}\n"
	blank := strings.Repeat(" ", 49) + "\n"
	for name, tc := range map[string]struct {
		disk       fullDisk
		room, torn bool
		want       string // behind the old text
	}{
		"room":                 {disk: fullDisk{room: -1}, room: true},
		"room, Windows handle": {disk: fullDisk{room: -1, noTrunc: true}, room: true},
		"some room":            {disk: fullDisk{room: 99}},
		"no room":              {disk: fullDisk{room: 0}},
		"not synced":           {disk: fullDisk{room: -1, syncErr: errors.New("input/output error")}},
		// Blank lines that cannot be removed again do no harm: whoever reads the file skips them.
		"room, cannot be cut back":           {disk: fullDisk{room: -1, noTrunc: true, name: "no-such-folder/no-such-file"}, room: true, want: strings.Repeat(blank, 2)},
		"some room, cannot be cut back":      {disk: fullDisk{room: 60, noTrunc: true, name: "no-such-folder/no-such-file"}, torn: true, want: blank + blank[:10]},
		"no room, a record of somebody else": {disk: fullDisk{room: 0, otherTxt: other}, torn: true, want: other},
	} {
		t.Run(name, func(t *testing.T) {
			f, path := openLines(t, old)
			d := tc.disk
			d.File = f
			if err := roomFor(&d, int64(len(old)), 2, 50); (err == nil) != tc.room || errors.Is(err, errTornLine) != tc.torn {
				t.Fatalf("error %v, room wanted: %v, torn wanted: %v", err, tc.room, tc.torn)
			}
			if got := readText(t, path); got != old+tc.want {
				t.Fatalf("file holds %q", got)
			}
		})
	}
}

func TestAppendLineLeavesAClosedFileAlone(t *testing.T) {
	f, path := openLines(t, "{\"n\":1}\n")
	f.Close()
	// SECURITY: the program that has the file now may already have written more. Nothing may be cut off by name.
	if err := os.WriteFile(path, []byte("{\"n\":1}\n{\"n\":2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendLine(f, 8, []byte("{\"n\":2}\n")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed file: %v", err)
	}
	if got := readText(t, path); got != "{\"n\":1}\n{\"n\":2}\n" {
		t.Fatalf("a closed file was changed: %q", got)
	}
}

func TestEndLinesAddsTheLastNewline(t *testing.T) {
	for _, text := range []string{"", "{\"n\":1}\n", "{\"n\":1}\n{\"n\":2}"} {
		f, path := openLines(t, text)
		size, err := endLines(f)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if err := appendLine(f, size, []byte("{\"n\":3}\n")); err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		got := readText(t, path)
		want := text
		if want != "" && !strings.HasSuffix(want, "\n") {
			want += "\n"
		}
		if got != want+"{\"n\":3}\n" || int64(len(want)) != size {
			t.Fatalf("%q became %q (size %d)", text, got, size)
		}
	}
}
