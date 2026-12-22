package replacefile

// replacefile_test.go — a file that is open for a moment is replaced on every system, a lasting refusal is returned
// after a bounded time, and a missing file is reported at once.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// pair makes a target with the text "old" and a finished temporary file with the text "new".
func pair(t *testing.T) (tmp, target string) {
	t.Helper()
	dir := t.TempDir()
	tmp, target = filepath.Join(dir, "x.tmp"), filepath.Join(dir, "x.json")
	for path, text := range map[string]string{tmp: "new", target: "old"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return tmp, target
}

func TestRenameWaitsForAReader(t *testing.T) {
	for _, held := range []string{"target", "temporary file"} {
		t.Run(held, func(t *testing.T) {
			tmp, target := pair(t)
			path := target
			if held != "target" {
				path = tmp // for example a virus scanner that looks at every new file
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			closed := make(chan error, 1)
			time.AfterFunc(100*time.Millisecond, func() { closed <- f.Close() })
			if err := Rename(tmp, target); err != nil {
				t.Fatalf("open for 100 ms: %v", err)
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "new" {
				t.Fatalf("%q %v", b, err)
			}
			if err := <-closed; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRenameGivesUp(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows refuses to replace an open file")
	}
	tmp, target := pair(t)
	f, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := time.Now()
	if err := Rename(tmp, target); err == nil || !inUse(err) {
		t.Fatalf("a file that stays open: %v", err)
	}
	if d := time.Since(start); d < patience/2 || d > 2*patience {
		t.Fatalf("gave up after %s", d)
	}
	if b, _ := os.ReadFile(target); string(b) != "old" {
		t.Fatalf("the old file changed: %q", b)
	}
}

func TestMissingFileIsReportedAtOnce(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	start := time.Now()
	if err := Rename(missing, missing+"2"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rename: %v", err)
	}
	if f, err := Open(missing); !errors.Is(err, fs.ErrNotExist) || f != nil {
		t.Fatalf("open: %v %v", f, err)
	}
	if d := time.Since(start); d > patience/2 {
		t.Fatalf("answered after %s", d)
	}
}

func TestOpenReadsTheFile(t *testing.T) {
	_, target := pair(t)
	f, err := Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, 8)
	if n, _ := f.Read(b); string(b[:n]) != "old" {
		t.Fatalf("%q", b[:n])
	}
}
