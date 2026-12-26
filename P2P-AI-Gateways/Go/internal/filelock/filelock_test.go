package filelock

// filelock_test.go — tests for filelock.go: two open files on the same path take turns, the wait ends with the lock or
// with its limit, a lock ends with its file, and the content stays readable and writable for programs that do not ask.

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestTwoOpenFilesTakeTurns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lines")
	a, b := open(t, path), open(t, path)
	unlock, ok := Lock(a, 0)
	if !ok {
		t.Fatal("the lock of a new file is not free")
	}
	if _, ok := Lock(b, 20*time.Millisecond); ok {
		t.Fatal("two have the lock at once")
	}
	// Whoever does not ask is not held up, also on Windows, where a lock is enforced.
	if _, err := b.WriteString("text\n"); err != nil {
		t.Fatalf("write without the lock: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "text\n" {
		t.Fatalf("read without the lock: %q %v", got, err)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("shorten without the lock: %v", err)
	}
	got := make(chan bool)
	go func() {
		unlock, ok := Lock(b, time.Minute)
		unlock()
		got <- ok
	}()
	select {
	case <-got:
		t.Fatal("the wait ended before the lock was free")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	if !<-got {
		t.Fatal("no lock after the other one had given it back")
	}
	if unlock, ok = Lock(a, time.Minute); !ok {
		t.Fatal("no second turn")
	}
	unlock()
}

func TestLockEndsWithTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lines")
	a, b := open(t, path), open(t, path)
	unlock, _ := Lock(a, 0)
	a.Close()
	if _, ok := Lock(b, time.Minute); !ok {
		t.Fatal("a closed file still has the lock")
	}
	unlock() // after the end of the file: nothing happens, also not to the lock of the other one
	if _, ok := Lock(open(t, path), 20*time.Millisecond); ok {
		t.Fatal("the late unlock took the lock of another file away")
	}
	// A closed file has no lock and nobody to wait for; the write that follows reports what is wrong.
	if _, ok := Lock(a, time.Minute); !ok {
		t.Fatal("waiting for the lock of a closed file")
	}
}

// Everybody counts in the same file: read, add one, write. Without turns some of them get lost.
func TestNobodyWritesInBetween(t *testing.T) {
	path := filepath.Join(t.TempDir(), "count")
	const each, writers = 50, 4
	var wg sync.WaitGroup
	for range writers {
		f := open(t, path)
		wg.Go(func() {
			for range each {
				unlock, ok := Lock(f, time.Minute)
				if !ok {
					t.Error("no turn")
					return
				}
				if st, err := f.Stat(); err != nil {
					t.Error(err)
				} else if _, err := f.WriteString(string(rune('a' + st.Size()%26))); err != nil { // the letter depends on the length
					t.Error(err)
				}
				unlock()
			}
		})
	}
	wg.Wait()
	got, err := os.ReadFile(path)
	if err != nil || len(got) != each*writers {
		t.Fatalf("%d of %d letters, %v", len(got), each*writers, err)
	}
	for i, c := range got {
		if c != byte('a'+i%26) {
			t.Fatalf("somebody wrote between the look and the write of letter %d: %q", i, got)
		}
	}
}
