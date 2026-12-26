package gateway

// bench_compact_windows_test.go — Windows only: a virus scanner that has the new queue file for itself right after a
// compaction holds the queue up for a moment and does not stop it (bench_compact.go reopen, CWE-636 only when needed).

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestBenchCompactWaitsForAVirusScanner(t *testing.T) {
	e, b, sub, path := compactEnv(t)
	b.rename = func(from, to string) error {
		if err := os.Rename(from, to); err != nil {
			return err
		}
		name, err := syscall.UTF16PtrFromString(to)
		if err != nil {
			return err
		}
		h, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0 /* nobody else */, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			return err
		}
		if f, err := os.Open(path); err == nil {
			f.Close()
			t.Error("the file can be opened, so this test shows nothing")
		}
		time.AfterFunc(100*time.Millisecond, func() { _ = syscall.CloseHandle(h) })
		return nil
	}
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 200 {
		t.Fatalf("compact: %d %s", r.status, r.text)
	}
	benchSubmit(t, e, sub, "afterwards", 1)
}
