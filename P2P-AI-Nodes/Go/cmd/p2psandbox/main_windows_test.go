//go:build windows

package main

// main_windows_test.go -- tests of the Windows runner's configuration checks (main_windows.go). They run on Windows
// (the PC batch); the cloud compiles them.
//
// Security coverage: P2P_SANDBOX_LISTEN takes only an IPv4 address and an unprivileged port (CWE-20);
// P2P_SANDBOX_PATH takes only absolute drive-letter folders, with no variables, quotes or empty entries (CWE-426,
// CWE-22); P2P_SANDBOX_PLATFORM takes auto, off or an absolute path; P2P_SANDBOX_LOG_FILE takes an absolute .log
// path and moves a log over 8 MiB aside (CWE-400).
//
// Dependencies: Go standard library; golang.org/x/sys/windows (already a module dependency) for GetLongPathName.

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

func TestListenAddr(t *testing.T) {
	for v, want := range map[string]string{"": "127.0.0.1:7400", "127.0.0.1:7400": "127.0.0.1:7400",
		"0.0.0.0:7401": "0.0.0.0:7401"} {
		t.Setenv("P2P_SANDBOX_LISTEN", v)
		if got, err := listenAddr(); err != nil || got != want {
			t.Errorf("%q: got %q, %v", v, got, err)
		}
	}
	for _, v := range []string{"[::1]:7400", "127.0.0.1:80", "127.0.0.1:99999", "256.1.1.1:7400", "localhost:7400",
		"127.0.0.1", ":7400", "127.0.0.1:7400 ", "127.0.0.1:07400x"} {
		t.Setenv("P2P_SANDBOX_LISTEN", v)
		if _, err := listenAddr(); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestJobPath(t *testing.T) {
	t.Setenv("P2P_SANDBOX_PATH", "")
	if p, err := jobPath(); err != nil || p != sandbox.DefaultWindowsPath {
		t.Fatalf("default: %q, %v", p, err)
	}
	t.Setenv("P2P_SANDBOX_PATH", `C:\Python313;C:\Program Files\Git\cmd;C:\Windows\System32`)
	if _, err := jobPath(); err != nil {
		t.Fatalf("good path refused: %v", err)
	}
	for _, v := range []string{`relative\bin`, `C:\x;%TEMP%`, `C:\a;;C:\b`, `C:\a"b`, `\\server\share`, `C:/x`,
		`C:\x;`, strings.Repeat(`C:\x;`, 16) + `C:\y`} {
		t.Setenv("P2P_SANDBOX_PATH", v)
		if _, err := jobPath(); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestPlatformRecord(t *testing.T) {
	if rec, err := platformRecord("off"); err != nil || rec != nil {
		t.Fatalf("off: %v %v", rec, err)
	}
	rec, err := platformRecord("auto")
	if err != nil {
		t.Fatal(err)
	}
	if osRec, _ := rec["os"].(map[string]any); osRec == nil || osRec["family"] != "windows" || osRec["arch"] == "" {
		t.Fatalf("auto: %v", rec)
	}
	if _, err := platformRecord(`platform.json`); err == nil {
		t.Fatal("a relative platform path was accepted")
	}
}

func TestOpenLogFile(t *testing.T) {
	// Restore the process's log and stderr afterwards: openLogFile replaces both.
	stderr := os.Stderr
	defer func() { os.Stderr = stderr; log.SetOutput(stderr) }()
	if err := openLogFile(""); err != nil {
		t.Fatalf("empty: %v", err)
	}
	for _, bad := range []string{"runner.log", `C:\p2p\runner.txt`, `\\server\share\runner.log`, `C:\p2p\%TEMP%.log`} {
		if err := openLogFile(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// GitHub's runners put the temp folder under an 8.3 short name (C:\Users\RUNNER~1\...), which winPathRe
	// rightly refuses; the long form of the same folder is allowed, so test with that.
	dir := longPath(t, t.TempDir())
	if !winPathRe.MatchString(dir) {
		t.Skipf("the temp folder %q is outside the allowed path form", dir)
	}
	p := filepath.Join(dir, "runner.log")
	if err := os.WriteFile(p, make([]byte, maxLogBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openLogFile(p); err != nil {
		t.Fatal(err)
	}
	log.Print("after rotation")
	// openLogFile made the file os.Stderr; close it, or Windows cannot remove the temp folder (PC run rd33).
	f := os.Stderr
	os.Stderr = stderr
	log.SetOutput(stderr)
	_ = f.Close()
	if fi, err := os.Stat(p + ".1"); err != nil || fi.Size() != maxLogBytes+1 {
		t.Fatalf("the old log was not moved aside: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(b), "after rotation") {
		t.Fatalf("the new log does not hold the line: %q %v", b, err)
	}
}

// longPath returns the long form of an existing folder (8.3 short names such as RUNNER~1 expanded), using
// GetLongPathNameW. It fails the test if Windows cannot resolve the path.
func longPath(t *testing.T, p string) string {
	t.Helper()
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatalf("GetLongPathName(%q): %v", p, err)
	}
	if n == 0 || int(n) >= len(buf) {
		t.Fatalf("GetLongPathName(%q): unexpected length %d", p, n)
	}
	return windows.UTF16ToString(buf[:n])
}
