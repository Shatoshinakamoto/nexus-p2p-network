package shellsession

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := ""
	if len(os.Args) > 0 {
		for _, arg := range os.Args {
			if strings.HasPrefix(arg, "--mode=") {
				mode = strings.TrimPrefix(arg, "--mode=")
			}
		}
	}
	switch mode {
	case "echo":
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := scanner.Text()
			fmt.Println("ECHO:" + line)
			if line == "quit" {
				os.Exit(0)
			}
		}
		os.Exit(0)
	case "flood":
		fmt.Print(strings.Repeat("A", 200))
		os.Exit(0)
	case "sleep":
		time.Sleep(5 * time.Second)
		os.Exit(0)
	default:
		os.Exit(0)
	}
}

func helperArgv(mode string) []string {
	return []string{os.Args[0], "-test.run=TestHelperProcess", "--", "--mode=" + mode}
}

func helperEnv() []string {
	return append(os.Environ(), "GO_WANT_HELPER_PROCESS=1")
}

func TestValidationAndShellRejection(t *testing.T) {
	mgr := NewManager(Config{})
	ctx := context.Background()

	if _, err := mgr.Start(ctx, "", []string{"echo"}, nil); !errors.Is(err, ErrEmptyTenant) {
		t.Fatalf("expected ErrEmptyTenant, got %v", err)
	}
	if _, err := mgr.Start(ctx, "t1", nil, nil); !errors.Is(err, ErrEmptyArgv) {
		t.Fatalf("expected ErrEmptyArgv, got %v", err)
	}
	if _, err := mgr.Start(ctx, "t1", []string{"/bin/sh", "-c", "ls"}, nil); !errors.Is(err, ErrShellNotAllowed) {
		t.Fatalf("expected ErrShellNotAllowed for sh, got %v", err)
	}
	if _, err := mgr.Start(ctx, "t1", []string{"powershell.exe", "-Command", "ls"}, nil); !errors.Is(err, ErrShellNotAllowed) {
		t.Fatalf("expected ErrShellNotAllowed for powershell, got %v", err)
	}
}

func TestStartReadWriteStopAndTenantIsolation(t *testing.T) {
	mgr := NewManager(Config{MaxSessions: 2, MaxOutputBytes: 1024})
	ctx := context.Background()

	info, err := mgr.Start(ctx, "tenant-a", helperArgv("echo"), helperEnv())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	if _, err := mgr.Read("tenant-b", info.ID); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("expected ErrTenantMismatch on Read, got %v", err)
	}
	if _, err := mgr.Write("tenant-b", info.ID, []byte("hi\n")); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("expected ErrTenantMismatch on Write, got %v", err)
	}
	if err := mgr.Stop("tenant-b", info.ID); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("expected ErrTenantMismatch on Stop, got %v", err)
	}

	if _, err := mgr.Write("tenant-a", info.ID, []byte("hello\n")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		res, err := mgr.Read("tenant-a", info.ID)
		if err != nil {
			t.Fatalf("Read failed: %v", err)
		}
		if strings.Contains(string(res.Data), "ECHO:hello") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	res, err := mgr.Read("tenant-a", info.ID)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if !strings.Contains(string(res.Data), "ECHO:hello") {
		t.Fatalf("expected ECHO:hello in output, got %q", string(res.Data))
	}

	if err := mgr.Stop("tenant-a", info.ID); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
}

func TestRingBufferCapAndMaxSessions(t *testing.T) {
	mgr := NewManager(Config{MaxSessions: 1, MaxOutputBytes: 64})
	ctx := context.Background()

	info, err := mgr.Start(ctx, "t1", helperArgv("flood"), helperEnv())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		res, err := mgr.Read("t1", info.ID)
		if err != nil {
			t.Fatalf("Read failed: %v", err)
		}
		if res.HasExited {
			if len(res.Data) > 64 {
				t.Fatalf("ring buffer exceeded cap: got %d", len(res.Data))
			}
			if res.DroppedBytes == 0 {
				t.Fatalf("expected DroppedBytes > 0 for 200-byte flood into 64-byte ring")
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Test MaxSessions enforcement with a sleeping process.
	s1, err := mgr.Start(ctx, "t1", helperArgv("sleep"), helperEnv())
	if err != nil {
		t.Fatalf("Start sleep failed: %v", err)
	}
	defer func() { _ = mgr.Stop("t1", s1.ID) }()

	if _, err := mgr.Start(ctx, "t1", helperArgv("sleep"), helperEnv()); !errors.Is(err, ErrMaxSessions) {
		t.Fatalf("expected ErrMaxSessions, got %v", err)
	}
}

func TestReapIdle(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(Config{
		IdleTimeout: 30 * time.Second,
		Now:         func() time.Time { return now },
	})
	ctx := context.Background()

	s1, err := mgr.Start(ctx, "t1", helperArgv("sleep"), helperEnv())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	if reaped := mgr.ReapIdle(now.Add(10 * time.Second)); reaped != 0 {
		t.Fatalf("expected 0 reaped at +10s, got %d", reaped)
	}
	if reaped := mgr.ReapIdle(now.Add(31 * time.Second)); reaped != 1 {
		t.Fatalf("expected 1 reaped at +31s, got %d", reaped)
	}
	if _, err := mgr.Read("t1", s1.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after reap, got %v", err)
	}
}
