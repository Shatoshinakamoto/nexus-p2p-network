package lendlimits

// limits_test.go -- the limits file: strict reading, changes while a program runs, and one upload budget for all programs.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path+".new", []byte(`{"format":"`+Format+`"`+body+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// monday noon, local time
func start() *clock { return &clock{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.Local)} }

func TestParseIsStrict(t *testing.T) {
	for _, bad := range []string{``, `{}`, `{"format":"nexus-lend-limits-v2"}`, `{"format":"nexus-lend-limits-v1","pausd":true}`,
		`{"format":"nexus-lend-limits-v1"} {}`, `{"format":"nexus-lend-limits-v1","off":["everything"]}`,
		`{"format":"nexus-lend-limits-v1","hours":["always"]}`, `{"format":"nexus-lend-limits-v1","upload_per_day_bytes":-1}`,
		`{"format":"nexus-lend-limits-v1","upload_bytes_per_second":1}`, `{"format":"nexus-lend-limits-v1","max_cpu_percent":101}`,
		`{"format":"nexus-lend-limits-v1","own_gateways":["a b"]}`, `{"format":"nexus-lend-limits-v1","max_jobs":-1}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := Parse([]byte(`{"format":"nexus-lend-limits-v1","off":["web"],"hours":["daily 01:00-06:00"],"max_jobs":2}`)); err != nil {
		t.Error(err)
	}
}

// A change that keeps the file's size and time must still be seen (a pause written right after another change).
func TestChangeWithSameSizeAndTimeIsSeen(t *testing.T) {
	c, p := start(), filepath.Join(t.TempDir(), "limits.json")
	put(t, p, `,"paused":true`)
	g, err := OpenFile(p, true, nil, c.now)
	if err != nil || g.Refuse(Web) != "paused" {
		t.Fatal(err, "paused file")
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// The same number of bytes, written into the same file: only the content differs.
	if err := os.WriteFile(p, []byte(`{"format":"`+Format+`","off":["web"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	c.add(3 * time.Second)
	if got := g.Refuse(Web); got != "service_off" {
		t.Fatalf("web = %q, want service_off", got)
	}
}

func TestChangesHoldWhileRunning(t *testing.T) {
	c, p := start(), filepath.Join(t.TempDir(), "limits.json")
	if _, err := OpenFile(p, true, nil, c.now); err == nil {
		t.Fatal("a named file that is missing must be an error")
	}
	g, err := OpenFile(p, false, nil, c.now)
	if err != nil || g.Refuse(Compute) != "" {
		t.Fatal(err, "no file means no limits")
	}
	step := func(body, service, want string) {
		t.Helper()
		put(t, p, body)
		c.add(3 * time.Second)
		if got := g.Refuse(service); got != want {
			t.Errorf("%s: %s = %q, want %q", body, service, got, want)
		}
	}
	step(`,"paused":true`, Storage, "paused")
	step(`,"off":["web"]`, Web, "service_off")
	step(`,"off":["web"]`, Compute, "")
	step(`,"hours":["mon-fri 18:00-08:00"]`, Compute, "outside_hours")
	step(`,"hours":["mon 11:00-13:00"]`, Compute, "")
	step(`,"typo":1`, Compute, "limits_unreadable") // SECURITY: a broken file stops the lending
	step(`,"own_gateways":["gw-1"]`, Compute, "")
	if !g.Own("gw-1") || g.Own("gw-2") || g.Own("") {
		t.Error("own gateways")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o666); err != nil {
			t.Fatal(err)
		}
		put(t, p, ``)
		_ = os.Chmod(p, 0o666)
		c.add(3 * time.Second)
		if g.Refuse(Compute) != "limits_unreadable" {
			t.Error("a file that others can change was trusted")
		}
	}
	_ = os.Remove(p)
	c.add(3 * time.Second)
	if g.Refuse(Compute) != "" {
		t.Error("the optional file is gone: no limits")
	}
	var none *Guard
	if none.Refuse(Compute) != "" || !none.TakeUpload(1<<40) || !none.UploadLeft() || none.Now().MaxJobs != 0 {
		t.Error("a nil guard sets no limit")
	}
	none.Close()
}

func TestOneBudgetForAllPrograms(t *testing.T) {
	c, p := start(), filepath.Join(t.TempDir(), "limits.json")
	const day = 40 << 20
	put(t, p, fmt.Sprintf(`,"upload_per_day_bytes":%d`, day))
	var mu sync.Mutex
	total := int64(0)
	var wg sync.WaitGroup
	guards := make([]*Guard, 4)
	for i := range guards {
		g, err := OpenFile(p, true, nil, c.now)
		if err != nil {
			t.Fatal(err)
		}
		guards[i] = g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for g.TakeUpload(300 << 10) {
				mu.Lock()
				total += 300 << 10
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if total > day || total < day-int64(len(guards))*(300<<10) {
		t.Errorf("sent %d of %d", total, day)
	}
	// What a program has not used goes back when it ends, and a new day starts a new budget.
	for _, g := range guards {
		g.Close()
	}
	if got := guards[0].SentToday(); got != total {
		t.Errorf("counter %d, sent %d", got, total)
	}
	c.add(24 * time.Hour)
	if !guards[1].UploadLeft() || !guards[1].TakeUpload(1) {
		t.Error("a new day has a new budget")
	}
	// A damaged counter of today counts as used up.
	if err := os.WriteFile(p+".sent", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g, err := OpenFile(p, true, nil, func() time.Time { return now })
	if err != nil || g.TakeUpload(1) || g.UploadLeft() {
		t.Error("a damaged counter must not give a new budget", err)
	}
}

func TestTighter(t *testing.T) {
	if Tighter(0, 0) != 0 || Tighter(5, 0) != 5 || Tighter(0, 7) != 7 || Tighter(5, 7) != 5 || Tighter(9, 7) != 7 {
		t.Error("Tighter")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"format":"nexus-lend-limits-v1"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if l, err := Parse(b); err == nil && (l.Format != Format || strings.Contains(string(b), "\x00")) {
			t.Error("accepted")
		}
	})
}
