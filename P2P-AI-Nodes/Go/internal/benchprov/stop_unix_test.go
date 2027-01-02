//go:build !windows

package benchprov

// stop_unix_test.go — what startGroup promises on Linux and macOS: nothing that the runner started outlives the job, and
// --low-priority reaches the runner's children (stop_unix.go; CWE-404, CWE-400).
//
// Dependencies: Go standard library.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRunnerGroupAndPriority(t *testing.T) {
	// The kernel's value is 20 minus the nice value (getpriority(2)); other systems return the nice value itself.
	own, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
	if err != nil {
		t.Fatal(err)
	}
	if niceOf := 20 - own; niceOf > 0 && own > 0 {
		t.Skipf("the tests already run at low priority (%d)", niceOf)
	}
	for _, low := range []bool{false, true} {
		gw := &fakeGW{lease: lease(1, 1)}
		srv := httptest.NewServer(gw)
		// A child that the runner leaves running, and the nice value of a child process of the runner.
		c, _ := newCfg(t, srv.URL, script(t, `sleep 300 >/dev/null 2>&1 &
printf '{"left":%d,"nice":%d}' "$!" "$(nice)" > result.json`))
		c.LowPriority = low
		out := c.RunOnce(context.Background())
		srv.Close()
		if out.Err != nil {
			t.Fatal(out.Err)
		}
		b64, _ := gw.submitted["result_b64"].(string)
		raw, _ := base64.StdEncoding.DecodeString(b64)
		var got struct{ Left, Nice int }
		if json.Unmarshal(raw, &got) != nil || got.Left < 2 {
			t.Fatalf("low=%v: result %q", low, raw)
		}
		if (got.Nice >= lowNice) != low {
			t.Fatalf("low=%v: the runner's child has the nice value %d", low, got.Nice)
		}
		if !gone(got.Left) {
			t.Fatalf("low=%v: process %d still runs after the job", low, got.Left)
		}
	}
}

// gone waits a moment for the end of process pid. A zombie counts as gone: it runs no more, and init collects it.
func gone(pid int) bool {
	for i := 0; i < 100; i++ {
		if syscall.Kill(pid, 0) != nil {
			return true
		}
		if st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil && zombie(string(st)) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// zombie reads the state letter in /proc/<pid>/stat, the field after the program's name in brackets.
func zombie(stat string) bool {
	for i := len(stat) - 1; i >= 0; i-- {
		if stat[i] == ')' {
			return i+2 < len(stat) && stat[i+2] == 'Z'
		}
	}
	return false
}
