// presence_test.go — tests of the people-first switch of `p2phands serve` (presenceFrom, ENW-20).
// Covers: both flags off = no check; range and absolute-path validation (CWE-20); the presence file turning
// the check on and off; --yield-idle-s refused at start where idle time cannot be read (no silent no-op);
// `serve --offer-s` only inside the range a gateway accepts, so an offer always has an end (CWE-613), and
// `--dry-step-s` inside its range; the dry executor waiting after a step and giving the wait up when stopped.
package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

// TestServeOfferRange: --offer-s is checked before anything else is read, and only 60 to 28800 seconds pass.
func TestServeOfferRange(t *testing.T) {
	t.Setenv("P2P_HANDS_GATEWAY", "") // a value that passes the range check stops at the missing gateway
	for _, v := range []string{"0", "59", "28801", "-5"} {
		err := serve([]string{"--offer-s", v})
		if _, usage := err.(usageErr); !usage || !strings.Contains(err.Error(), "--offer-s") {
			t.Fatalf("--offer-s %s must be refused as a usage error, got %v", v, err)
		}
	}
	for _, v := range []string{"60", "7200", "28800"} {
		err := serve([]string{"--offer-s", v})
		if err == nil || strings.Contains(err.Error(), "--offer-s") {
			t.Fatalf("--offer-s %s is inside the range, got %v", v, err)
		}
	}
	// --dry-step-s, the wait of the dry executor after a step, has a range too (CWE-20, CWE-400).
	for _, v := range []string{"-1", "601"} {
		err := serve([]string{"--dry-step-s", v})
		if _, usage := err.(usageErr); !usage || !strings.Contains(err.Error(), "--dry-step-s") {
			t.Fatalf("--dry-step-s %s must be refused as a usage error, got %v", v, err)
		}
	}
	for _, v := range []string{"0", "35", "600"} {
		err := serve([]string{"--dry-step-s", v})
		if err == nil || strings.Contains(err.Error(), "--dry-step-s") {
			t.Fatalf("--dry-step-s %s is inside the range, got %v", v, err)
		}
	}
}

// TestDryExecWaits: the dry executor waits after each allowed step and gives up the wait when serve is stopped.
func TestDryExecWaits(t *testing.T) {
	st := []embodiedscope.Step{{Intent: "click", App: "notepad", Reversibility: "undoable"}, {Intent: "click", App: "notepad", Reversibility: "undoable"}}
	allow := func(embodiedscope.Step) error { return nil }
	start := time.Now()
	if _, err := (dryExec{steps: st, wait: 150 * time.Millisecond}).Run(context.Background(), embodiedhands.Task{ID: "ht_0000000000000001"}, allow); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Fatalf("two steps with a 150 ms wait took only %v", took)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if _, err := (dryExec{steps: st, wait: time.Minute}).Run(ctx, embodiedhands.Task{ID: "ht_0000000000000001"}, allow); err != context.Canceled {
		t.Fatalf("a stopped serve must end the wait: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the wait was not given up: %v", took)
	}
}

func TestPresenceFrom(t *testing.T) {
	if f, err := presenceFrom(0, ""); f != nil || err != nil {
		t.Fatalf("both off must give no check: %v", err)
	}
	for _, n := range []int{-1, 4, 3601} {
		if _, err := presenceFrom(n, ""); err == nil {
			t.Fatalf("--yield-idle-s %d must be refused", n)
		}
	}
	if _, err := presenceFrom(0, "here.flag"); err == nil {
		t.Fatal("a relative presence file must be refused")
	}
	flag := filepath.Join(t.TempDir(), "here.flag")
	f, err := presenceFrom(0, flag)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f() {
		t.Fatal("no file: the person is not here")
	}
	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !f() {
		t.Fatal("file present: the person is here")
	}
	os.Remove(flag)
	if f() {
		t.Fatal("file removed: the person left")
	}
	_, err = presenceFrom(60, "")
	if runtime.GOOS != "windows" && err == nil {
		t.Fatal("--yield-idle-s must be refused where idle time cannot be read")
	}
}

// TestOrNotLending (DSV-72): a pause in the limits file counts as "the person is here", with or without the other checks.
func TestOrNotLending(t *testing.T) {
	now := time.Now()
	p := filepath.Join(t.TempDir(), "limits.json")
	write := func(s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
	write(`{"format":"nexus-lend-limits-v1","paused":true}`)
	g, err := lendlimits.OpenFile(p, true, nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	here := false
	alone, both := orNotLending(nil, g), orNotLending(func() bool { return here }, g)
	if !alone() || !both() {
		t.Error("paused: remote hands must stop")
	}
	write(`{"format":"nexus-lend-limits-v1","off":["compute"]}`)
	if alone() || both() {
		t.Error("another kind is off: remote hands may go on")
	}
	if here = true; !both() {
		t.Error("the person at the computer still wins")
	}
	write(`{`)
	if !alone() {
		t.Error("a broken file must stop remote hands")
	}
	if orNotLending(nil, nil) != nil {
		t.Error("no settings folder: the check stays as it was")
	}
}

// TestMinScoreFrom covers `request --min-score` (ENW-22): the shape, the min/max direction and refusals (CWE-20).
func TestMinScoreFrom(t *testing.T) {
	m, err := minScoreFrom("gsm8k:0.7")
	if err != nil || m["benchmark"] != "gsm8k" || m["min"] != 0.7 {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"", "gsm8k", "gsm8k:x", "GSM 8K:0.7", "gsm8k:1e9", "gsm8k:NaN", ":0.5"} {
		if _, err := minScoreFrom(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
