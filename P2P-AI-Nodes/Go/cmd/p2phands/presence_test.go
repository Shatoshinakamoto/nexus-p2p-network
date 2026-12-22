// presence_test.go — tests of the people-first switch of `p2phands serve` (presenceFrom, ENW-20).
// Covers: both flags off = no check; range and absolute-path validation (CWE-20); the presence file turning
// the check on and off; --yield-idle-s refused at start where idle time cannot be read (no silent no-op).
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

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
