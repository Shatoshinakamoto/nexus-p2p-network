//go:build linux

package main

// relay_test.go -- the hosts-add helper takes only plain NAME:ADDRESS entries and writes all of them or nothing
// (CWE-93). Standard library only.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostsAdd(t *testing.T) {
	f := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(f, []byte("127.0.0.1\tlocalhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{}, {"web"}, {"web:"}, {":1.2.3.4"}, {"web:::1"}, {"web:1.2.3.4 evil"}, {"a b:1.2.3.4"},
		{"a\n:1.2.3.4"}, {"localhost:1.2.3.4"}, {"ok:1.2.3.4", "LOCALHOST:1.2.3.4"}} {
		if code := hostsAdd(f, bad); code != 2 {
			t.Errorf("%q: %d", bad, code)
		}
	}
	if code := hostsAdd(f, []string{"web:172.18.0.2", "space-aa:172.18.0.3"}); code != 0 {
		t.Fatalf("code %d", code)
	}
	b, _ := os.ReadFile(f)
	if want := "127.0.0.1\tlocalhost\n172.18.0.2\tweb\n172.18.0.3\tspace-aa\n"; string(b) != want {
		t.Fatalf("%q", b)
	}
	if code := hostsAdd(filepath.Join(t.TempDir(), "none"), []string{"web:172.18.0.2"}); code != 1 {
		t.Errorf("a missing file: %d", code)
	}
}
