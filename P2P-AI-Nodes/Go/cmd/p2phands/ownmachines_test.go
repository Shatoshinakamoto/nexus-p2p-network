// ownmachines_test.go -- tests of `p2phands serve --fleet-log --fleet-id` (ownmachines.go, ENW-37).
//
// Security coverage: half-set flags are refused, so nobody runs without the limit they asked for (NIST CM-6); a missing
// list, another fleet's list and a list without this machine allow nobody (CWE-636); a removal in the file counts at the
// next look (CWE-613); the label narrows the list; the owner is told once when the list stops working, without a key or a
// path (CWE-532).
package main

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

func TestOwnMachinesFlags(t *testing.T) {
	_, id, pc, _, _, _ := myMachines(t)
	quiet := func(string) {}
	if f, err := ownMachines("", "", "", pc.pub, quiet); f != nil || err != nil {
		t.Fatalf("without the flags there is no list: %v", err)
	}
	for name, c := range map[string][3]string{
		"only the file": {pc.list, "", ""}, "only the id": {"", id, ""}, "only a label": {"", "", "home"},
		"an unknown label": {pc.list, id, "garage"}, "an id that is none": {pc.list, "abc", ""},
	} {
		_, err := ownMachines(c[0], c[1], c[2], pc.pub, quiet)
		var u usageErr
		if !errors.As(err, &u) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct{ file, id, self string }{
		"no file":                    {pc.list + ".none", id, pc.pub},
		"another fleet's id":         {pc.list, strings.Repeat("ab", 32), pc.pub},
		"this machine is not listed": {pc.list, id, newDevice(t).pub},
	} {
		if f, err := ownMachines(c.file, c.id, "", c.self, quiet); err == nil || f != nil {
			t.Errorf("%s: serve would start", name)
		}
	}
	// The flags reach serve: it stops before it registers anything at the gateway.
	err := serve([]string{"--allow-http", "--node-key", pc.key, "--apps", "notepad", "--fleet-log", pc.list})
	if err == nil || !strings.Contains(err.Error(), "--fleet-id") {
		t.Errorf("serve with half of the flags: %v", err)
	}
}

func TestOwnMachinesFollowTheList(t *testing.T) {
	_, id, pc, laptop, phone, last := myMachines(t)
	var said []string
	warn := func(m string) { said = append(said, m) }
	all, err := ownMachines(pc.list, id, "", pc.pub, warn)
	if err != nil || len(said) != 1 || !strings.Contains(said[0], "3 now") {
		t.Fatalf("%v %q", err, said)
	}
	work, err := ownMachines(pc.list, id, "work", pc.pub, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	has := func(f func() ([]string, error), d device) bool {
		t.Helper()
		keys, err := f()
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(keys, d.pub)
	}
	if !has(all, laptop) || !has(all, phone) || !has(work, laptop) || has(work, phone) {
		t.Fatal("the label does not narrow the list, or a machine is missing")
	}

	// The laptop is removed on another machine, and `keep` stores that here.
	older, err := os.ReadFile(pc.list)
	if err != nil {
		t.Fatal(err)
	}
	gone := signOp(pc, &last, fleet.KindRemove, laptop.pub, "")
	pc.store(t, id, gone)
	if has(all, laptop) || has(work, laptop) || !has(all, phone) {
		t.Fatal("a removed machine may still send tasks")
	}

	// The file becomes unusable and comes back: nobody is allowed meanwhile, and the owner hears it once each time.
	raw, err := os.ReadFile(pc.list)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pc.list, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if keys, err := all(); err == nil || len(keys) != 0 {
			t.Fatalf("a broken list allows %v", keys)
		}
	}
	if err := os.WriteFile(pc.list, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if !has(all, phone) || !has(all, phone) {
		t.Fatal("the list works again, but nobody is allowed")
	}
	// The copy from before the removal is put back. Every entry in it verifies, but it allows nobody (CWE-294).
	if err := os.WriteFile(pc.list, older, 0o600); err != nil {
		t.Fatal(err)
	}
	if keys, err := all(); err == nil || len(keys) != 0 {
		t.Fatalf("an older copy of the list allows %d machines", len(keys))
	}
	if err := os.WriteFile(pc.list, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if !has(all, phone) || has(all, laptop) {
		t.Fatal("the newest copy is back, and is not used")
	}
	// This machine itself is removed: it stops working for the others.
	pc.store(t, id, signOp(phone, &gone, fleet.KindRemove, pc.pub, ""))
	if keys, err := all(); !errors.Is(err, errNotOnList) || keys != nil {
		t.Fatalf("a removed provider goes on: %v %v", keys, err)
	}
	if len(said) != 6 {
		t.Fatalf("want one line at the start, and one per change: %q", said)
	}
	for _, m := range said {
		if strings.Contains(m, pc.list) || strings.Contains(m, pc.pub) || strings.Contains(m, laptop.pub) {
			t.Errorf("a line names a path or a key: %q", m)
		}
	}
}
