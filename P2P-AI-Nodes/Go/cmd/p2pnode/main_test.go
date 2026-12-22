package main

// main_test.go: the rules of p2pnode's command line that hold for more than one command.

import (
	"flag"
	"strings"
	"testing"
)

// TestStrayWords: `--fleet-yes no` is neither a yes nor a no.
func TestStrayWords(t *testing.T) {
	for _, tc := range []struct {
		args []string
		bad  string
	}{
		{[]string{"--fleet-op", "genesis", "--fleet-yes"}, ""},
		{[]string{"--fleet-op", "genesis", "--fleet-yes", "no"}, "no"},
		{[]string{"--teleport-op", "send", "--teleport-yes", "no", "--teleport-leave-out", "x"}, "no"},
		{[]string{"--teleport-op", "send", "--", "x"}, "x"},
	} {
		fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
		var f fleetFlags
		var a teleportFlags
		f.register(fs)
		a.register(fs)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		if err := noStrayWords(fs); (err != nil) != (tc.bad != "") || (err != nil && !strings.Contains(err.Error(), `"`+tc.bad+`"`)) {
			t.Errorf("%q: %v", tc.args, err)
		}
	}
}
