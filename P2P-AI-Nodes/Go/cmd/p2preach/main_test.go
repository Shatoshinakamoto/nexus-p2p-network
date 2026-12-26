package main

// main_test.go: argument checks of p2preach (fail closed on bad input) and a natcheck against a local responder.

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

func init() {
	// The cloud test container runs as root; the refusal itself is tested in TestRefusesRoot.
	if os.Geteuid() == 0 {
		os.Setenv("P2P_REACH_TEST_ALLOW_ROOT", "1")
	}
}

// runArgs runs the command and returns its exit code and output. The buffers are locked: a command points the
// process-wide log at its stderr, and a relay or tunnel that an earlier test left running may still write there.
func runArgs(args ...string) (int, string, string) {
	var out, errb lockedBuf
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRefusesRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("not root")
	}
	os.Unsetenv("P2P_REACH_TEST_ALLOW_ROOT")
	defer os.Setenv("P2P_REACH_TEST_ALLOW_ROOT", "1")
	if code, _, _ := runArgs("version"); code != 2 {
		t.Fatalf("ran as root: %d", code)
	}
}

func TestBadArguments(t *testing.T) {
	t.Setenv("P2P_REACH_STUN_SERVERS", "")
	for _, a := range [][]string{
		{},
		{"bogus"},
		{"natcheck"}, // no server and no --use-public-stun: nothing is sent to anyone by default
		{"natcheck", "--stun", "not-a-hostport"},
		{"natcheck", "--stun", "a:1", "--timeout", "0s"},
		{"natcheck", "--stun", "a:1", "--timeout", "1h"},
		{"natcheck", "--stun", "a:1", "extra"},
		{"natcheck", "--stun", "a:1", "--ip", "5"},
		{"natcheck", "--stun", "a:1", "--port", "70000"},
		{"natcheck", "--stun", "a:1", "--bind", "not-an-ip"},
		{"stun-serve", "--per-source", "0"},
		{"stun-serve", "--global", "1000000"},
	} {
		if code, _, _ := runArgs(a...); code != 2 {
			t.Errorf("%v: exit %d, want 2", a, code)
		}
	}
}

func TestVersion(t *testing.T) {
	if code, out, _ := runArgs("version"); code != 0 || !strings.HasPrefix(out, "p2preach ") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestNatcheckAgainstLocalResponder(t *testing.T) {
	a, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	b, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, pc := range []net.PacketConn{a, b} {
		go func(pc net.PacketConn) { _ = reach.NewResponder(reach.ResponderConfig{}).Serve(ctx, pc) }(pc)
	}
	code, out, errs := runArgs("natcheck", "--stun", a.LocalAddr().String()+","+b.LocalAddr().String(),
		"--allow-private-stun", "--ip", "4", "--bind", "127.0.0.1", "--timeout", "2s", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var reps map[string]reach.Report
	if err := json.Unmarshal([]byte(out), &reps); err != nil {
		t.Fatal(err)
	}
	rep := reps["ipv4"]
	// Both responders see the same loopback address and port, which is this host's own: "open".
	if rep.NAT != reach.NATOpen || len(rep.Servers) != 2 {
		t.Fatalf("%+v", rep)
	}
	// Without --allow-private-stun the loopback responders are refused, and nothing answers.
	code, out, _ = runArgs("natcheck", "--stun", a.LocalAddr().String(), "--ip", "4", "--bind", "127.0.0.1", "--timeout", "1s")
	if code != 0 || !strings.Contains(out, "IPv4 NAT: no_udp") || !strings.Contains(out, "address not allowed") {
		t.Fatalf("%d %q", code, out)
	}
}
