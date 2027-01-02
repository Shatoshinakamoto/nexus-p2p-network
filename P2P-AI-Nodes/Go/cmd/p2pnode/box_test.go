package main

// box_test.go: `p2pnode --box-op` as a person uses it (SHP-N8): a box on this machine, and when that is taken one borrowed
// from another machine of the fleet through a real relay, with the same commands.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
)

func boxCtx(t *testing.T, ctx context.Context, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var f fleetFlags
	var a boxFlags
	var way wayFlags
	f.register(fs)
	a.register(fs)
	way.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	if err := noStrayWords(fs); err != nil || !a.given(fs) {
		t.Fatalf("%q: %v", args, err)
	}
	a.way = way
	return boxRunCtx(ctx, a, f, "", stdout, stderr)
}

func box(t *testing.T, args ...string) (int, map[string]any, string) {
	t.Helper()
	var o, e bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code := boxCtx(t, ctx, &o, &e, args...)
	out := map[string]any{}
	if err := json.Unmarshal(o.Bytes(), &out); err != nil && (code != 2 || o.Len() > 0) {
		t.Fatalf("%q: exit %d: %s\n%s", args, code, o.String(), e.String())
	}
	noKeys(t, o.String()+e.String(), args)
	return code, out, e.String()
}

func (d device) box(op string, args ...string) []string {
	return append([]string{"--box-op", op, "--fleet-key", d.key, "--fleet-log", d.log}, args...)
}

func rulesFile(t *testing.T, borrowers ...string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"schema": "nexus-box-rules/1", "sandbox": "writes", "path": []string{"/usr/bin", "/bin"},
		"programs": []string{"sh"}, "borrowers": borrowers, "borrowers_may_read_this_account": len(borrowers) > 0, "min_free_mb": 1})
	name := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestBoxArguments(t *testing.T) {
	a, b := twoMachines(t)
	t.Setenv("P2P_FLEET_API_KEY", "")
	for name, args := range map[string][]string{
		"an unknown action":      a.box("shell"),
		"claim with nothing":     a.box("claim"),
		"lend without a yes":     a.box("lend", "--box-rules", "x", "--box-listen", "127.0.0.1:0"),
		"lend that is off":       a.box("lend", "--box-rules", "x", "--box-listen", "127.0.0.1:0", "--box-accept", "off"),
		"run without an id":      a.box("run", "--box-arg", "sh"),
		"run without a command":  a.box("run", "--box-id", "00000000"),
		"a wild id":              a.box("release", "--box-id", "../../etc"),
		"a peer for nobody":      a.box("claim", "--box-rules", "x", "--box-peer", "127.0.0.1:1"),
		"an argument of another": a.box("list", "--box-accept", "on"),
		"no log":                 {"--box-op", "list", "--fleet-key", a.key},
	} {
		if code, _, text := box(t, args...); code != 2 || text == "" {
			t.Errorf("%s: exit %d %s", name, code, text)
		}
	}
	for name, args := range map[string][]string{
		"a label":      a.box("claim", "--box-to", "work", "--box-peer", "127.0.0.1:1"),
		"itself":       a.box("claim", "--box-to", a.pub, "--box-peer", "127.0.0.1:1"),
		"not loopback": a.box("claim", "--box-to", b.pub, "--box-peer", "192.0.2.1:22"),
		"nobody there": a.box("claim", "--box-to", b.pub, "--box-peer", "127.0.0.1:1"),
		"no such box":  a.box("release", "--box-id", "00000000"),
	} {
		if code, out, _ := box(t, args...); code != 1 || out["ok"] != false {
			t.Errorf("%s: exit %d %v", name, code, out)
		}
	}
}

// TestBoxThroughARelay is the way of docs/features/fleet-borrow-box.md with the real programs: relay, lender, and the
// commands of a person whose own box is taken.
func TestBoxThroughARelay(t *testing.T) {
	if runtime.GOOS != "linux" || sandbox.LandlockABI() < 1 {
		t.Skip("boxes need a sandbox: Linux with Landlock")
	}
	nodeProg, reachProg := buildPrograms(t) // first: afterwards HOME is another one, without Go's caches
	a, b := twoMachines(t)
	dir := t.TempDir()
	certFile, keyFile, cert, _ := relayCert(t, dir)
	relayPort := freeTCP(t)
	start(t, reachProg, "relay", "--listen", "127.0.0.1:"+relayPort, "--name", "127.0.0.1", "--cert", certFile, "--key", keyFile, "--dial-allow-list", "on")
	relays := signedRelays(t, "127.0.0.1:"+relayPort, cert)
	lender := start(t, nodeProg, append(b.box("lend", "--box-accept", "on", "--box-rules", rulesFile(t, a.pub)), relays...)...)
	listening(t, &lender.out)

	// run runs the real program to its end.
	run := func(want int, args []string) map[string]any {
		t.Helper()
		p := start(t, nodeProg, args...)
		select {
		case <-p.done:
		case <-time.After(time.Minute):
			t.Fatalf("%q hangs:\n%s", args, p.err.String())
		}
		out := map[string]any{}
		if err := json.Unmarshal([]byte(p.out.String()), &out); err != nil || p.cmd.ProcessState.ExitCode() != want {
			t.Fatalf("%q: exit %d, want %d: %s\n%s", args, p.cmd.ProcessState.ExitCode(), want, p.out.String(), p.err.String())
		}
		return out
	}
	mine := rulesFile(t)
	claim := append(a.box("claim", "--box-rules", mine, "--box-to", b.pub), relays...)
	here := run(0, claim)
	if here["on"] != "here" {
		t.Fatalf("a free box of this machine must be taken first: %v", here)
	}
	var there map[string]any
	for i := 0; ; i++ { // until the lender is registered at the relay
		code, out, text := box(t, claim...)
		if code == 0 {
			there = out
			break
		}
		if i > 40 {
			t.Fatalf("no box: %v %s", out, text)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if there["on"] == "here" || there["box"] == here["box"] {
		t.Fatalf("not borrowed: %v", there)
	}
	for _, id := range []any{here["box"], there["box"]} { // the same command for both
		args := append(a.box("run", "--box-rules", mine, "--box-id", id.(string)[:8], "--box-arg", "sh", "--box-arg", "-c", "--box-arg", "echo made > f; cat f; exit 0"), relays...)
		if out := run(0, args); out["state"] != "passed" || out["output"] != "made\n" {
			t.Fatalf("%v", out)
		}
	}
	fail := append(a.box("run", "--box-id", there["box"].(string), "--box-arg", "sh", "--box-arg", "-c", "--box-arg", "exit 7"), relays...)
	if out := run(exitNotPassed, fail); out["exit_code"] != 7.0 {
		t.Fatalf("%v", out)
	}
	if out := run(0, append(a.box("list", "--box-rules", mine), relays[:0]...)); len(out["boxes"].([]any)) != 2 {
		t.Fatalf("%v", out)
	}
	for _, id := range []any{here["box"], there["box"]} {
		run(0, append(a.box("release", "--box-rules", mine, "--box-id", id.(string)), relays...))
	}
	if out := run(0, a.box("list", "--box-rules", mine)); len(out["boxes"].([]any)) != 0 {
		t.Fatalf("%v", out)
	}
	if !strings.Contains(lender.err.String(), "box audit") {
		t.Fatalf("no audit lines:\n%s", lender.err.String())
	}
	if code := lender.stop(t); code != 0 {
		t.Fatalf("lend ended with %d:\n%s", code, lender.err.String())
	}
}
