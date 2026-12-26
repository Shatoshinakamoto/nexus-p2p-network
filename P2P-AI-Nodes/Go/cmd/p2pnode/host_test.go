package main

// host_test.go -- `p2pnode --host-op` and the way over the relays of a signed list, as a person uses them.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/hostapi"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

func hostCtx(t *testing.T, ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := fs.String("config", "", "")
	var f fleetFlags
	var a hostFlags
	f.register(fs)
	a.register(fs)
	a.way.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	if err := noStrayWords(fs); err != nil || !a.given(fs) {
		t.Fatalf("%q: %v", args, err)
	}
	return hostRunCtx(ctx, a, f, *cfg, stdin, stdout, stderr)
}

func host(t *testing.T, args ...string) (code int, out map[string]any, text string) {
	t.Helper()
	var outb, errb bytes.Buffer
	code = hostCtx(t, context.Background(), strings.NewReader(""), &outb, &errb, args...)
	out = map[string]any{}
	if err := json.Unmarshal(outb.Bytes(), &out); err != nil && (code != 2 || outb.Len() > 0) {
		t.Fatalf("%q: exit %d, no JSON on stdout: %s\n%s", args, code, outb.String(), errb.String())
	}
	noKeys(t, outb.String()+errb.String(), args)
	return code, out, errb.String()
}

func (d device) host(op string, args ...string) []string {
	return append([]string{"--host-op", op, "--fleet-key", d.key, "--fleet-log", d.log}, args...)
}

// accessFor writes an access file of d with a folder "work", where the device who may do everything, and returns both.
func accessFor(t *testing.T, who device) (file, work string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file, work = filepath.Join(dir, "access.json"), filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(hostapi.Access{V: 1, Devices: []hostapi.Device{{Device: who.pub, Chats: true, FilesRead: true, FilesWrite: true, Terminal: true}},
		Folders: []hostapi.Folder{{Name: "work", Path: work, Write: true}}, Terminal: hostapi.Shell{Folder: work}})
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return file, work
}

// A folder that holds a runner's checks file, its jobs, or a program it starts is not given away, whoever starts first.
func TestHostKeepsTheRunnersFiles(t *testing.T) {
	notOnWindows(t) // the checks file names Unix programs; internal/hostapi covers Windows
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, d := twoMachines(t)
	file, work := accessFor(t, d)
	serve := func() (int, string) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // a server that would start ends at once
		var out, errText syncBuffer
		code := hostCtx(t, ctx, strings.NewReader(""), &out, &errText, d.host("serve", "--host-access", file, "--host-accept", "on", "--host-listen", "127.0.0.1:0")...)
		return code, errText.String()
	}
	if code, text := serve(); code != 0 {
		t.Fatalf("%d %s", code, text)
	}
	b, err := os.ReadFile(checksFile(t, map[string]string{"good": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(work, "conf")
	checks := filepath.Join(sub, "checks.json")
	if err := errors.Join(os.Mkdir(sub, 0o700), os.WriteFile(checks, b, 0o600)); err != nil {
		t.Fatal(err)
	}
	offerHere(t, d, checks)
	if code, text := serve(); code == 0 || !strings.Contains(text, "decides what this machine runs") || strings.Contains(text, sub) {
		t.Errorf("%d %s", code, text)
	}
}

func TestHostArguments(t *testing.T) {
	a, b := twoMachines(t)
	access, _ := accessFor(t, a)
	to := []string{"--host-to", b.pub, "--host-peer", "127.0.0.1:1"}
	with := func(op string, args ...string) []string { return a.host(op, append(args, to...)...) }
	for name, args := range map[string][]string{
		"no action":               {"--host-to", b.pub},
		"an unknown action":       with("format"),
		"no way":                  a.host("can", "--host-to", b.pub),
		"serve without a yes":     a.host("serve", "--host-access", access, "--host-listen", "127.0.0.1:0"),
		"serve that is off":       a.host("serve", "--host-access", access, "--host-listen", "127.0.0.1:0", "--host-accept", "off"),
		"serve, terminal perhaps": a.host("serve", "--host-access", access, "--host-listen", "127.0.0.1:0", "--host-accept", "on", "--host-terminal", "maybe"),
		"get without out":         with("get", "--host-path", "work/x"),
		"ls with out":             with("ls", "--host-path", "work", "--host-out", "x"),
		"a hash that is none":     with("put", "--host-path", "work/x", "--host-in", access, "--host-expect", "ABC"),
		"an option for ssh":       with("terminal", "--host-ssh", "-oProxyCommand=x"),
		"a space for ssh":         with("terminal", "--host-ssh", "h x"),
		"end without an id":       {"--host-op", "end", "--fleet-log", a.log},
		"end with a wild id":      {"--host-op", "end", "--fleet-log", a.log, "--host-id", "*"},
		"sessions with a key":     a.host("sessions"),
		"relays without a key":    a.host("can", "--host-to", b.pub, "--relays-file", access),
		"sessions with relays":    {"--host-op", "sessions", "--fleet-log", a.log, "--relays-file", access, "--relays-key", "x"},
		"no log":                  {"--host-op", "can", "--fleet-key", a.key, "--host-to", b.pub, "--host-peer", "127.0.0.1:1"},
	} {
		if code, _, text := host(t, args...); code != 2 || text == "" {
			t.Errorf("%s: exit %d %s", name, code, text)
		}
	}
	for name, args := range map[string][]string{
		"a label":              a.host("can", "--host-to", "work", "--host-peer", "127.0.0.1:1"),
		"not loopback":         a.host("can", "--host-to", b.pub, "--host-peer", "192.0.2.1:22"),
		"a name":               a.host("can", "--host-to", b.pub, "--host-peer", "localhost:22"),
		"nobody there":         with("can"),
		"a path that climbs":   with("get", "--host-path", "work/../x", "--host-out", filepath.Join(t.TempDir(), "x")),
		"a public listener":    a.host("serve", "--host-access", access, "--host-accept", "on", "--host-listen", "0.0.0.0:0"),
		"no access file":       a.host("serve", "--host-access", access+".none", "--host-accept", "on", "--host-listen", "127.0.0.1:0"),
		"end and nothing runs": {"--host-op", "end", "--fleet-log", a.log, "--host-id", "all"},
		"a relay list of nobody": a.host("can", "--host-to", b.pub, "--relays-file", access, "--relays-key",
			base64.StdEncoding.EncodeToString(make([]byte, 32))),
	} {
		if code, out, _ := host(t, args...); code != 1 || out["ok"] != false {
			t.Errorf("%s: exit %d %v", name, code, out)
		}
	}
}

func TestHostBetweenTwoMachines(t *testing.T) {
	a, b := twoMachines(t)
	access, work := accessFor(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var outb, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- hostCtx(t, ctx, strings.NewReader(""), &outb, &errb, b.host("serve", "--host-access", access, "--host-accept", "on", "--host-listen", "127.0.0.1:0", "--host-terminal", "on")...)
	}()
	way := []string{"--host-to", fleet.DeviceID(b.pub), "--host-peer", viewListening(t, &outb, &errb)}
	ask := func(want int, op string, args ...string) map[string]any {
		t.Helper()
		code, out, text := host(t, a.host(op, append(args, way...)...)...)
		if code != want {
			t.Fatalf("%s: exit %d %v %s", op, code, out, text)
		}
		return out
	}
	if out := ask(0, "can"); len(out["can"].([]any)) != 4 {
		t.Errorf("%v", out)
	}
	here := t.TempDir()
	from, back := filepath.Join(here, "from"), filepath.Join(here, "back")
	if err := os.WriteFile(from, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	put := ask(0, "put", "--host-path", "work/f", "--host-in", from)
	if out := ask(1, "put", "--host-path", "work/f", "--host-in", from); out["word"] != "exists_already" {
		t.Errorf("%v", out)
	}
	got := ask(0, "get", "--host-path", "work/f", "--host-out", back)
	if b, _ := os.ReadFile(back); string(b) != "one" || got["sha256"] != put["sha256"] {
		t.Errorf("%q %v", b, got)
	}
	ask(1, "get", "--host-path", "work/f", "--host-out", back)
	ask(1, "get", "--host-path", "work/none", "--host-out", back+"2")
	if e, _ := os.ReadDir(here); len(e) != 2 {
		t.Errorf("left behind: %v", e)
	}
	_ = os.WriteFile(from, []byte("two"), 0o600)
	ask(0, "put", "--host-path", "work/f", "--host-in", from, "--host-expect", got["sha256"].(string))
	if out := ask(0, "ls", "--host-path", "work"); len(out["entries"].([]any)) != 1 {
		t.Errorf("%v", out)
	}
	if b, _ := os.ReadFile(filepath.Join(work, "f")); string(b) != "two" {
		t.Errorf("%q", b)
	}
	if runtime.GOOS == "linux" {
		var shellOut, shellErr syncBuffer
		code := hostCtx(t, context.Background(), strings.NewReader("cat f; exit 5\n"), &shellOut, &shellErr, a.host("terminal", way...)...)
		if code != 5 || !strings.Contains(shellOut.String(), "two") {
			t.Errorf("%d %q %s", code, shellOut.String(), shellErr.String())
		}
		// The first shell stays in the list for a moment; ending that one would leave the second open for good.
		for i := 0; ; i++ {
			if _, out, _ := host(t, "--host-op", "sessions", "--fleet-log", b.log); len(out["sessions"].([]any)) == 0 {
				break
			}
			if i > 500 {
				t.Fatal("the first shell is still in the list")
			}
			time.Sleep(20 * time.Millisecond)
		}
		// A shell that stays open, seen and ended from another window.
		r, w := io.Pipe()
		defer w.Close()
		ended := make(chan int, 1)
		go func() {
			ended <- hostCtx(t, context.Background(), r, &shellOut, &shellErr, a.host("terminal", way...)...)
		}()
		for i := 0; ; i++ {
			_, out, _ := host(t, "--host-op", "sessions", "--fleet-log", b.log)
			if l := out["sessions"].([]any); len(l) == 1 && l[0].(map[string]any)["ability"] == "terminal" {
				break
			}
			if i > 500 {
				t.Fatal("the shell is not in the list")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if code, out, text := host(t, "--host-op", "end", "--fleet-log", b.log, "--host-id", fleet.DeviceID(a.pub)); code != 0 || out["ended"] != 1.0 {
			t.Fatalf("%d %v %s", code, out, text)
		}
		var code2 int
		select {
		case code2 = <-ended:
		case <-time.After(30 * time.Second):
			t.Fatal("the shell goes on after it was ended")
		}
		if code := code2; code != 1 || !strings.Contains(shellErr.String(), "ended on the other machine") {
			t.Errorf("%d %s", code, shellErr.String())
		}
	} else {
		// The shell owns standard output, so a refusal is words for a person and no JSON.
		var shellOut, shellErr syncBuffer
		code := hostCtx(t, context.Background(), strings.NewReader(""), &shellOut, &shellErr, a.host("terminal", way...)...)
		if code != 1 || !strings.Contains(shellErr.String(), "works on Linux only") {
			t.Errorf("%d %q %s", code, shellOut.String(), shellErr.String())
		}
	}
	offline(t, b, fleetFlags{op: "remove", device: a.pub})
	if out := ask(1, "can"); out["word"] != "removed_device" {
		t.Errorf("%v", out)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("serve: %d %s", code, errb.String())
	}
	if s := errb.String(); !strings.Contains(s, "WARNING: --host-terminal is on") || strings.Contains(s, "cat f") {
		t.Errorf("%s", s)
	}
}

// signedRelays writes a relay list with the relay at addr and returns its arguments.
func signedRelays(t *testing.T, addr string, cert tls.Certificate) []string {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := reach.SignRelayList(priv, []reach.ListedRelay{{Name: "127.0.0.1", Address: addr, SPKI: reach.SPKIPin(leaf)}}, 1, time.Now(), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "relays.json")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"--relays-file", file, "--relays-key", base64.StdEncoding.EncodeToString(pub), "--allow-private-relay"}
}

// The commands of docs/features/fleet-way.md with the real programs: one relay, two services of one machine, and no p2preach
// serve or forward. The recorder stands in the relay's place and sees everything.
func TestWayOverTheRelays(t *testing.T) {
	nodeProg, reachProg := buildPrograms(t)
	a, b := twoMachines(t)
	const marker = "Marker title 0815"
	if code, out, _ := view(t, "--view-op", "layout-set", "--fleet-log", b.log, "--view-workspace", "shop", "--view-title", marker); code != 0 {
		t.Fatal(out)
	}
	certFile, keyFile, pair, roots := relayCert(t, t.TempDir())
	relayPort := freeTCP(t)
	start(t, reachProg, "relay", "--listen", "127.0.0.1:"+relayPort, "--name", "127.0.0.1", "--cert", certFile, "--key", keyFile, "--dial-allow-list", "on")
	seat := openSeat(t, pair, roots, "127.0.0.1:"+relayPort)
	relays := signedRelays(t, seat.addr, pair)

	access, work := accessFor(t, a)
	if err := os.WriteFile(filepath.Join(work, "f"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	views := start(t, nodeProg, b.view("serve", append([]string{"--view-share", "layout"}, relays...)...)...)
	views.waitFor(t, "kind=register outcome=ok")
	hosts := start(t, nodeProg, b.host("serve", append([]string{"--host-access", access, "--host-accept", "on"}, relays...)...)...)
	hosts.waitFor(t, "another p2pnode of this device keeps the way")

	run := func(args ...string) (int, map[string]any, string) {
		t.Helper()
		p := start(t, nodeProg, append(args, relays...)...)
		select {
		case <-p.done:
		case <-time.After(time.Minute):
			t.Fatalf("%q hangs: %s", args, p.err.String())
		}
		out := map[string]any{}
		if err := json.Unmarshal([]byte(p.out.String()), &out); err != nil {
			t.Fatalf("%q: %q %s", args, p.out.String(), p.err.String())
		}
		return p.cmd.ProcessState.ExitCode(), out, p.err.String()
	}
	code, out, text := run(a.view("layout-show", "--view-to", b.pub)...)
	if l, _ := layoutOf(t, out); code != 0 || l.Workspaces[0].Title != marker {
		t.Fatalf("%d %v %s", code, out, text)
	}
	list := a.host("ls", "--host-to", b.pub, "--host-path", "work")
	if code, out, text := run(list...); code != 0 || len(out["entries"].([]any)) != 1 {
		t.Fatalf("%d %v %s", code, out, text)
	}
	// A service that is not offered, and a device that is no member.
	checks := a.ciAs("list", "--ci-to", b.pub)
	if code, _, text := run(checks...); code != 1 || !strings.Contains(text, "not offered") {
		t.Errorf("%d %s", code, text)
	}
	stranger := newDevice(t, "http://127.0.0.1:1")
	stranger.log = filepath.Join(t.TempDir(), "fleet.json")
	copyFile(t, a.log, stranger.log)
	if code, _, _ := run(stranger.host("can", "--host-to", b.pub)...); code != 1 {
		t.Errorf("a stranger: %d", code)
	}
	// The same service twice is refused; and the program that keeps the way ends: the other one takes over.
	twice := start(t, nodeProg, b.host("serve", append([]string{"--host-access", access, "--host-accept", "on"}, relays...)...)...)
	if twice.waitFor(t, "listening for ever") || twice.cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("%s", twice.err.String())
	}
	views.stop(t)
	hosts.waitFor(t, "kind=register outcome=ok")
	if code, out, text := run(list...); code != 0 {
		t.Fatalf("after the change: %d %v %s", code, out, text)
	}
	if code, _, text := run(a.view("layout-show", "--view-to", b.pub)...); code != 1 || !strings.Contains(text, "not offered") {
		t.Errorf("a service that ended is still reached: %d %s", code, text)
	}
	seen, _ := seat.all()
	if !bytes.Contains(seen, []byte("DIALK")) {
		t.Fatal("the recorder is blind")
	}
	// The name of the service ("nexus-host") is in the first message of TLS and can be read; docs/features/fleet-way.md says so.
	// The relay's own messages have a key "t", like those of host access, so that key proves nothing here.
	for _, s := range []string{marker, "files_read", `"entries":`, `"word":`} { // SECURITY: CWE-319, NIST SC-8
		if bytes.Contains(seen, []byte(s)) {
			t.Errorf("the relay can read %q", s)
		}
	}
	// b removes a: within seconds the relay does not let a through any more.
	offline(t, b, fleetFlags{op: "remove", device: a.pub})
	deadline := time.Now().Add(30 * time.Second)
	for {
		code, out, text := run(list...)
		if code != 1 {
			t.Fatalf("a removed device got in: %d %v", code, out)
		}
		if strings.Contains(text, "do not know a way") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay still lets the removed device through: %s", text)
		}
	}
}

// Nothing answers at a relay list with no relay behind it, and what a hand-made address gives is not taken for a relay.
func TestWayWithoutARelay(t *testing.T) {
	a, b := twoMachines(t)
	_, _, pair, _ := relayCert(t, t.TempDir())
	relays := signedRelays(t, "127.0.0.1:"+freeTCP(t), pair)
	code, out, _ := host(t, a.host("can", append([]string{"--host-to", b.pub}, relays...)...)...)
	if code != 1 || !strings.Contains(out["message"].(string), "no relay of the list") {
		t.Errorf("%d %v", code, out)
	}
	// Without --allow-private-relay the same list is refused.
	if code, _, _ := host(t, a.host("can", append([]string{"--host-to", b.pub}, relays[:4]...)...)...); code != 1 {
		t.Error("a private relay was used")
	}
	w := wayFlags{file: "x", key: "y"}
	if err := w.check(false); err == nil {
		t.Error("an action without another machine took the relays")
	}
	if _, err := w.listen("0.0.0.0:0"); err == nil {
		t.Error("a public address was opened")
	}
	ln, err := w.listen("")
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		t.Error(ln.Addr())
	}
	if err := errors.Join(ln.Close()); err != nil {
		t.Error(err)
	}
}
