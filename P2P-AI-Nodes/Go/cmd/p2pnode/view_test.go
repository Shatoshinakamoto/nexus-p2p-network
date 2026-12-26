package main

// view_test.go -- `p2pnode --view-op` as a person uses it (SHP-N11, SHP-N12): the arguments, the exit codes, the JSON, and
// the way between two machines, once in this process and once with the real programs through a relay. The rules of the
// documents and the hostile machines are tested in internal/fleetview.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetview"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

func viewCtx(t *testing.T, ctx context.Context, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	fs := flag.NewFlagSet("p2pnode", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := fs.String("config", "", "")
	var f fleetFlags
	var a viewFlags
	f.register(fs)
	a.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	if err := noStrayWords(fs); err != nil || !a.given(fs) {
		t.Fatalf("%q: %v", args, err)
	}
	return viewRunCtx(ctx, a, f, *cfg, stdout, stderr)
}

// view runs p2pnode with the arguments of a command line, as main does.
func view(t *testing.T, args ...string) (code int, out map[string]any, text string) {
	t.Helper()
	var outb, errb bytes.Buffer
	code = viewCtx(t, context.Background(), &outb, &errb, args...)
	out = map[string]any{}
	if err := json.Unmarshal(outb.Bytes(), &out); err != nil && (code != 2 || outb.Len() > 0) {
		t.Fatalf("%q: exit %d, no JSON on stdout: %s\n%s", args, code, outb.String(), errb.String())
	}
	noKeys(t, outb.String()+errb.String(), args)
	return code, out, errb.String()
}

func (d device) view(op string, args ...string) []string {
	return append([]string{"--view-op", op, "--fleet-key", d.key, "--fleet-log", d.log}, args...)
}

func twoMachines(t *testing.T) (a, b device) {
	t.Helper()
	a, b = newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org")
	offline(t, a, fleetFlags{op: "genesis", label: "work"})
	offline(t, a, fleetFlags{op: "add", device: b.pub, label: "home"})
	copyFile(t, a.log, b.log)
	return a, b
}

func layoutOf(t *testing.T, out map[string]any) (l fleetview.Layout, tag string) {
	t.Helper()
	b, _ := json.Marshal(out["layout"])
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	return l, out["tag"].(string)
}

// serving starts `serve` in this process and returns the address it answers on.
func serving(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var out, text syncBuffer
	done := make(chan int, 1)
	go func() { done <- viewCtx(t, ctx, &out, &text, args...) }()
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("serve ended with %d: %s", code, text.String())
		}
	})
	return viewListening(t, &out, &text)
}

func viewListening(t *testing.T, out, text *syncBuffer) string {
	t.Helper()
	var hello struct {
		Listening string `json:"listening"`
	}
	for i := 0; json.Unmarshal([]byte(out.String()), &hello) != nil; i++ {
		if i > 1000 {
			t.Fatalf("serve: %s %s", out.String(), text.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return hello.Listening
}

func TestViewArguments(t *testing.T) {
	a, _ := twoMachines(t)
	for _, x := range []struct{ args, want string }{
		{"--view-title x", "--view-op must be"},
		{"--view-op shell", "--view-op must be"},
		{"--view-op layout-set", "needs --view-workspace"},
		{"--view-op layout-show --view-title x", "takes no --view-title"},
		{"--view-op layout-show", "give --view-layout"},
		{"--view-op layout-show --fleet-log LOG --fleet-key KEY", "takes no --config"},
		{"--view-op layout-show --fleet-log LOG --fleet-yes", "no other --fleet-*"},
		{"--view-op layout-show --fleet-log LOG --view-to x", "go together"},
		{"--view-op layout-show --fleet-log LOG --fleet-key KEY --view-to x --view-peer 127.0.0.1:1", "no device of this fleet"},
		{"--view-op layout-show --fleet-log LOG --fleet-key KEY --view-to " + strings.Repeat("a", 64) + " --view-peer 192.0.2.1:80", "loopback"},
		{"--view-op layout-show --fleet-log LOG --fleet-key KEY --view-to " + strings.Repeat("a", 64) + " --view-peer localhost:80", "loopback"},
		{"--view-op layout-show --fleet-log LOG --view-layout x --view-to x --view-peer x", "drop --view-layout"},
		{"--view-op layout-set --fleet-log LOG --view-workspace a --view-title t --view-expect x", "--view-expect"},
		{"--view-op layout-remove --fleet-log LOG --view-workspace a --view-tab ", "--view-tab is empty"},
		{"--view-op layout-put --fleet-log LOG --view-expect none --view-in /does/not/exist", "cannot be read"},
		{"--view-op layout-watch --fleet-log LOG --view-interval 1ms", "between 1s and 1h"},
		{"--view-op usage-show", "needs --fleet-log"},
		{"--view-op usage-show --fleet-log LOG", "--fleet-key"},
		{"--view-op usage-show --fleet-log LOG --fleet-key KEY --view-label boss", "--view-label"},
		{"--view-op usage-show --fleet-log LOG --fleet-key KEY --view-day today", "--view-day"},
		{"--view-op usage-show --fleet-log LOG --fleet-key KEY --view-day 2026-12-02..2026-12-01", "--view-day"},
		{"--view-op usage-show --fleet-log LOG --fleet-key KEY --view-model /x", "--view-model"},
		{"--view-op usage-show --fleet-log LOG --fleet-key /does/not/exist", "does not exist"},
		{"--view-op usage-show --fleet-log /does/not/exist --fleet-key KEY", "sync first"},
		{"--view-op usage-sync --fleet-log LOG --fleet-key KEY --view-to x --view-peer x --view-interval 1s", "between 30s and 24h"},
		{"--view-op serve --fleet-log LOG --fleet-key KEY --view-listen 127.0.0.1:0", "needs --view-share"},
		{"--view-op serve --fleet-log LOG --fleet-key KEY --view-listen 127.0.0.1:0 --view-share all", "--view-share"},
		{"--view-op serve --fleet-log LOG --fleet-key KEY --view-listen 127.0.0.1:0 --view-share usage --view-changes", "does not name"},
		{"--view-op serve --fleet-log LOG --fleet-key KEY --view-listen 0.0.0.0:0 --view-share usage", "loopback"},
	} {
		args := strings.Split(x.args, " ")
		for i := range args {
			args[i] = map[string]string{"LOG": a.log, "KEY": a.key}[args[i]] + strings.NewReplacer("LOG", "", "KEY", "").Replace(args[i])
		}
		if code, out, text := view(t, args...); code != 2 || len(out) != 0 || !strings.Contains(text, x.want) {
			t.Errorf("%s: exit %d %v %s", x.args, code, out, text)
		}
	}
	if left := folderNames(t, filepath.Dir(a.log)); strings.Contains(strings.Join(left, " "), "fleet-layout") || strings.Contains(strings.Join(left, " "), "usage") {
		t.Errorf("a wrong command line made files: %q", left)
	}
}

func TestViewLayoutHere(t *testing.T) {
	a, _ := twoMachines(t)
	here := func(op string, args ...string) (int, map[string]any, string) {
		return view(t, append([]string{"--view-op", op, "--fleet-log", a.log}, args...)...)
	}
	code, out, _ := here("layout-show")
	if l, tag := layoutOf(t, out); code != 0 || tag != "none" || len(l.Workspaces) != 0 {
		t.Fatalf("%d %v", code, out)
	}
	here("layout-set", "--view-workspace", "shop", "--view-title", "Shop")
	code, out, _ = here("layout-set", "--view-workspace", "shop", "--view-tab", "t1", "--view-title", "Fix login", "--view-state", "working")
	l, tag := layoutOf(t, out)
	if code != 0 || l.Rev != 2 || l.Workspaces[0].Tabs[0].State != "working" {
		t.Fatalf("%d %v", code, out)
	}
	for _, x := range []struct{ word, args string }{
		{"malformed", "--view-workspace shop --view-title /home/anna/shop"},
		{"malformed", "--view-workspace shop --view-state busy"},
		{"malformed", "--view-workspace New"},
		{"malformed", "--view-workspace new"}, // a new one needs a title
		{"no_such_item", "--view-workspace new --view-tab t --view-title t"},
		{"changed_meanwhile", "--view-workspace shop --view-state closed --view-expect " + strings.Repeat("0", 32)},
	} {
		if code, out, _ := here("layout-set", strings.Split(x.args, " ")...); code != 1 || out["ok"] != false || out["word"] != x.word {
			t.Errorf("%s: %d %v", x.args, code, out)
		}
	}

	// Whole documents: what show prints can be changed in an editor and put back, once.
	b, _ := json.MarshalIndent(l, "", "    ")
	file := filepath.Join(t.TempDir(), "l.json")
	if err := os.WriteFile(file, bytes.Replace(b, []byte("Fix login"), []byte("Fix logout"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = here("layout-put", "--view-in", file, "--view-expect", tag)
	if l, _ := layoutOf(t, out); code != 0 || l.Rev != 3 || l.Workspaces[0].Tabs[0].Title != "Fix logout" {
		t.Fatalf("%d %v", code, out)
	}
	if code, out, _ = here("layout-put", "--view-in", file, "--view-expect", tag); code != 1 || out["word"] != "changed_meanwhile" {
		t.Fatalf("%d %v", code, out)
	}
	if code, out, _ = here("layout-remove", "--view-workspace", "shop", "--view-tab", "t1"); code != 0 {
		t.Fatalf("%d %v", code, out)
	}
	if code, out, _ = here("layout-remove", "--view-workspace", "shop"); code != 0 {
		t.Fatalf("%d %v", code, out)
	}

	// watch: one line now, one line after a change, none in between.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var lines, text syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- viewCtx(t, ctx, &lines, &text, "--view-op", "layout-watch", "--fleet-log", a.log, "--view-interval", "1s")
	}()
	count := func(n int) {
		t.Helper()
		for i := 0; strings.Count(lines.String(), "\n") < n; i++ {
			if i > 1000 {
				t.Fatalf("watch: %q %s", lines.String(), text.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	count(1)
	time.Sleep(1200 * time.Millisecond)
	here("layout-set", "--view-workspace", "blog", "--view-title", "Blog")
	count(2)
	cancel()
	if code := <-done; code != 0 || strings.Count(lines.String(), "\n") != 2 || !strings.Contains(lines.String(), `"Blog"`) {
		t.Errorf("%d %q", code, lines.String())
	}
}

func TestViewBetweenTwoMachines(t *testing.T) {
	a, b := twoMachines(t)
	readOnly := serving(t, b.view("serve", "--view-share", "layout", "--view-listen", "127.0.0.1:0")...)
	all := serving(t, b.view("serve", "--view-share", "layout,usage", "--view-changes", "--view-listen", "127.0.0.1:0")...)
	id := fleet.DeviceID(b.pub)
	set := []string{"--view-workspace", "shop", "--view-title", "Shop", "--view-to", id, "--view-peer"}
	if code, out, _ := view(t, a.view("layout-set", append(set, readOnly)...)...); code != 1 || out["word"] != "changes_not_allowed" {
		t.Fatalf("%d %v", code, out)
	}
	if code, out, text := view(t, a.view("layout-set", append(set, all)...)...); code != 0 {
		t.Fatalf("%d %v %s", code, out, text)
	}
	code, out, _ := view(t, a.view("layout-show", "--view-to", b.pub, "--view-peer", readOnly)...)
	if l, _ := layoutOf(t, out); code != 0 || l.Workspaces[0].Title != "Shop" {
		t.Fatalf("%d %v", code, out)
	}
	if code, out, _ := view(t, a.view("usage-sync", "--view-to", id, "--view-peer", readOnly)...); code != 1 || out["word"] != "not_shared" {
		t.Fatalf("%d %v", code, out)
	}

	// Use: b worked, a did not; after one exchange a knows both, with the label from the log.
	us, err := fleetview.NewUsageStore(filepath.Join(filepath.Dir(b.log), "fleet-usage.json"))
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Format("2006-01-02")
	if err := us.Add([]fleetview.Use{{Day: day, Model: "qwen2.5:7b", Calls: 3, TokensIn: 30, TokensOut: 300}}, nil); err != nil {
		t.Fatal(err)
	}
	if code, out, text := view(t, a.view("usage-sync", "--view-to", id, "--view-peer", all)...); code != 0 || out["received"] != 1.0 {
		t.Fatalf("%d %v %s", code, out, text)
	}
	calls := func(args ...string) float64 {
		t.Helper()
		code, out, text := view(t, a.view("usage-show", args...)...)
		if code != 0 {
			t.Fatalf("%d %v %s", code, out, text)
		}
		return out["usage"].(map[string]any)["total"].(map[string]any)["calls"].(float64)
	}
	if calls() != 3 || calls("--view-label", "home", "--view-day", day, "--view-model", "qwen2.5:7b") != 3 || calls("--view-label", "work") != 0 || calls("--view-day", "2025-01-01..2025-12-31") != 0 {
		t.Error("the filters do not fit")
	}

	// b is removed: marked, out of the totals, and nothing goes to it any more.
	offline(t, a, fleetFlags{op: "remove", device: b.pub})
	if calls() != 0 {
		t.Error("a removed machine still counts")
	}
	if _, _, text := view(t, a.view("usage-show")...); !strings.Contains(text, "was removed") {
		t.Errorf("%q", text)
	}
	if code, out, _ := view(t, a.view("usage-sync", "--view-to", id, "--view-peer", all)...); code != 1 || out["word"] != "removed_device" {
		t.Errorf("%d %v", code, out)
	}
}

// The commands of docs/features/fleet-views.md with the real programs: p2pnode serve, p2preach relay, serve and forward,
// each a process of its own, and the recorder of teleport_relay_test.go in the relay's place.
func TestViewsThroughARelay(t *testing.T) {
	nodeProg, reachProg := buildPrograms(t)
	a, b := twoMachines(t)
	const marker = "Marker title 4711"
	if code, out, _ := view(t, "--view-op", "layout-set", "--fleet-log", b.log, "--view-workspace", "shop", "--view-title", marker); code != 0 {
		t.Fatal(out)
	}
	dir := t.TempDir()
	certFile, keyFile, pair, roots := relayCert(t, dir)
	relayPort := freeTCP(t)
	start(t, reachProg, "relay", "--listen", "127.0.0.1:"+relayPort, "--name", "127.0.0.1", "--cert", certFile, "--key", keyFile, "--dial-allow-list", "on")
	seat := openSeat(t, pair, roots, "127.0.0.1:"+relayPort)
	relayArgs := []string{"--relay", "https://" + seat.addr + "/", "--ca", certFile, "--allow-private-relay", "--require-post-quantum", "on"}

	server := start(t, nodeProg, b.view("serve", "--view-share", "layout,usage", "--view-changes", "--view-listen", "127.0.0.1:0")...)
	_, port, err := net.SplitHostPort(viewListening(t, &server.out, &server.err))
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := fleetCall(t, fleetFlags{op: "devices", log: b.log}, "", "")
	agent := start(t, reachProg, append([]string{"serve", "--key-file", b.key, "--dial-allow-fleet", b.log, "--dial-allow-fleet-id", list["fleet_id"].(string),
		"--port-forward-ports", port}, relayArgs...)...)
	keyB, _ := hex.DecodeString(b.pub)
	local := "127.0.0.1:" + freeTCP(t)
	for i := 0; ; i++ { // until the agent is registered
		fwd := start(t, reachProg, append([]string{"forward", "--to", reach.RelayName(fleet.DeviceID(b.pub)) + ":" + strconv.Itoa(reach.DefaultPortForwardService),
			"--dialer-key-file", a.key, "--to-key", base64.StdEncoding.EncodeToString(keyB), "--remote-port", port, "--listen", local}, relayArgs...)...)
		if fwd.waitFor(t, " open: ") {
			break
		}
		if i > 60 {
			t.Fatalf("no forward:\n%s\n%s", fwd.err.String(), agent.err.String())
		}
		time.Sleep(250 * time.Millisecond)
	}
	ask := func(op string, args ...string) (int, map[string]any) {
		t.Helper()
		p := start(t, nodeProg, a.view(op, append(args, "--view-to", b.pub, "--view-peer", local)...)...)
		select {
		case <-p.done:
		case <-time.After(time.Minute):
			t.Fatalf("%s hangs: %s", op, p.err.String())
		}
		out := map[string]any{}
		if err := json.Unmarshal([]byte(p.out.String()), &out); err != nil {
			t.Fatalf("%s: %q %s", op, p.out.String(), p.err.String())
		}
		return p.cmd.ProcessState.ExitCode(), out
	}
	if code, out := ask("layout-set", "--view-workspace", "shop", "--view-tab", "t1", "--view-title", "Tab "+marker); code != 0 {
		t.Fatalf("%d %v", code, out)
	}
	code, out := ask("layout-show")
	if l, _ := layoutOf(t, out); code != 0 || l.Workspaces[0].Title != marker || l.Workspaces[0].Tabs[0].Title != "Tab "+marker {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := ask("usage-sync"); code != 0 {
		t.Fatalf("%d %v", code, out)
	}
	seen, _ := seat.all()
	if !bytes.Contains(seen, []byte("DIALK")) {
		t.Fatal("the recorder is blind")
	}
	for _, s := range []string{marker, "nexus-fleet-view", "layout_get", list["fleet_id"].(string)} { // SECURITY: CWE-319, NIST SC-8
		if bytes.Contains(seen, []byte(s)) {
			t.Errorf("the relay can read %q", s)
		}
	}
	// b removes a: the next question is refused although the forward is still open.
	offline(t, b, fleetFlags{op: "remove", device: a.pub})
	if code, out := ask("layout-show"); code != 1 || out["word"] != "removed_device" {
		t.Fatalf("a removed device: %d %v", code, out)
	}
	if runtime.GOOS != "windows" {
		if code := server.stop(t); code != 0 {
			t.Errorf("serve ended with %d: %s", code, server.err.String())
		}
	}
	if s := server.err.String(); !strings.Contains(s, "layout changed rev=2") || strings.Contains(s, marker) {
		t.Errorf("audit: %s", s)
	}
}
