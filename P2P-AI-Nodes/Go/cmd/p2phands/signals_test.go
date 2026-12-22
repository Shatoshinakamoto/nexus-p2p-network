// signals_test.go — tests of `p2phands signal` and `p2phands listen` (signals.go, ENW-26) with real device list files
// kept by internal/fleet and a small relay in place of the gateway. Covers: what one machine signals the other one
// prints, as one JSON line of fixed fields; a removal in the file counts at the next look; another fleet's list, an open
// file, a changed file and a missing one are refused (CWE-345, CWE-732, CWE-636); labels; flag checks (CWE-20); outages are
// reported once and end by themselves. The same commands against the real gateway: scripts/embodied_signals_smoke.sh.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// relay keeps signals per machine, as the gateway does, without any check: the commands must not need them.
type relay struct {
	mu    sync.Mutex
	wait  map[string][]json.RawMessage // node key -> items
	pulls int
	down  bool
}

func (r *relay) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	switch q.URL.Path {
	case "/v1/embodied/body/signals":
		var it struct{ Cert, Signal embodiedbody.Signed }
		_ = json.NewDecoder(q.Body).Decode(&it)
		c, err := embodiedbody.ParseCert(it.Cert, time.Now())
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, _ := json.Marshal(map[string]any{"cert": it.Cert, "signal": it.Signal})
		for _, n := range c.Nodes {
			if n != c.Owner {
				r.wait[n] = append(r.wait[n], b)
			}
		}
		_, _ = w.Write([]byte("{}"))
	case "/v1/embodied/body/pull":
		r.pulls++
		var in struct{ Node string }
		_ = json.NewDecoder(q.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": r.wait[in.Node], "more": false})
		delete(r.wait, in.Node)
	}
}

// device is one machine: its key file, its copy of the device list, and its key.
type device struct {
	key, list, pub string
	priv           ed25519.PrivateKey
}

func newDevice(t *testing.T) device {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	d := device{filepath.Join(dir, "identity.key"), filepath.Join(dir, "fleet.json"), hex.EncodeToString(pub), priv}
	if err := os.WriteFile(d.key, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

func signOp(by device, parent *fleet.Op, kind, dev, label string) fleet.Op {
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: dev, Label: label, IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
	if parent != nil {
		o.Seq, o.Prev = parent.Seq+1, parent.Hash()
	}
	return fleet.Sign(o, by.priv)
}

// store gives a device's list file the ops, as p2pnode --fleet-op sync does.
func (d device) store(t *testing.T, id string, ops ...fleet.Op) {
	t.Helper()
	k, err := fleet.NewKeeper(d.list, id)
	if err != nil {
		t.Fatal(err)
	}
	if took, _, err := k.Take(ops, time.Now()); err != nil || took.Refused != "" {
		t.Fatalf("%v %v", took, err)
	}
}

// myMachines makes a fleet of a PC (home), a laptop (work) and a phone (no label), each with its own list file, and a relay.
func myMachines(t *testing.T) (r *relay, id string, pc, laptop, phone device, last fleet.Op) {
	t.Helper()
	r = &relay{wait: map[string][]json.RawMessage{}}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	apiKey := filepath.Join(t.TempDir(), "api-key")
	if err := os.WriteFile(apiKey, []byte("test-only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("P2P_HANDS_GATEWAY", srv.URL)
	t.Setenv("P2P_HANDS_KEY_FILE", apiKey)
	pc, laptop, phone = newDevice(t), newDevice(t), newDevice(t)
	g := signOp(pc, nil, fleet.KindAdd, pc.pub, "home")
	a := signOp(pc, &g, fleet.KindAdd, laptop.pub, "work")
	last = signOp(pc, &a, fleet.KindAdd, phone.pub, "")
	id = g.Hash()
	for _, d := range []device{pc, laptop, phone} {
		d.store(t, id, g, a, last)
	}
	return r, id, pc, laptop, phone, last
}

func (d device) flags(id string, more ...string) []string {
	return append([]string{"--allow-http", "--node-key", d.key, "--fleet-log", d.list, "--fleet-id", id}, more...)
}

// hear is `listen --once` with its output parsed.
func (d device) hear(t *testing.T, id string, more ...string) ([]map[string]any, error) {
	t.Helper()
	old := os.Stdout
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = pw
	lerr := listenCmd(d.flags(id, append(more, "--once")...))
	os.Stdout = old
	pw.Close()
	var out []map[string]any
	dec := json.NewDecoder(pr)
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out, lerr
}

func TestSignalAndListen(t *testing.T) {
	_, id, pc, laptop, phone, last := myMachines(t)
	ref := strings.Repeat("ab", 32)
	if err := signalCmd(pc.flags(id, "--event", "build.finished", "--ref", ref)); err != nil {
		t.Fatal(err)
	}
	got, err := laptop.hear(t, id)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	m := got[0]
	sent, terr := time.Parse(time.RFC3339, m["sent"].(string))
	if m["event"] != "build.finished" || m["ref"] != ref || m["from"] != fleet.DeviceID(pc.pub) || m["label"] != "home" ||
		terr != nil || time.Since(sent) > time.Minute || m["age_s"].(float64) < 0 || len(m["id"].(string)) != 32 || len(m) != 7 {
		t.Fatalf("%v", m)
	}
	// A sender without a label and an event without a ref: the fields are left out, not empty.
	if err := signalCmd(phone.flags(id, "--event", "battery.low")); err != nil {
		t.Fatal(err)
	}
	if got, err := laptop.hear(t, id); err != nil || len(got) != 1 || len(got[0]) != 5 || got[0]["event"] != "battery.low" {
		t.Fatalf("%v %v", got, err)
	}
	// Labels: only machines with the label are signalled or heard.
	if err := signalCmd(laptop.flags(id, "--event", "to.home", "--fleet-label", "home")); err != nil {
		t.Fatal(err)
	}
	if got, _ := phone.hear(t, id); len(got) != 1 || got[0]["event"] != "build.finished" {
		t.Fatalf("the phone heard %v", got)
	}
	if err := signalCmd(phone.flags(id, "--event", "from.phone")); err != nil {
		t.Fatal(err)
	}
	if got, _ := pc.hear(t, id, "--fleet-label", "work"); len(got) != 1 || got[0]["event"] != "to.home" {
		t.Fatalf("the PC heard %v", got)
	}
	// The laptop is removed. As soon as a machine's own file says so it neither hears nor signals it.
	remove := signOp(pc, &last, fleet.KindRemove, laptop.pub, "")
	if err := signalCmd(laptop.flags(id, "--event", "all.quiet")); err != nil {
		t.Fatal(err)
	}
	pc.store(t, id, remove)
	if got, err := pc.hear(t, id); err != nil || len(got) != 0 {
		t.Fatalf("a removed machine was heard: %v %v", got, err)
	}
	laptop.store(t, id, remove)
	if err := signalCmd(laptop.flags(id, "--event", "all.quiet")); !errors.Is(err, embodiedhands.ErrNotListed) {
		t.Fatalf("a removed machine signals: %v", err)
	}
	if _, err := laptop.hear(t, id); !errors.Is(err, embodiedhands.ErrNotListed) {
		t.Fatalf("a removed machine listens: %v", err)
	}
}

// Whatever is wrong with the list, nothing goes to the gateway.
func TestSignalsRefuseABadList(t *testing.T) {
	r, id, pc, laptop, _, _ := myMachines(t)
	other := newDevice(t)
	g := signOp(other, nil, fleet.KindAdd, other.pub, "")
	other.store(t, g.Hash(), g, signOp(other, &g, fleet.KindAdd, pc.pub, ""))
	good, err := os.ReadFile(pc.list)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := os.ReadFile(other.list)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(){
		"another fleet's list": func() { _ = os.WriteFile(pc.list, theirs, 0o600) },
		"a changed key": func() {
			_ = os.WriteFile(pc.list, bytes.ReplaceAll(good, []byte(laptop.pub), []byte(other.pub)), 0o600)
		},
		"half a file": func() { _ = os.WriteFile(pc.list, good[:len(good)/2], 0o600) },
		"no file":     func() { _ = os.Remove(pc.list) },
	} {
		change()
		if err := signalCmd(pc.flags(id, "--event", "build.finished")); err == nil {
			t.Errorf("%s: signalled", name)
		}
		if _, err := pc.hear(t, id); err == nil {
			t.Errorf("%s: listened", name)
		}
	}
	if runtime.GOOS != "windows" { // Windows has no mode bits; the folder's access list decides there
		if err := os.WriteFile(laptop.list, good, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(laptop.list, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := laptop.hear(t, id); err == nil {
			t.Error("a list that others can read was used")
		}
	}
	if r.pulls != 0 || len(r.wait) != 0 {
		t.Fatalf("%d pulls and signals for %d machines reached the gateway", r.pulls, len(r.wait))
	}
}

func TestSignalFlags(t *testing.T) {
	r, id, pc, _, _, _ := myMachines(t)
	for name, args := range map[string][]string{
		"no event":     pc.flags(id),
		"free text":    pc.flags(id, "--event", "Build finished at 5pm"),
		"a long event": pc.flags(id, "--event", strings.Repeat("a", 49)),
		"a short ref":  pc.flags(id, "--event", "a", "--ref", "abc"),
		"a bad label":  pc.flags(id, "--event", "a", "--fleet-label", "kitchen"),
		"no fleet id":  {"--allow-http", "--node-key", pc.key, "--fleet-log", pc.list, "--event", "a"},
		"a bad id":     pc.flags("abc", "--event", "a"),
		"no list":      {"--allow-http", "--node-key", pc.key, "--fleet-id", id, "--event", "a"},
		"no key":       {"--allow-http", "--fleet-log", pc.list, "--fleet-id", id, "--event", "a"},
		"plain http":   {"--node-key", pc.key, "--fleet-log", pc.list, "--fleet-id", id, "--event", "a"},
		"a stray word": pc.flags(id, "--event", "a", "now"),
	} {
		var u usageErr
		if err := signalCmd(args); !errors.As(err, &u) {
			t.Errorf("signal, %s: %v", name, err)
		}
	}
	for _, v := range []string{"0", "4", "301", "-15"} {
		var u usageErr
		if err := listenCmd(pc.flags(id, "--every", v, "--once")); !errors.As(err, &u) {
			t.Errorf("listen --every %s: %v", v, err)
		}
	}
	if r.pulls != 0 || len(r.wait) != 0 {
		t.Fatal("a refused command reached the gateway")
	}
}

// syncBuffer lets the test read what the loop writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// waitFor polls until ok or fails after ten seconds.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never happened: " + what)
		}
	}
}

// listen goes on through an outage, says so once, and ends when it is stopped or when its machine is removed.
func TestListenLoop(t *testing.T) {
	r, id, pc, laptop, _, last := myMachines(t)
	keeper, err := fleet.NewKeeper(laptop.list, id)
	if err != nil {
		t.Fatal(err)
	}
	list := &deviceList{keeper: keeper, self: laptop.pub}
	s := &embodiedhands.Signals{Gateway: os.Getenv("P2P_HANDS_GATEWAY"), Key: "k", AllowHTTP: true, NodeKey: laptop.priv, Members: list.members}
	run := func(ctx context.Context) (out, errOut *syncBuffer, done chan error) {
		out, errOut, done = &syncBuffer{}, &syncBuffer{}, make(chan error, 1)
		go func() { done <- listenLoop(ctx, s, list, 10*time.Millisecond, false, out, errOut) }()
		return
	}
	setDown := func(d bool) { r.mu.Lock(); r.down = d; r.mu.Unlock() }
	pulls := func() int { r.mu.Lock(); defer r.mu.Unlock(); return r.pulls }

	ctx, cancel := context.WithCancel(context.Background())
	out, errOut, done := run(ctx)
	waitFor(t, "a first look", func() bool { return pulls() > 1 })
	setDown(true)
	waitFor(t, "a message about the outage", func() bool { return strings.Contains(errOut.String(), "trying again") })
	time.Sleep(100 * time.Millisecond) // about ten more looks that fail
	setDown(false)
	waitFor(t, "a message about its end", func() bool { return strings.Contains(errOut.String(), "listening again") })
	if n := strings.Count(errOut.String(), "\n"); n != 2 {
		t.Fatalf("one outage gave %d lines:\n%s", n, errOut)
	}
	if err := signalCmd(pc.flags(id, "--event", "build.finished")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the event", func() bool { return strings.Count(out.String(), `"event":"build.finished"`) == 1 })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("stopped: %v", err)
	}
	// Removed while it listens: it ends, with an error for the service manager.
	_, _, done = run(context.Background())
	laptop.store(t, id, signOp(pc, &last, fleet.KindRemove, laptop.pub, ""))
	select {
	case err := <-done:
		if !errors.Is(err, embodiedhands.ErrNotListed) {
			t.Fatalf("removed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a removed machine goes on listening")
	}
}
