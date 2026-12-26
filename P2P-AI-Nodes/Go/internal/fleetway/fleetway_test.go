package fleetway

// fleetway_test.go -- which port a dialer reaches, and which not. The way with real relays is tested in cmd/p2pnode
// (TestWayOverTheRelays).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newWay is a device with a fleet of its own, and a second member.
func newWay(t *testing.T, service string) (*Way, func(kind, device string), string) {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := fleet.NewKeeper(filepath.Join(dir, "fleet.json"), "")
	must(t, err)
	k.FirstUse = true
	op := func(kind, device string) {
		t.Helper()
		l, err := k.Load(time.Now())
		must(t, err)
		o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
		if st := l.State(); st.FleetID != "" {
			o.Seq, o.Prev = st.HeadSeq+1, st.Head
		}
		if tk, _, err := k.Take([]fleet.Op{fleet.Sign(o, key)}, time.Now()); err != nil || tk.Refused != "" {
			t.Fatal(tk, err)
		}
	}
	op(fleet.KindAdd, hex.EncodeToString(pub))
	op(fleet.KindAdd, hex.EncodeToString(other))
	return &Way{Service: service, Addr: "127.0.0.1:4242", Key: key, Fleet: k, File: filepath.Join(dir, "fleet.json.way"),
		Say: func(string) {}, Logf: func(string, ...any) {}, Now: time.Now}, op, hex.EncodeToString(other)
}

func TestTargetsOnlyWhileOffered(t *testing.T) {
	w, _, _ := newWay(t, View)
	f, err := ownfile.New(w.File, 64<<10)
	must(t, err)
	if _, ok := w.target(f, 4711); ok {
		t.Error("nothing is offered yet")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	list, err := reach.SignRelayList(priv, []reach.ListedRelay{{Name: "127.0.0.1", Address: "127.0.0.1:1", SPKI: strings.Repeat("ab", 32)}}, 1, time.Now(), time.Hour, true)
	must(t, err)
	file := filepath.Join(t.TempDir(), "relays.json")
	must(t, os.WriteFile(file, list, 0o600))
	w.Book, err = reach.NewRelayBook(reach.RelayBookConfig{Path: file, Publisher: pub, AllowPrivate: true})
	must(t, err)
	run, err := w.Offer()
	must(t, err)
	if got, ok := w.target(f, 4711); !ok || got != "127.0.0.1:4242" {
		t.Errorf("%q %v", got, ok)
	}
	for _, port := range []int{4242, 4712, 4714, 22, 0, -1} { // never a port because a dialer names it (CWE-441)
		if got, ok := w.target(f, port); ok {
			t.Errorf("%d reaches %s", port, got)
		}
	}
	if _, err := w.Offer(); err == nil {
		t.Error("the same service twice")
	}
	// What the file says is judged: only loopback.
	for _, bad := range []string{"192.0.2.1:80", "localhost:80", "127.0.0.1:0", "x"} {
		must(t, f.Locked(func() error { return f.Write(portsFile{V: 1, Services: map[string]string{View: bad}}) }))
		if got, ok := w.target(f, 4711); ok {
			t.Errorf("%q is reached as %q", bad, got)
		}
	}
	must(t, f.Locked(func() error { return f.Write(portsFile{V: 1, Services: map[string]string{View: "127.0.0.1:4242"}}) }))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if got, ok := w.target(f, 4711); ok { // the entry is still in the file; its program is gone
		t.Errorf("a program that ended is reached at %s", got)
	}
}

func TestOfferRefuses(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:80", "192.0.2.1:80", "localhost:80", ""} {
		w, _, _ := newWay(t, Host)
		w.Addr = addr
		if _, err := w.Offer(); err == nil {
			t.Errorf("%q was offered", addr)
		}
	}
	w, _, _ := newWay(t, "ssh")
	if _, err := w.Offer(); err == nil {
		t.Error("a service that does not exist was offered")
	}
	w, _, _ = newWay(t, Host)
	w.FleetID = strings.Repeat("0", 64)
	if _, err := w.Offer(); err == nil {
		t.Error("the log of another fleet was taken")
	}
}

// A removed device leaves the list of dialers, and an older copy of the log does not bring it back.
func TestMembersNeverComeBack(t *testing.T) {
	w, op, other := newWay(t, Host)
	self := hex.EncodeToString(w.Key.Public().(ed25519.PublicKey))
	m := &members{keeper: w.Fleet, self: self, log: fleet.New()}
	count := func(want int) {
		t.Helper()
		keys, err := m.load(time.Now())
		if err != nil || len(keys) != want {
			t.Fatalf("%d keys, want %d, %v", len(keys), want, err)
		}
	}
	count(1) // not itself
	logFile := strings.TrimSuffix(w.File, ".way")
	old, err := os.ReadFile(logFile)
	must(t, err)
	op(fleet.KindRemove, other)
	count(0)
	must(t, os.WriteFile(logFile, old, 0o600))
	count(0)
}

func TestDialRefuses(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	for _, c := range [][2]string{{"nohex", View}, {strings.Repeat("ab", 32), "ssh"}} {
		if _, err := Dial(context.Background(), nil, key, c[0], c[1]); err == nil {
			t.Error(c)
		}
	}
	if _, err := Book("x", "AAAA", false, nil); err == nil {
		t.Error("a publisher key that is none")
	}
}
