package hostapi

// helpers_test.go -- machines of one fleet for the tests of this package. Keys are made in the tests.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/ownfile"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

type machine struct {
	t      *testing.T
	dir    string
	key    ed25519.PrivateKey
	pub    string
	keeper *fleet.Keeper
	list   *Sessions
	addr   string
	work   string // folder "work"
	chats  string // chat folder "agent"

	mu   sync.Mutex
	said []string
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// shellProgram is a shell with a full path on this system.
func shellProgram() string {
	if runtime.GOOS == "windows" {
		return os.Getenv("ComSpec")
	}
	return "/bin/sh"
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	m := &machine{t: t, dir: dir, key: priv, pub: hex.EncodeToString(pub), work: filepath.Join(dir, "work"), chats: filepath.Join(dir, "chats")}
	must(t, os.Mkdir(m.work, 0o700))
	must(t, os.Mkdir(m.chats, 0o700))
	m.keeper, err = fleet.NewKeeper(filepath.Join(dir, "fleet.json"), "")
	must(t, err)
	m.keeper.FirstUse = true
	m.list, err = OpenSessions(filepath.Join(dir, "sessions.json"))
	must(t, err)
	return m
}

// op signs one membership op on m's copy of the log and gives the whole log to the others.
func (m *machine) op(kind, device string, others ...*machine) {
	m.t.Helper()
	l, err := m.keeper.Load(time.Now())
	must(m.t, err)
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, Label: "work", IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
	if kind != fleet.KindAdd {
		o.Label = ""
	}
	if st := l.State(); st.FleetID != "" {
		o.Seq, o.Prev = st.HeadSeq+1, st.Head
	}
	m.take(fleet.Sign(o, m.key))
	l, err = m.keeper.Load(time.Now())
	must(m.t, err)
	for _, x := range others {
		x.take(l.Ops()...)
	}
}

func (m *machine) take(ops ...fleet.Op) {
	m.t.Helper()
	if tk, _, err := m.keeper.Take(ops, time.Now()); err != nil || tk.Refused != "" {
		m.t.Fatal(tk, err)
	}
}

func newFleet(t *testing.T, n int) []*machine {
	t.Helper()
	ms := make([]*machine, n)
	for i := range ms {
		ms[i] = newMachine(t)
	}
	ms[0].op(fleet.KindAdd, ms[0].pub)
	for _, m := range ms[1:] {
		ms[0].op(fleet.KindAdd, m.pub, ms[1:]...)
	}
	return ms
}

// allow writes m's access file: the folders "work" and "agent", and the devices.
func (m *machine) allow(change func(*Access), devices ...Device) {
	m.t.Helper()
	a := &Access{V: 1, Devices: devices, Folders: []Folder{{Name: "work", Path: m.work, Write: true}}, Chats: []Folder{{Name: "agent", Path: m.chats}},
		Terminal: Shell{Shell: []string{shellProgram()}, Folder: m.work}}
	if change != nil {
		change(a)
	}
	b, err := json.Marshal(a)
	must(m.t, err)
	tmp := filepath.Join(m.dir, "access.tmp")
	must(m.t, os.WriteFile(tmp, b, 0o600))
	// Windows refuses the rename for the moment in which the server reads the old file, so it is tried again.
	must(m.t, ownfile.Replace(tmp, m.accessFile()))
}

// log is the name of m's copy of the fleet log.
func (m *machine) log() string { return filepath.Join(m.dir, "fleet.json") }

func (m *machine) accessFile() string { return filepath.Join(m.dir, "access.json") }

// serve starts m's server; it ends with the test.
func (m *machine) serve(terminal bool) (stop func()) {
	m.t.Helper()
	ln, err := reach.ListenLoopback("127.0.0.1:0")
	must(m.t, err)
	m.addr = ln.Addr().String()
	s := &Server{Key: m.key, Fleet: m.keeper, Access: AccessFile{File: m.accessFile(), Log: m.log()}, Terminal: terminal, Sessions: m.list, Now: time.Now,
		Audit: func(line string) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.said = append(m.said, line)
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			m.t.Error(err)
		}
	})
	m.t.Cleanup(stop)
	return stop
}

func (m *machine) audits() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.said, "\n")
}

func (m *machine) client(to *machine) *Client {
	return &Client{Key: m.key, Fleet: m.keeper, To: to.pub, Now: time.Now, Dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", to.addr)
	}}
}

// raw opens a proper session with the server m as the machine from and reads "ready".
func (m *machine) raw(from *machine) *link {
	m.t.Helper()
	pub, _ := hex.DecodeString(m.pub)
	cfg, err := reach.DeviceClientTLS(from.key, ALPN, pub)
	must(m.t, err)
	c, err := tls.Dial("tcp", m.addr, cfg)
	must(m.t, err)
	m.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return newLink(c)
}

func refusedAs(t *testing.T, err error, word string) {
	t.Helper()
	if Word(err) != word {
		t.Fatalf("got %v, want a refusal %q", err, word)
	}
}

func (m *machine) file(name, text string) string {
	m.t.Helper()
	p := filepath.Join(m.work, filepath.FromSlash(name))
	must(m.t, os.MkdirAll(filepath.Dir(p), 0o700))
	must(m.t, os.WriteFile(p, []byte(text), 0o600))
	return p
}

// eventually waits for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never happened: " + what)
		}
	}
}
