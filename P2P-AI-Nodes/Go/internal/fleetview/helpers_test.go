package fleetview

// helpers_test.go -- machines of one fleet for the tests of this package. Keys are made in the tests.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// machine is one of a person's machines.
type machine struct {
	t      *testing.T
	dir    string
	key    ed25519.PrivateKey
	pub    string
	keeper *fleet.Keeper
	ls     *LayoutStore
	us     *UsageStore

	mu   sync.Mutex
	said []string // audit lines
	addr string
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	m := &machine{t: t, dir: t.TempDir(), key: priv, pub: hex.EncodeToString(pub)}
	m.keeper, err = fleet.NewKeeper(filepath.Join(m.dir, "fleet.json"), "")
	must(t, err)
	m.keeper.FirstUse = true
	m.ls, err = NewLayoutStore(filepath.Join(m.dir, "layout.json"))
	must(t, err)
	m.us, err = NewUsageStore(filepath.Join(m.dir, "usage.json"))
	must(t, err)
	return m
}

// op signs one membership op on m's copy of the log and gives the whole log to the others.
func (m *machine) op(kind, device, label string, others ...*machine) {
	m.t.Helper()
	l, err := m.keeper.Load(time.Now())
	must(m.t, err)
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, Label: label, IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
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

// newFleet makes n machines of one fleet: the first is "home", the others "work".
func newFleet(t *testing.T, n int) []*machine {
	t.Helper()
	ms := make([]*machine, n)
	for i := range ms {
		ms[i] = newMachine(t)
	}
	ms[0].op(fleet.KindAdd, ms[0].pub, "home")
	for _, m := range ms[1:] {
		ms[0].op(fleet.KindAdd, m.pub, "work", ms[1:]...)
	}
	return ms
}

// serve starts m's server; it ends with the test.
func (m *machine) serve(s *Server) {
	m.t.Helper()
	ln, err := reach.ListenLoopback("127.0.0.1:0")
	must(m.t, err)
	m.addr = ln.Addr().String()
	s.Key, s.Fleet, s.Now = m.key, m.keeper, time.Now
	s.Audit = func(line string) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.said = append(m.said, line)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	m.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			m.t.Error(err)
		}
	})
}

func (m *machine) audits() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.said, "\n")
}

// client asks the machine to.
func (m *machine) client(to *machine) *Client {
	return &Client{Key: m.key, Fleet: m.keeper, To: to.pub, Now: time.Now, Dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", to.addr)
	}}
}

func refusedAs(t *testing.T, err error, word string) {
	t.Helper()
	if Word(err) != word {
		t.Fatalf("got %v, want a refusal %q", err, word)
	}
}

func today() string { return time.Now().UTC().Format(dayForm) }

// didUse enters some use and one finished session.
func (m *machine) didUse(model string, calls, in, out int64) {
	m.t.Helper()
	must(m.t, m.us.Add([]Use{{Day: today(), Model: model, Calls: calls, TokensIn: in, TokensOut: out}}, nil))
}

func (m *machine) own() []Record {
	m.t.Helper()
	own, _, err := m.us.Load()
	must(m.t, err)
	return own
}

func (m *machine) report(f Filter) *Report {
	m.t.Helper()
	own, from, err := m.us.Load()
	must(m.t, err)
	l, err := m.keeper.Load(time.Now())
	must(m.t, err)
	return NewReport(own, from, l, m.pub, f, time.Now())
}
