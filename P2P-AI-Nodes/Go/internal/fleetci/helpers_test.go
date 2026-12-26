package fleetci

// helpers_test.go -- machines of one fleet, a runner and checkouts for the tests of this package. The keys are made in the
// tests, git and sh are the real programs, connections are real loopback sockets with the real device TLS.
//
// Rule for every script in these tests: it ends by itself (at most 25 seconds, at most about 30 MB), and it touches only the
// test's own temporary folders. So a limit that does not work fails a test and harms nothing on the machine.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// TestMain lets this test program be its own supervisor and sandbox helper, as p2pnode is.
func TestMain(m *testing.M) {
	if code, handled := HelperMain(); handled {
		os.Exit(code)
	}
	if dir := os.Getenv("FLEETCI_TEST_STORE"); dir != "" { // the second process of TestStoreTwoProcesses
		os.Exit(storeWriter(dir))
	}
	os.Exit(m.Run())
}

func bg() context.Context { return context.Background() }

type machine struct {
	t      *testing.T
	dir    string
	key    ed25519.PrivateKey
	pub    string
	keeper *fleet.Keeper
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &machine{t: t, dir: t.TempDir(), key: priv, pub: hex.EncodeToString(pub)}
	if m.keeper, err = fleet.NewKeeper(filepath.Join(m.dir, "fleet.json"), ""); err != nil {
		t.Fatal(err)
	}
	m.keeper.FirstUse = true
	return m
}

func (m *machine) log() *fleet.Log {
	m.t.Helper()
	l, err := m.keeper.Load(time.Now())
	if err != nil {
		m.t.Fatal(err)
	}
	return l
}

// op signs one membership op on m's copy of the log.
func (m *machine) op(kind, device, label string) {
	m.t.Helper()
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, Label: label, IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
	if st := m.log().State(); st.FleetID != "" {
		o.Seq, o.Prev = st.HeadSeq+1, st.Head
	}
	m.take(fleet.Sign(o, m.key))
}

func (m *machine) take(ops ...fleet.Op) {
	m.t.Helper()
	if tk, _, err := m.keeper.Take(ops, time.Now()); err != nil || tk.Refused != "" {
		m.t.Fatal(tk, err)
	}
}

// newFleet makes n machines of one fleet. The first one is the runner, and the one that signs the log.
func newFleet(t *testing.T, n int) []*machine {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the checks of these tests are sh scripts")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	ms := make([]*machine, n)
	for i := range ms {
		if ms[i] = newMachine(t); i == 0 {
			ms[0].op(fleet.KindAdd, ms[0].pub, "home")
		} else {
			ms[0].op(fleet.KindAdd, ms[i].pub, "work")
		}
	}
	for _, m := range ms[1:] {
		m.take(ms[0].log().Ops()...)
	}
	return ms
}

// sh is a check that runs one script.
func sh(script string) Check { return Check{Steps: [][]string{{"sh", "-c", script}}, TimeoutS: 60} }

// config is a configuration without a sandbox; edit changes it before it is checked.
func config(t *testing.T, checks map[string]Check, edit ...func(*Config)) *Config {
	t.Helper()
	c := &Config{Schema: configSchema, Sandbox: SandboxNone, Path: []string{"/usr/local/bin", "/usr/bin", "/bin"}, MinFreeMB: 1, Checks: checks}
	for _, f := range edit {
		f(c)
	}
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	return c
}

// rig is a runner that is switched on.
type rig struct {
	t     *testing.T
	m     *machine
	r     *Runner
	addr  string
	stop  func() // switches it off and waits
	mu    sync.Mutex
	lines []string
}

func (g *rig) audited() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return strings.Join(g.lines, "\n")
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func serve(t *testing.T, m *machine, c *Config) *rig {
	t.Helper()
	return serveIn(t, m, filepath.Join(m.dir, "runner"), c)
}

func serveIn(t *testing.T, m *machine, dir string, c *Config) *rig {
	t.Helper()
	g := &rig{t: t, m: m}
	g.r = &Runner{Key: m.key, Fleet: m.keeper, Config: c, Dir: dir, Now: time.Now, Audit: func(l string) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.lines = append(g.lines, l)
	}}
	if err := g.r.Prepare(); err != nil {
		t.Fatal(err)
	}
	ln := listen(t)
	g.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(bg())
	done := make(chan error, 1)
	go func() { done <- g.r.Serve(ctx, ln) }()
	g.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("the runner does not stop")
		}
	})
	t.Cleanup(func() {
		g.stop()
		// Whatever a test did: no checkout, home or temporary folder of a job is left, and no process of one.
		for _, id := range g.r.store.ids() {
			if _, err := os.Lstat(g.r.store.at(id, runFolder)); err == nil {
				t.Errorf("job %s left its folder", id[:8])
			}
			if n := marked(id); n > 0 {
				t.Errorf("job %s left %d process(es)", id[:8], n)
			}
		}
	})
	return g
}

// marked counts the processes that carry the mark of one job of this test (Linux; 0 elsewhere).
func marked(id string) (n int) {
	files, _ := filepath.Glob("/proc/[0-9]*/environ")
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && bytes.Contains(b, []byte(jobMark+"="+id)) {
			n++
		}
	}
	return n
}

// client is m asking the runner.
func (g *rig) client(m *machine) *Client {
	return &Client{Key: m.key, Runner: g.m.pub, Dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", g.addr)
	}}
}

func (m *machine) asks() *Store {
	m.t.Helper()
	s, err := OpenStore(filepath.Join(m.dir, "asks"))
	if err != nil {
		m.t.Fatal(err)
	}
	return s
}

func git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", "-c", "user.name=Test",
		"-c", "user.email=test@example.invalid"}, args...)...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_DEFAULT_HASH=sha1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func put(t testing.TB, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// repo makes a checkout with one commit.
func repo(t testing.TB) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "project")
	put(t, dir, "hello.txt", "committed\n")
	put(t, dir, "sub/inner.txt", "inner\n")
	git(t, dir, "init", "-q")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "first")
	return dir
}

func folder(t *testing.T, dir string) (names []string) {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

// job packs the commit of dir for the runner.
func (g *rig) job(m *machine, dir, check string) (*teleport.Pack, Asked) {
	g.t.Helper()
	p, err := teleport.Prepare(bg(), teleport.Options{Dir: dir, Key: m.key, To: g.m.pub, FleetID: m.log().ID(),
		MaxBytes: teleport.DefaultMaxPack, Now: time.Now(), CommitOnly: true})
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(p.Close)
	return p, Asked{Ask: AskFor(p, check), Repo: "project", Made: time.Now().UTC().Format(time.RFC3339)}
}

// send has the commit of dir checked and returns the result.
func (g *rig) send(m *machine, dir, check string) (*Result, error) {
	g.t.Helper()
	p, a := g.job(m, dir, check)
	ctx, cancel := context.WithTimeout(bg(), 90*time.Second)
	defer cancel()
	r, _, err := g.client(m).Send(ctx, m.asks(), p, a)
	return r, err
}

func (g *rig) must(m *machine, dir, check, state string) *Result {
	g.t.Helper()
	r, err := g.send(m, dir, check)
	if err != nil {
		g.t.Fatalf("%s: %v", check, err)
	}
	if r.State != state {
		g.t.Fatalf("%s: state %s (step %d, exit %d), want %s\n%s", check, r.State, r.Step, r.ExitCode, state, r.LogTail)
	}
	return r
}

// sent is a job that runs beside the test.
type sent struct {
	Asked
	res    *Result
	err    error
	done   chan struct{}
	states chan string
}

func (g *rig) background(m *machine, dir, check string) *sent {
	g.t.Helper()
	p, a := g.job(m, dir, check)
	s := &sent{Asked: a, done: make(chan struct{}), states: make(chan string, 100)}
	c, store := g.client(m), m.asks()
	c.OnState = func(state string, _ int) { s.states <- state }
	go func() {
		defer close(s.done)
		s.res, _, s.err = c.Send(bg(), store, p, a)
	}()
	return s
}

func (s *sent) until(t *testing.T, state string) {
	t.Helper()
	limit := time.After(20 * time.Second)
	for {
		select {
		case got := <-s.states:
			if got == state {
				return
			}
		case <-s.done:
			t.Fatalf("the job ended before it was %s: %+v %v", state, s.res, s.err)
		case <-limit:
			t.Fatalf("the job is not %s", state)
		}
	}
}

func (s *sent) end(t *testing.T) (*Result, error) {
	t.Helper()
	select {
	case <-s.done:
	case <-time.After(40 * time.Second):
		t.Fatal("the job does not end")
	}
	return s.res, s.err
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("still not: %s", what)
}

func refusedAs(t *testing.T, err error, words ...string) {
	t.Helper()
	if err == nil || !slices.Contains(words, teleport.Word(err)) {
		t.Fatalf("got %v, want a refusal %q", err, words)
	}
}
