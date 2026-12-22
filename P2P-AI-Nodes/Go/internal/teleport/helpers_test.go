package teleport

// helpers_test.go -- machines of one fleet, checkouts and hand-made packs for the tests of this package. Keys are made in
// the tests; git is the real program, with an environment of its own, so nothing depends on the settings of whoever runs
// the tests.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// machine is one of a person's machines: its key, its copy of the fleet log, its teleport log, its folder for workspaces.
type machine struct {
	t      *testing.T
	dir    string
	key    ed25519.PrivateKey
	pub    string
	keeper *fleet.Keeper
	log    *Log
	into   string
}

func newKey(t testing.TB) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, hex.EncodeToString(pub)
}

// newMachine makes a machine that belongs to no fleet yet.
func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{t: t, dir: t.TempDir()}
	m.key, m.pub = newKey(t)
	m.into = filepath.Join(m.dir, "workspaces")
	if err := os.Mkdir(m.into, 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	if m.keeper, err = fleet.NewKeeper(filepath.Join(m.dir, "fleet.json"), ""); err != nil {
		t.Fatal(err)
	}
	m.keeper.FirstUse = true
	if m.log, err = NewLog(filepath.Join(m.dir, "teleport-log.json")); err != nil {
		t.Fatal(err)
	}
	return m
}

// op signs one membership op on m's copy of the log.
func (m *machine) op(kind, device, label string) fleet.Op {
	m.t.Helper()
	l, err := m.keeper.Load(time.Now())
	if err != nil {
		m.t.Fatal(err)
	}
	o := fleet.Op{V: fleet.Version, Kind: kind, Device: device, Label: label, IssuedAt: time.Now().Unix(), Prev: strings.Repeat("0", 64)}
	if st := l.State(); st.FleetID != "" {
		o.Seq, o.Prev = st.HeadSeq+1, st.Head
	}
	o = fleet.Sign(o, m.key)
	m.take(o)
	return o
}

func (m *machine) take(ops ...fleet.Op) {
	m.t.Helper()
	if tk, _, err := m.keeper.Take(ops, time.Now()); err != nil || tk.Refused != "" {
		m.t.Fatal(tk, err)
	}
}

// sync brings every op of m to the others.
func (m *machine) sync(others ...*machine) {
	m.t.Helper()
	l, err := m.keeper.Load(time.Now())
	if err != nil {
		m.t.Fatal(err)
	}
	for _, o := range others {
		o.take(l.Ops()...)
	}
}

func (m *machine) fleetID() string {
	m.t.Helper()
	l, err := m.keeper.Load(time.Now())
	if err != nil {
		m.t.Fatal(err)
	}
	return l.ID()
}

// newFleet makes n machines of one fleet and gives the test an environment of its own: home, temporary folder, git
// settings. Every private folder must be gone when the test ends.
func newFleet(t *testing.T, n int) []*machine {
	t.Helper()
	isolate(t)
	ms := make([]*machine, n)
	for i := range ms {
		if ms[i] = newMachine(t); i == 0 {
			ms[0].op(fleet.KindAdd, ms[0].pub, "home")
		} else {
			ms[0].op(fleet.KindAdd, ms[i].pub, "work")
		}
	}
	ms[0].sync(ms[1:]...)
	return ms
}

// isolate sets HOME and the temporary folder of this process to new folders. The temporary one must be empty at the end.
// Git for Windows turns core.autocrlf on for everybody; here it is off until a test turns it on.
func isolate(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	home, tmp := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	put(t, home, ".gitconfig", "[core]\n\tautocrlf = false\n")
	for _, n := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(n, tmp)
	}
	t.Cleanup(func() {
		if left := listing(t, tmp); len(left) > 0 {
			t.Errorf("left behind in the temporary folder: %q", left)
		}
	})
}

// gitEnv is the environment of the git commands the tests themselves run.
func gitEnv() []string {
	env := []string{"HOME=" + os.Getenv("HOME"), "XDG_CONFIG_HOME=" + os.Getenv("XDG_CONFIG_HOME"), "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		"GIT_DEFAULT_HASH=sha1"}
	if runtime.GOOS == "windows" {
		env = append(env, "SystemRoot="+os.Getenv("SystemRoot"), "TEMP="+os.TempDir(), "TMP="+os.TempDir())
	}
	return env
}

// tgit runs git in dir and returns what it prints.
func tgit(t testing.TB, dir string, args ...string) string {
	t.Helper()
	return tgitIn(t, dir, "", args...)
}

func tgitIn(t testing.TB, dir, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always",
		"-c", "advice.detachedHead=false", "-c", "core.safecrlf=false"}, args...)...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, gitEnv(), strings.NewReader(stdin)
	var out, errText bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errText
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %q: %v: %s", args, err, errText.String())
	}
	return strings.TrimRight(out.String(), "\n")
}

// put writes a file below dir, with its folders.
func put(t testing.TB, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func remove(t testing.TB, dir, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
		t.Fatal(err)
	}
}

// canLink reports whether this account may make links: Windows asks for a right of its own.
func canLink(t testing.TB) bool {
	t.Helper()
	d := t.TempDir()
	return os.Symlink(d, filepath.Join(d, "l")) == nil
}

func setExec(t testing.TB, dir, name string, on bool) {
	t.Helper()
	perm := os.FileMode(0o644)
	if on {
		perm = 0o755
	}
	if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(name)), perm); err != nil {
		t.Fatal(err)
	}
}

// commit commits everything in dir and returns the commit id.
func commit(t testing.TB, dir, message string) string {
	t.Helper()
	tgit(t, dir, "add", "-A")
	tgit(t, dir, "commit", "-q", "-m", message)
	return tgit(t, dir, "rev-parse", "HEAD")
}

// small makes a checkout with one commit and one changed file.
func small(t testing.TB, dir string) string {
	t.Helper()
	repo := filepath.Join(dir, "project")
	put(t, repo, "README.md", "one\n")
	tgit(t, repo, "init", "-q")
	commit(t, repo, "first")
	put(t, repo, "README.md", "one\ntwo\n")
	return repo
}

// listing names everything in dir, "" when there is no such folder.
func listing(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// snapshot describes every file below dir: name, rights and content; with git's own folder only when whole is set, and
// then with the times as well, so that a program that only reads leaves the same snapshot.
func snapshot(t testing.TB, dir string, whole bool) string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			if d.Name() == ".git" && !whole {
				return filepath.SkipDir
			}
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %t", filepath.ToSlash(rel), st.Mode()&0o100 != 0)
		if st.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %x", sha256.Sum256(b))
		}
		if whole {
			line += " " + st.ModTime().String()
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// options are the usual ones for a pack from a to b.
func options(a, b *machine, repo string) Options {
	return Options{Dir: repo, Key: a.key, To: b.pub, FleetID: a.fleetID(), MaxBytes: DefaultMaxPack, Now: time.Now()}
}

// pack makes a pack and returns its bytes. The pack is in a's log.
func pack(t *testing.T, a *machine, o Options) (*Pack, []byte) {
	t.Helper()
	p, err := Prepare(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.Remember(a.log, o.Dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	return p, packBytes(t, p)
}

func packBytes(t *testing.T, p *Pack) []byte {
	t.Helper()
	b := bytes.NewBuffer(bytes.Clone(p.Head()))
	if err := p.WriteBody(b); err != nil {
		t.Fatal(err)
	}
	if int64(b.Len()) != p.Size() {
		t.Fatalf("the pack has %d bytes, Size says %d", b.Len(), p.Size())
	}
	return b.Bytes()
}

// receiver is m as the receiving side.
func (m *machine) receiver(clones ...string) *Receiver {
	return &Receiver{Key: m.key, Fleet: m.keeper, Log: m.log, Into: m.into, Clones: clones, MaxBytes: DefaultMaxPack, Now: time.Now}
}

// unpack is Accept and Unpack of a pack in memory, as from a file.
func unpack(r *Receiver, b []byte) (*Arrived, error) {
	src := bytes.NewReader(b)
	in, err := r.Accept(context.Background(), src, "")
	if err != nil {
		return nil, err
	}
	return in.Unpack(context.Background(), src)
}

func mustUnpack(t *testing.T, r *Receiver, b []byte) *Arrived {
	t.Helper()
	a, err := unpack(r, b)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// refusedAs checks that err is the refusal word and that nothing is in the receiver's folder but want.
func refusedAs(t *testing.T, err error, word string) {
	t.Helper()
	if Word(err) != word {
		t.Fatalf("got %v, want a refusal %q", err, word)
	}
}
