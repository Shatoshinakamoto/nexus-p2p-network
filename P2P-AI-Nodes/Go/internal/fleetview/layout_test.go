package fleetview

// layout_test.go -- the layout document: its rules against hostile input, compare and swap, and two programs at once.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func edit(t *testing.T, s *LayoutStore, e Edit) *Layout {
	t.Helper()
	l, err := s.Load()
	must(t, err)
	n, err := e.Apply(l)
	must(t, err)
	n, err = s.Put(l.Tag(), n, time.Now(), nil)
	must(t, err)
	return n
}

func TestLayoutEditsAndTags(t *testing.T) {
	m := newMachine(t)
	l, err := m.ls.Load()
	must(t, err)
	if l.Tag() != NoLayout || l.Workspaces == nil {
		t.Fatalf("no file: %+v", l)
	}
	if e, _ := os.ReadDir(m.dir); len(e) != 0 {
		t.Fatalf("a look made files: %v", e)
	}
	a := edit(t, m.ls, Edit{Workspace: "shop", Title: "Shop"})
	b := edit(t, m.ls, Edit{Workspace: "shop", Tab: "t1", Title: "feat/login", State: "working"})
	c := edit(t, m.ls, Edit{Workspace: "shop", Tab: "t1", State: "waiting"})
	if a.Rev != 1 || b.Rev != 2 || c.Rev != 3 || a.Tag() == b.Tag() || c.Workspaces[0].State != "open" ||
		c.Workspaces[0].Tabs[0] != (Tab{"t1", "feat/login", "waiting"}) || b.Workspaces[0].Tabs[0].State != "working" {
		t.Fatalf("%+v %+v %+v", a, b, c)
	}
	got, err := m.ls.Load()
	must(t, err)
	if got.Tag() != c.Tag() {
		t.Fatal("the file is another version than Put returned")
	}
	// The second of two clients that saw the same version loses nothing: it is refused and gets what is there.
	n, _ := Edit{Workspace: "blog", Title: "Blog"}.Apply(b)
	cur, err := m.ls.Put(b.Tag(), n, time.Now(), nil)
	refusedAs(t, err, RefusedConflict)
	if cur.Tag() != c.Tag() {
		t.Fatal("a conflict does not show the present layout")
	}
	for _, e := range []Edit{{Workspace: "none", Remove: true}, {Workspace: "none", Tab: "x", Title: "x"}, {Workspace: "shop", Tab: "x", Remove: true}} {
		_, err := e.Apply(c)
		refusedAs(t, err, RefusedNoSuchItem)
	}
	if d := edit(t, m.ls, Edit{Workspace: "shop", Tab: "t1", Remove: true}); len(d.Workspaces[0].Tabs) != 0 {
		t.Fatal("tab not removed")
	}
	if d := edit(t, m.ls, Edit{Workspace: "shop", Remove: true}); len(d.Workspaces) != 0 || d.Rev != 5 {
		t.Fatal("workspace not removed")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(m.ls.file.path)
		must(t, err)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode())
		}
	}
}

func TestLayoutTitles(t *testing.T) {
	for _, s := range []string{"Shop", "feat/login", "client/server 2", "Größe prüfen", "日本語", "a: b", "~ about", strings.Repeat("ü", MaxTitle)} {
		if err := checkTitle(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", " x", "x ", strings.Repeat("a", MaxTitle+1), "/home/anna/shop", "see /home/anna", "(/etc)", "=/etc", "~/shop", "~anna/../x",
		`C:\Users\anna`, "C:/Users/anna", `\\server\share`, "file:///x", "//server/share", "a\nb", "a\tb", "a\x1b[31mb", "a\x00b", "a\u202eb", "a\u200bb",
		"a\ufeffb", "a\u2028b", "a\u00a0b", "\xff", "a\xc0\xafb", "\ufffd"} {
		if checkTitle(s) == nil {
			t.Errorf("%q was taken", s)
		}
	}
}

func TestLayoutStrictSchema(t *testing.T) {
	tabs := make([]Tab, MaxTabs+1)
	for i := range tabs {
		tabs[i] = Tab{fmt.Sprint("t", i), "x", "idle"}
	}
	many := make([]Workspace, MaxWorkspaces+1)
	for i := range many {
		many[i] = Workspace{ID: fmt.Sprint("w", i), Title: "x", State: "open"}
	}
	js := func(w ...Workspace) string {
		b, _ := json.Marshal(Layout{V: 1, Workspaces: w})
		return string(b)
	}
	if _, err := ParseLayout([]byte(js(many[:MaxWorkspaces]...))); err != nil {
		t.Fatal(err)
	}
	for text, word := range map[string]string{
		`{"v":2,"workspaces":[]}`:                  RefusedMalformed,
		`{"workspaces":[]}`:                        RefusedMalformed,
		`{"v":1,"rev":-1,"workspaces":[]}`:         RefusedMalformed,
		`{"v":1,"workspaces":[]} {}`:               RefusedMalformed,
		`{"v":1,"workspaces":[]} x`:                RefusedMalformed,
		`{"v":1,"path":"/home/x","workspaces":[]}`: RefusedMalformed,
		`{"v":1,"workspaces":[{"id":"a","title":"a","state":"open","folder":"/x"}]}`: RefusedMalformed,
		`{"v":1,"workspaces":"x"}`: RefusedMalformed,
		"{\"v\":1,\"workspaces\":[{\"id\":\"a\",\"title\":\"\xff\",\"state\":\"open\"}]}": RefusedMalformed,
		js(Workspace{ID: "A", Title: "x", State: "open"}):                                 RefusedMalformed,
		js(Workspace{ID: "../a", Title: "x", State: "open"}):                              RefusedMalformed,
		js(Workspace{ID: "a", Title: "x", State: "OPEN"}):                                 RefusedMalformed,
		js(Workspace{ID: "a", Title: "x", State: ""}):                                     RefusedMalformed,
		js(many[0], many[0]): RefusedMalformed,
		js(Workspace{ID: "a", Title: "x", State: "open", Tabs: []Tab{tabs[0], tabs[0]}}): RefusedMalformed,
		js(Workspace{ID: "a", Title: "x", State: "open", Tabs: tabs}):                    RefusedTooLarge,
		js(many...): RefusedTooLarge,
		`{"v":1,"workspaces":[]}` + strings.Repeat(" ", MaxLayout): RefusedTooLarge,
	} {
		if _, err := ParseLayout([]byte(text)); Word(err) != word {
			t.Errorf("%.80q: %v, want %s", text, err, word)
		}
	}
}

// A damaged, foreign or widely readable file is refused and stays as it is.
func TestLayoutDamagedFile(t *testing.T) {
	m := newMachine(t)
	for _, text := range []string{"", "{", `{"v":1,"rev":0,"updated":0,"workspaces":[]}`, `{"v":1,"rev":3,"updated":1,"workspaces":[],"x":1}`, strings.Repeat(" ", 4*MaxLayout+1)} {
		must(t, os.WriteFile(m.ls.file.path, []byte(text), 0o600))
		if _, err := m.ls.Load(); Word(err) != RefusedFailed {
			t.Errorf("%.40q: %v", text, err)
		}
		_, err := m.ls.Put(NoLayout, &Layout{V: 1}, time.Now(), nil)
		refusedAs(t, err, RefusedFailed)
		if b, _ := os.ReadFile(m.ls.file.path); string(b) != text {
			t.Fatal("a damaged file was changed")
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	must(t, os.WriteFile(m.ls.file.path, []byte(`{"v":1,"rev":1,"updated":1,"workspaces":[]}`), 0o600))
	must(t, os.Chmod(m.ls.file.path, 0o644))
	if _, err := m.ls.Load(); err == nil {
		t.Error("a file that others can read was used")
	}
	link := filepath.Join(m.dir, "link.json")
	must(t, os.Chmod(m.ls.file.path, 0o600))
	must(t, os.Symlink(m.ls.file.path, link))
	s, _ := NewLayoutStore(link)
	if _, err := s.Load(); err == nil {
		t.Error("a link was followed")
	}
}

const helperEnv = "FLEETVIEW_TEST_HELPER"

// TestHelperProcess is not a test: it is the second program of the two-process tests.
func TestHelperProcess(t *testing.T) {
	what, dir, _ := strings.Cut(os.Getenv(helperEnv), "|")
	if what == "" {
		t.Skip("only for the two-process tests")
	}
	name, _, _ := strings.Cut(what, "-")
	ls, err := NewLayoutStore(filepath.Join(dir, "layout.json"))
	must(t, err)
	us, err := NewUsageStore(filepath.Join(dir, "usage.json"))
	must(t, err)
	for i := range 20 {
		must(t, us.Add([]Use{{Day: today(), Model: "m", Calls: 1, TokensOut: 3}}, nil))
		for {
			l, err := ls.Load()
			must(t, err)
			n, err := Edit{Workspace: fmt.Sprintf("%s-%d", name, i), Title: name}.Apply(l)
			must(t, err)
			_, err = ls.Put(l.Tag(), n, time.Now(), nil)
			if err == nil {
				break
			}
			refusedAs(t, err, RefusedConflict)
		}
	}
}

func TestTwoProcessesLoseNothing(t *testing.T) {
	m := newMachine(t)
	var wg sync.WaitGroup
	for _, who := range []string{"one-", "two-", "three-"} {
		wg.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
			cmd.Env = append(os.Environ(), helperEnv+"="+who+"|"+m.dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %v\n%s", who, err, out)
			}
		})
	}
	wg.Wait()
	l, err := m.ls.Load()
	must(t, err)
	if len(l.Workspaces) != 60 || l.Rev != 60 {
		t.Errorf("%d workspaces after %d changes, want 60", len(l.Workspaces), l.Rev)
	}
	own := m.own()
	if len(own) != 1 || own[0].Calls != 60 || own[0].TokensOut != 180 || own[0].N != 60 {
		t.Errorf("use: %+v", own)
	}
	names, _ := os.ReadDir(m.dir)
	for _, n := range names {
		if strings.HasPrefix(n.Name(), ".fleet-view-") {
			t.Errorf("left behind: %s", n.Name())
		}
	}
}

func FuzzParseLayout(f *testing.F) {
	f.Add([]byte(`{"v":1,"rev":1,"updated":1,"workspaces":[{"id":"a","title":"A","state":"open","tabs":[{"id":"t","title":"T","state":"idle"}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := ParseLayout(b)
		if err != nil {
			return
		}
		again, _ := json.Marshal(l)
		if n, err := ParseLayout(again); err != nil || n.Tag() != l.Tag() {
			t.Fatalf("%q does not survive a round: %v", b, err)
		}
	})
}
