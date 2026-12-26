package hostapi

// hostapi_test.go -- files and chats between two machines, with devices that may not, that lie, that were removed, and with
// folders full of traps.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

var background = context.Background()

func sumOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (m *machine) get(to *machine, path string) (string, error) {
	var b bytes.Buffer
	_, _, err := m.client(to).Get(background, path, 1<<30, &b)
	return b.String(), err
}

func (m *machine) put(to *machine, path, expect, text string) error {
	_, err := m.client(to).Put(background, path, expect, int64(len(text)), strings.NewReader(text))
	return err
}

func TestFiles(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, FilesRead: true, FilesWrite: true})
	b.serve(false)
	big := strings.Repeat("0123456789abcdef", 10_000) // several frames
	b.file("src/main.go", big)
	b.file("empty", "")
	can, err := a.client(b).Abilities(background)
	must(t, err)
	if !slices.Equal(can.Can, []string{FilesRead, FilesWrite}) || len(can.Folders) != 1 || can.Folders[0].Name != "work" || can.Chats != nil {
		t.Fatalf("%+v", can)
	}
	list, more, err := a.client(b).List(background, "work")
	must(t, err)
	if more || len(list) != 2 || list[0].Name != "empty" || list[1].Kind != "folder" {
		t.Fatalf("%+v", list)
	}
	for path, want := range map[string]string{"work/src/main.go": big, "work/empty": ""} {
		if got, err := a.get(b, path); err != nil || got != want {
			t.Fatalf("%s: %d bytes, %v", path, len(got), err)
		}
	}
	must(t, a.put(b, "work/src/new.txt", "", big))
	refusedAs(t, a.put(b, "work/src/new.txt", "", "x"), RefusedExists)
	refusedAs(t, a.put(b, "work/src/new.txt", sumOf("something else"), "x"), RefusedChanged)
	refusedAs(t, a.put(b, "work/src/gone.txt", sumOf("x"), "x"), RefusedChanged)
	must(t, a.put(b, "work/src/new.txt", sumOf(big), "second"))
	if got, err := os.ReadFile(filepath.Join(b.work, "src", "new.txt")); err != nil || string(got) != "second" {
		t.Fatal(len(got), err)
	}
	refusedAs(t, a.put(b, "work/none/x", "", "x"), RefusedNotFound)
	_, err = a.get(b, "work/none")
	refusedAs(t, err, RefusedNotFound)
	_, _, err = a.client(b).Conversations(background)
	refusedAs(t, err, RefusedNotAllowed)
	left, _ := filepath.Glob(filepath.Join(b.work, "src", ".nexus-host-*"))
	if len(left) > 0 {
		t.Error("left behind:", left)
	}
	log := b.audits()
	if !strings.Contains(log, "done what=put") || strings.Contains(log, "main.go") || strings.Contains(log, b.work) {
		t.Errorf("audit: %s", log)
	}
}

// Every ability is a decision of its own, for the program and for one that does not keep to the rules of the client.
func TestOnlyWhatIsAllowed(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	b.file("x", "secret of b")
	ask := map[string]message{FilesRead: {T: "get", Path: "work/x"}, FilesWrite: {T: "put", Path: "work/y", Size: 1}, Chats: {T: "chats"}, Terminal: {T: "terminal", Rows: 1, Cols: 1}}
	b.allow(nil, Device{Device: a.pub, FilesRead: true})
	b.serve(false)
	for name, d := range map[string]Device{FilesRead: {FilesRead: true}, FilesWrite: {FilesWrite: true}, Chats: {Chats: true}, Terminal: {Terminal: true}} {
		d.Device = fleet.DeviceID(a.pub) // the id does as well as the key
		b.allow(nil, d)
		for other, q := range ask {
			l := b.raw(a)
			_, m, err := l.next()
			must(t, err)
			if name == Terminal { // the switch of the command line is off
				if m.T != "refused" || m.Word != RefusedNotAllowed {
					t.Fatalf("%+v", m)
				}
				_ = l.c.Close()
				continue
			}
			if m.T != "ready" || !slices.Equal(m.Can, []string{name}) {
				t.Fatalf("%s: %+v", name, m)
			}
			if other == name {
				_ = l.c.Close()
				continue
			}
			must(t, l.send(q))
			if _, m, err = l.next(); err != nil || m == nil || m.Word != RefusedNotAllowed {
				t.Errorf("a device with %s asked for %s: %+v %v", name, other, m, err)
			}
			_ = l.c.Close() // there is room for 16 sessions at once
		}
		_, err := c.client(b).Abilities(background) // a member without a line
		refusedAs(t, err, RefusedNotAllowed)
	}
	if _, err := os.Stat(filepath.Join(b.work, "y")); err == nil {
		t.Error("something was written")
	}
	// A folder without "write" is not written to, whatever the device may do.
	b.allow(func(a *Access) { a.Folders[0].Write = false }, Device{Device: a.pub, FilesWrite: true, FilesRead: true})
	refusedAs(t, a.put(b, "work/y", "", "x"), RefusedNotAllowed)
}

func TestTrapsInFolders(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, FilesRead: true, FilesWrite: true, Chats: true})
	b.serve(false)
	outside := filepath.Join(b.dir, "outside")
	must(t, os.MkdirAll(outside, 0o700))
	must(t, os.WriteFile(filepath.Join(outside, "f"), []byte("outside"), 0o600))
	b.file("in/f", "inside")
	b.file(".env", "K=1")
	b.file("sub/id_ed25519", "k")
	b.file(".git/config", "[core]")
	for _, p := range []string{"work/../outside/f", "work/in/../../outside/f", "/etc/passwd", "work//in/f", "work/./in", "../work/in/f", "outside/f",
		"work/in\\f", "work/in/f\x00", "work/in/f\n", "work/C:/x", "work/in/f:stream", "work/in/f.", "work/in/f ", "", "/", ".", "work/\u202ein", strings.Repeat("a/", 600) + "a"} {
		// The client refuses most of it itself, so ask past it.
		for _, q := range []message{{T: "get", Path: p}, {T: "ls", Path: p}, {T: "put", Path: p, Size: 1}, {T: "chat", Path: p}} {
			l := b.raw(a)
			_, _, err := l.next()
			must(t, err)
			must(t, l.send(q))
			_, m, err := l.next()
			if err != nil || m == nil || m.T != "refused" {
				t.Errorf("%s %q: %+v %v", q.T, p, m, err)
			}
			_ = l.c.Close() // there is room for 16 sessions at once
		}
	}
	for _, p := range []string{"work/.env", "work/sub/id_ed25519", "work"} {
		_, err := a.get(b, p)
		refusedAs(t, err, RefusedProtected)
	}
	for _, p := range []string{"work/.env.local", "work/.git/hooks", "work/.git/config", "work/.GIT/x", "work/git~1/x", "work/id_rsa"} {
		refusedAs(t, a.put(b, p, "", "x"), RefusedProtected)
	}
	list, _, err := a.client(b).List(background, "work")
	must(t, err)
	for _, e := range list {
		if e.Name == ".env" && e.Kind != "other" {
			t.Errorf("%+v", e)
		}
	}
	if runtime.GOOS == "windows" {
		return // links need a right there
	}
	must(t, os.Symlink(outside, filepath.Join(b.work, "way")))
	must(t, os.Symlink(filepath.Join(outside, "f"), filepath.Join(b.work, "file")))
	must(t, os.Symlink("in", filepath.Join(b.work, "loop"))) // stays inside, and is refused all the same
	must(t, os.Symlink(filepath.Join(outside, "f"), filepath.Join(b.chats, "c.json")))
	for _, p := range []string{"work/way/f", "work/file", "work/loop/f"} {
		_, err := a.get(b, p)
		refusedAs(t, err, RefusedProtected)
		if err := a.put(b, p, sumOf("outside"), "x"); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	refusedAs(t, a.put(b, "work/way/new", "", "x"), RefusedProtected)
	if e, _ := os.ReadDir(outside); len(e) != 1 {
		t.Error("something was written outside")
	}
	if chats, _, err := a.client(b).Conversations(background); err != nil || len(chats) != 0 {
		t.Errorf("%+v %v", chats, err)
	}
	_, _, _, err = a.client(b).Conversation(background, "agent/c.json")
	refusedAs(t, err, RefusedProtected)
}

func TestHostileSender(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(func(a *Access) { a.MaxFileMiB = 1 }, Device{Device: a.pub, FilesRead: true, FilesWrite: true})
	b.serve(false)
	refusedAs(t, a.put(b, "work/big", "", strings.Repeat("x", 1<<20+1)), RefusedTooLarge)
	upload := func(size int64, frames ...func(l *link) error) string {
		t.Helper()
		l := b.raw(a)
		defer l.c.Close()
		_, _, err := l.next()
		must(t, err)
		must(t, l.send(message{T: "put", Path: "work/f", Size: size}))
		if _, m, err := l.next(); err != nil || m.T != "go" {
			return m.Word
		}
		for _, f := range frames {
			_ = f(l)
		}
		_, m, err := l.next()
		if err != nil || m == nil {
			t.Fatal(m, err)
		}
		return m.Word
	}
	data := func(s string) func(*link) error { return func(l *link) error { return l.write('D', []byte(s)) } }
	done := func(sum string) func(*link) error {
		return func(l *link) error { return l.send(message{T: "done", Sum: sum}) }
	}
	raw := func(b ...byte) func(*link) error { return func(l *link) error { _, err := l.c.Write(b); return err } }
	for name, got := range map[string]string{
		"more than said:" + RefusedTooLarge:              upload(3, data("abcd"), done(sumOf("abcd"))),
		"less than said:" + RefusedDamaged:               upload(5, data("abcd"), done(sumOf("abcd"))),
		"wrong hash:" + RefusedDamaged:                   upload(4, data("abcd"), done(sumOf("abce"))),
		"negative size:" + RefusedMalformed:              upload(-1),
		"another message in between:" + RefusedMalformed: upload(4, func(l *link) error { return l.send(message{T: "get", Path: "work/f"}) }),
		"huge frame:" + RefusedTooLarge:                  upload(4, raw('D', 0xff, 0xff, 0xff, 0xff)),
		"huge message:" + RefusedTooLarge:                upload(4, raw('J', 0x7f, 0xff, 0xff, 0xff)),
		"unknown kind:" + RefusedMalformed:               upload(4, raw('X', 0, 0, 0, 1, 'x')),
		"no JSON:" + RefusedMalformed:                    upload(4, raw('J', 0, 0, 0, 1, '{')),
		"unknown field:" + RefusedMalformed:              upload(4, raw(append([]byte{'J', 0, 0, 0, 18}, `{"t":"done","x":1}`...)...)),
	} {
		if _, want, _ := strings.Cut(name, ":"); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	// One that leaves in the middle leaves nothing behind.
	l := b.raw(a)
	_, _, err := l.next()
	must(t, err)
	must(t, l.send(message{T: "put", Path: "work/f", Size: 100}))
	_, _, err = l.next()
	must(t, err)
	must(t, l.write('D', []byte("abc")))
	_ = l.c.Close()
	eventually(t, "the folder is empty", func() bool { e, _ := os.ReadDir(b.work); return len(e) == 0 })
	if got, err := a.get(b, "work/f"); got != "" || Word(err) != RefusedNotFound {
		t.Error(got, err)
	}
}

// Many uploads for one name: exactly one wins, and what is there is whole.
func TestUploadsAtTheSameMoment(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, FilesRead: true, FilesWrite: true})
	b.serve(false)
	race := func(first rune, expect string, word string) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make([]error, maxPerDevice)
		for i := range errs {
			wg.Go(func() { errs[i] = a.put(b, "work/f", expect, strings.Repeat(string(first+rune(i)), 100_000)) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			if err == nil {
				won++
			} else if Word(err) != word {
				t.Error(err)
			}
		}
		got, err := os.ReadFile(filepath.Join(b.work, "f"))
		if won != 1 || err != nil || len(got) != 100_000 || bytes.Count(got, got[:1]) != len(got) {
			t.Fatalf("%d won, %d bytes, %v", won, len(got), err)
		}
	}
	race('a', "", RefusedExists)
	now, _ := os.ReadFile(filepath.Join(b.work, "f"))
	b.mu.Lock()
	b.said = nil
	b.mu.Unlock()
	eventually(t, "the sessions are closed", func() bool { l, _, _ := b.list.Open(); return len(l) == 0 })
	// Other letters: an upload of what is there already would leave the expected version in place, and a second one could win.
	race('A', sumOf(string(now)), RefusedChanged)
}

func TestChats(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	b.allow(nil, Device{Device: a.pub, Chats: true})
	b.serve(false)
	key := "ghp_" + strings.Repeat("aB3dE6gH9j", 4)[:36]
	must(t, os.Mkdir(filepath.Join(b.chats, "p"), 0o700))
	must(t, os.WriteFile(filepath.Join(b.chats, "p", "one.json"), []byte(`{"title":"First \u001b[2J","messages":[{"role":"system","content":"hidden rules"},
		{"role":"user","content":"use `+key+` please"},{"role":"assistant","content":"done"}]}`), 0o600))
	must(t, os.WriteFile(filepath.Join(b.chats, "note.txt"), []byte("no chat"), 0o600))
	list, _, err := a.client(b).Conversations(background)
	must(t, err)
	if len(list) != 1 || list[0].Name != "agent/p/one.json" {
		t.Fatalf("%+v", list)
	}
	title, msgs, more, err := a.client(b).Conversation(background, list[0].Name)
	must(t, err)
	if more || len(msgs) != 2 || strings.ContainsRune(title, 0x1b) || strings.Contains(msgs[0].Text, key) || !strings.Contains(msgs[0].Text, "please") {
		t.Fatalf("%q %+v", title, msgs)
	}
	_, _, _, err = a.client(b).Conversation(background, "agent/note.txt")
	refusedAs(t, err, RefusedFailed)
	_, _, err = a.client(b).List(background, "agent") // chats are no files
	refusedAs(t, err, RefusedNotAllowed)
}

func TestStrangersAndRemovedDevices(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	stranger := newMachine(t)
	line := func(m *machine) Device { return Device{Device: m.pub, FilesRead: true, FilesWrite: true} }
	b.allow(nil, line(a), line(c), line(stranger)) // a line in the file is not enough
	b.serve(false)
	l := b.raw(stranger)
	if _, m, err := l.next(); err != nil || m.Word != RefusedNotMember {
		t.Fatalf("%+v %v", m, err)
	}
	// c is in the middle of an upload when a removes it.
	l = b.raw(c)
	_, _, err := l.next()
	must(t, err)
	must(t, l.send(message{T: "put", Path: "work/f", Size: 100}))
	_, _, err = l.next()
	must(t, err)
	must(t, l.write('D', []byte("abc")))
	from := time.Now()
	a.op(fleet.KindRemove, c.pub, b)
	_, m, err := l.next()
	if err != nil || m.Word != RefusedRemoved || time.Since(from) > 5*time.Second {
		t.Fatalf("%+v %v after %s", m, err, time.Since(from))
	}
	l = b.raw(c)
	if _, m, err := l.next(); err != nil || m.Word != RefusedRemoved {
		t.Fatalf("%+v %v", m, err)
	}
	_, err = a.client(c).Abilities(background) // and nothing is asked of a removed machine
	refusedAs(t, err, RefusedRemoved)
	eventually(t, "nothing is left", func() bool { e, _ := os.ReadDir(b.work); return len(e) == 0 })
}

// slow starts an upload that waits in the middle.
func (m *machine) slow(from *machine) *link {
	m.t.Helper()
	l := m.raw(from)
	_, _, err := l.next()
	must(m.t, err)
	must(m.t, l.send(message{T: "put", Path: "work/slow" + sumOf(time.Now().String())[:8], Size: 100}))
	if _, g, err := l.next(); err != nil || g.T != "go" {
		m.t.Fatalf("%+v %v", g, err)
	}
	return l
}

func TestSeeAndEndSessions(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	if n, err := b.list.End("all"); err == nil {
		t.Error("nothing runs, and ended", n)
	}
	b.allow(nil, Device{Device: a.pub, FilesRead: true, FilesWrite: true})
	stop := b.serve(false)
	one, two := b.slow(a), b.slow(a)
	list, running, err := b.list.Open()
	must(t, err)
	if !running || len(list) != 2 || list[0].Device != a.pub || list[0].Ability != FilesWrite || list[0].Folder != "work" {
		t.Fatalf("%+v", list)
	}
	if n, err := b.list.End("zzzz"); err == nil {
		t.Error("ended", n)
	}
	n, err := b.list.End(list[0].ID)
	if err != nil || n != 1 || !b.list.Gone(10*time.Second) {
		t.Fatal(n, err)
	}
	if _, m, err := one.next(); err != nil || m.Word != RefusedEnded {
		t.Fatalf("%+v %v", m, err)
	}
	if l, _, _ := b.list.Open(); len(l) != 1 || l[0].ID != list[1].ID {
		t.Fatalf("%+v", l)
	}
	// Taking the ability away ends it too.
	b.allow(nil, Device{Device: a.pub, FilesRead: true})
	if _, m, err := two.next(); err != nil || m.Word != RefusedNotAllowed {
		t.Fatalf("%+v %v", m, err)
	}
	// Too many at once.
	b.allow(nil, Device{Device: a.pub, FilesRead: true, FilesWrite: true})
	eventually(t, "both are gone", func() bool { l, _, _ := b.list.Open(); return len(l) == 0 })
	for range maxPerDevice {
		b.slow(a)
	}
	refusedAs(t, a.put(b, "work/more", "", "x"), RefusedBusy)
	// A second server with the same list is refused; when the first ends, its list is not believed any more.
	if _, err := b.list.hold(); err == nil {
		t.Error("two servers")
	}
	stop()
	if l, running, err := b.list.Open(); running || len(l) != 0 || err != nil {
		t.Error(l, running, err)
	}
}

func TestAccessFile(t *testing.T) {
	m := newMachine(t)
	id := strings.Repeat("ab", 32)
	home, err := os.UserHomeDir()
	must(t, err)
	load := func(text string) error {
		t.Helper()
		must(t, os.WriteFile(m.accessFile(), []byte(text), 0o600))
		_, err := AccessFile{File: m.accessFile(), Protected: []string{filepath.Join(m.dir, "identity.key")}}.Load()
		return err
	}
	q := func(p string) string { return strings.ReplaceAll(p, `\`, `\\`) }
	must(t, load(`{"v":1,"devices":[{"device":"`+id+`","files_read":true}],"folders":[{"name":"w","path":"`+q(m.work)+`"}]}`))
	for name, text := range map[string]string{
		"empty": "", "no JSON": "{", "no version": `{"devices":[]}`,
		"a word that does not exist": `{"v":1,"devices":[{"device":"` + id + `","file_write":true}]}`,
		"a label":                    `{"v":1,"devices":[{"device":"work"}]}`,
		"a device twice":             `{"v":1,"devices":[{"device":"` + id + `"},{"device":"` + fleet.DeviceID(id) + `"}]}`,
		"a relative folder":          `{"v":1,"devices":[],"folders":[{"name":"w","path":"work"}]}`,
		"a folder that is missing":   `{"v":1,"devices":[],"folders":[{"name":"w","path":"` + q(filepath.Join(m.dir, "none")) + `"}]}`,
		"a name with a slash":        `{"v":1,"devices":[],"folders":[{"name":"a/b","path":"` + q(m.work) + `"}]}`,
		"a name twice":               `{"v":1,"devices":[],"folders":[{"name":"w","path":"` + q(m.work) + `"},{"name":"w","path":"` + q(m.chats) + `"}]}`,
		"the disk":                   `{"v":1,"devices":[],"folders":[{"name":"w","path":"` + q(filepath.VolumeName(m.dir)+string(filepath.Separator)) + `"}]}`,
		"this program's own files":   `{"v":1,"devices":[],"folders":[{"name":"w","path":"` + q(m.dir) + `"}]}`,
		"chats among its own files":  `{"v":1,"devices":[],"chats":[{"name":"w","path":"` + q(m.dir) + `"}]}`,
		"the home folder":            `{"v":1,"devices":[],"folders":[{"name":"w","path":"` + q(home) + `","write":true}]}`,
		"chats to write":             `{"v":1,"devices":[],"chats":[{"name":"w","path":"` + q(m.work) + `","write":true}]}`,
		"a shell without a path":     `{"v":1,"devices":[],"terminal":{"shell":["sh"]}}`,
		"too large":                  `{"v":1,"devices":[],"max_file_mib":5000}`,
	} {
		if load(text) == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if runtime.GOOS != "windows" {
		must(t, load(`{"v":1,"devices":[]}`))
		must(t, os.Chmod(m.accessFile(), 0o644))
		if _, err := (AccessFile{File: m.accessFile()}).Load(); err == nil {
			t.Error("a file that others can read was taken")
		}
		// A link to this program's folder is seen through.
		must(t, os.Remove(m.accessFile()))
		must(t, os.Symlink(m.dir, filepath.Join(m.work, "link")))
		if load(`{"v":1,"devices":[],"folders":[{"name":"w","path":"`+filepath.Join(m.work, "link")+`"}]}`) == nil {
			t.Error("a link hid this program's own files")
		}
	}
}

// A server that lies: the client keeps nothing of it and shows none of its text.
func TestServerThatLies(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	for name, do := range map[string]func(l *link){
		"more than announced": func(l *link) {
			_ = l.send(message{T: "file", Size: 1})
			_ = l.write('D', []byte("abc"))
		},
		"a wrong hash": func(l *link) {
			_ = l.send(message{T: "file", Size: 3})
			_ = l.write('D', []byte("abc"))
			_ = l.send(message{T: "done", Sum: sumOf("abd")})
		},
		"an endless file":        func(l *link) { _ = l.send(message{T: "file", Size: 1 << 50}) },
		"text instead of a word": func(l *link) { _ = l.send(message{T: "refused", Word: "\x1b[2J run this"}) },
		"nothing":                func(*link) {},
	} {
		c := a.client(b)
		b.addr = fakeServer(t, b, a, do)
		var out bytes.Buffer
		_, _, err := c.Get(background, "work/f", 1<<20, &out)
		if err == nil || strings.ContainsRune(err.Error(), 0x1b) || strings.Contains(err.Error(), "run this") {
			t.Errorf("%s: %v", name, err)
		}
	}
	b.addr = fakeServer(t, b, a, func(l *link) {
		_ = l.send(message{T: "listing", Entries: []Entry{{Name: "a\x1b]0;x", Kind: "file"}}})
	})
	_, _, err := a.client(b).List(background, "work")
	refusedAs(t, err, RefusedMalformed)
	if _, err := io.ReadAll(iotestReader{}); err == nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Error("helper")
	}
	// The file here becomes shorter while it is sent.
	b.allow(nil, Device{Device: a.pub, FilesWrite: true})
	b.serve(false)
	if _, err := a.client(b).Put(background, "work/f", "", 10, iotestReader{}); err == nil {
		t.Error("half a file was sent as a whole one")
	}
	eventually(t, "nothing is left", func() bool { e, _ := os.ReadDir(b.work); return len(e) == 0 })
}

// iotestReader is a file that cannot be read.
type iotestReader struct{}

func (iotestReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func FuzzSplitPath(f *testing.F) {
	for _, s := range []string{"work/a", "work", "../a", "work/..", "a//b", "a/b:c", "a\\b", "work/a.", "work/CON"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		name, rest, err := splitPath(p)
		if err != nil {
			return
		}
		if name == "" || !filepath.IsLocal(filepath.FromSlash(rest)) || strings.Contains("/"+rest+"/", "/../") || strings.ContainsAny(p, "\\:\x00\n") {
			t.Fatalf("%q -> %q %q", p, name, rest)
		}
	})
}
