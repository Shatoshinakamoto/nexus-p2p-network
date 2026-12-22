package teleport

// receipt_test.go -- the receipt and what the sending machine does with it: the note, the second look at the checkout,
// receipts that are forged or used twice. And the log: damaged, full, read and written by several programs at once.

import (
	"context"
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

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// move packs repo, unpacks it on b, and returns the receipt.
func move(t *testing.T, a, b *machine, o Options) *Receipt {
	t.Helper()
	_, raw := pack(t, a, o)
	arr := mustUnpack(t, b.receiver(), raw)
	return &arr.Receipt
}

func TestSettle(t *testing.T) {
	ms := newFleet(t, 3)
	a, b, c := ms[0], ms[1], ms[2]
	ctx, now := context.Background(), time.Now()
	repo := small(t, a.dir)
	note := repo + ".MOVED.txt"

	// Unchanged: marked as moved, and nothing in the checkout is touched.
	r := move(t, a, b, options(a, b, repo))
	before := snapshot(t, repo, true)
	s, err := Settle(ctx, a.log, r, a.pub, "work", now)
	if err != nil || s.State != StateMoved || s.Note != note || s.Folder != repo {
		t.Fatalf("%+v %v", s, err)
	}
	text, err := os.ReadFile(note)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{repo, `folder "project"`, short(b.pub) + " (work)", "Nothing was deleted here"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the note lacks %q:\n%s", want, text)
		}
	}
	if snapshot(t, repo, true) != before {
		t.Fatal("the old checkout was changed")
	}
	if rec, _ := a.log.Find(r.PackID, WayOut); rec.State != StateMoved || rec.Receipt == nil || rec.Note != note {
		t.Fatalf("log: %+v", rec)
	}
	// The same receipt again changes nothing, also when the checkout lives again.
	remove(t, a.dir, "project.MOVED.txt")
	if s, err := Settle(ctx, a.log, r, a.pub, "", now); err != nil || s.State != StateMoved || s.Why == "" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := os.Stat(note); err == nil {
		t.Fatal("an old receipt wrote a new note")
	}

	// Changed after it was packed: not moved, no note.
	changes := map[string]func(){
		"a changed file":   func() { put(t, repo, "README.md", "one\ntwo\nthree\n") },
		"a new file":       func() { put(t, repo, "later.txt", "1\n") },
		"a commit":         func() { commit(t, repo, "later") },
		"another branch":   func() { tgit(t, repo, "switch", "-q", "-c", "later") },
		"the file is back": func() { tgit(t, repo, "checkout", "-q", "--", ".") },
	}
	if canLink(t) {
		changes["a link was put in"] = func() { _ = os.Symlink("README.md", filepath.Join(repo, "l")) }
	}
	for name, change := range changes {
		tgit(t, repo, "switch", "-q", "-C", "main")
		_ = os.Remove(filepath.Join(repo, "l"))
		put(t, repo, "README.md", name+"\n")
		r := move(t, a, b, options(a, b, repo))
		change()
		s, err := Settle(ctx, a.log, r, a.pub, "", now)
		if err != nil || s.State != StateDiverged || s.Note != "" || s.Why == "" {
			t.Errorf("%s: %+v %v", name, s, err)
		}
		if _, err := os.Stat(note); err == nil {
			t.Fatalf("%s: a note was written", name)
		}
	}
	_ = os.Remove(filepath.Join(repo, "l"))

	// What the person left out does not count as a change, and the note names it. A note that is there stays.
	put(t, repo, "mine only.txt", "1\n")
	put(t, a.dir, "project.MOVED.txt", "an older note\n")
	o := options(a, b, repo)
	o.LeaveOut = []string{"mine only.txt"}
	r = move(t, a, b, o)
	put(t, repo, "mine only.txt", "2\n")
	s, err = Settle(ctx, a.log, r, a.pub, "", now)
	if err != nil || s.State != StateMoved || s.Note != repo+".MOVED-2.txt" {
		t.Fatalf("%+v %v", s, err)
	}
	if text, _ := os.ReadFile(s.Note); !strings.Contains(string(text), "mine only.txt") {
		t.Fatalf("note: %s", text)
	}
	if text, _ := os.ReadFile(note); string(text) != "an older note\n" {
		t.Fatal("the older note was overwritten")
	}

	// Receipts that are not what they say.
	r = move(t, a, b, options(a, b, small(t, t.TempDir())))
	for name, tc := range map[string]struct {
		word   string
		change func(r *Receipt)
	}{
		"another folder":    {RefusedForged, func(r *Receipt) { r.Folder = "elsewhere" }},
		"another pack":      {RefusedForged, func(r *Receipt) { r.PackID = newID(t) }},
		"another signature": {RefusedForged, func(r *Receipt) { r.Sig = strings.Repeat("0", 128) }},
		"signed by another member": {RefusedForged, func(r *Receipt) {
			*r = signReceipt(c.key, &Manifest{PackID: r.PackID, From: r.From, To: c.pub}, r.Digest, r.Folder, now)
		}},
		"signed by a member, naming the receiver": {RefusedForged, func(r *Receipt) {
			*r = signReceipt(c.key, &Manifest{PackID: r.PackID, From: r.From, To: r.To}, r.Digest, r.Folder, now)
		}},
		"for another manifest": {RefusedForged, func(r *Receipt) {
			*r = signReceipt(b.key, &Manifest{PackID: r.PackID, From: r.From, To: r.To}, strings.Repeat("0", 64), r.Folder, now)
		}},
		"for a pack nobody made": {RefusedFailed, func(r *Receipt) {
			*r = signReceipt(b.key, &Manifest{PackID: newID(t), From: r.From, To: r.To}, r.Digest, r.Folder, now)
		}},
		"a folder with a path": {RefusedMalformed, func(r *Receipt) {
			*r = signReceipt(b.key, &Manifest{PackID: r.PackID, From: r.From, To: r.To}, r.Digest, "../../x", now)
		}},
		"no time": {RefusedMalformed, func(r *Receipt) { r.At = "yesterday" }},
	} {
		x := *r
		tc.change(&x)
		_, err := Settle(ctx, a.log, &x, a.pub, "", now)
		if Word(err) != tc.word {
			t.Errorf("%s: %v", name, err)
		}
	}
	if rec, _ := a.log.Find(r.PackID, WayOut); rec.State != StatePacked {
		t.Fatalf("a false receipt changed the log: %+v", rec)
	}
	good, _ := json.Marshal(r)
	if _, err := ParseReceipt(good); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "{}", "null", "[]", string(good) + "{}", strings.Replace(string(good), "{", `{"x":1,`, 1), string(good) + strings.Repeat(" ", MaxReceipt)} {
		if _, err := ParseReceipt([]byte(text)); Word(err) != RefusedMalformed {
			t.Errorf("%.40q: %v", text, err)
		}
	}
	// The checkout is gone: said, and the log stays as it was.
	rec, _ := a.log.Find(r.PackID, WayOut)
	if err := os.RemoveAll(rec.Folder); err != nil {
		t.Fatal(err)
	}
	if s, err := Settle(ctx, a.log, r, a.pub, "", now); err == nil && s.State != StateDiverged {
		t.Fatalf("%+v", s)
	}
}

// Several runs settle the same receipt at once ("send" and a person's "confirm"): each gets an answer, and the log names a
// note that is there.
func TestSettleAtOnce(t *testing.T) {
	ms := newFleet(t, 2)
	a, b := ms[0], ms[1]
	r := move(t, a, b, options(a, b, small(t, a.dir)))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if s, err := Settle(context.Background(), a.log, r, a.pub, "", time.Now()); err != nil || s.State != StateMoved {
				t.Errorf("%+v %v", s, err)
			}
		})
	}
	wg.Wait()
	rec, err := a.log.Find(r.PackID, WayOut)
	if err != nil || rec.State != StateMoved {
		t.Fatalf("%+v %v", rec, err)
	}
	if _, err := os.Stat(rec.Note); err != nil {
		t.Fatal(err)
	}
}

// entry fills in the ids of a log entry that a test does not care about.
func entry(r Record) Record {
	r.Peer, r.Head, r.Digest = strings.Repeat("a", 64), strings.Repeat("b", 40), strings.Repeat("c", 64)
	return r
}

// asLog is a log file with these entries.
func asLog(rs ...Record) string {
	b, err := json.Marshal(logFile{Schema: logSchema, Records: rs})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestLogRules(t *testing.T) {
	isolate(t)
	m := newMachine(t)
	now := time.Now()
	rec := func(i int, expires time.Time) Record {
		return entry(Record{PackID: fmt.Sprintf("%032x", i), Way: WayIn, State: StateUnpacked, Expires: expires.UTC().Format(time.RFC3339)})
	}
	if err := m.log.add(rec(1, now.Add(time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	refusedAs(t, m.log.add(rec(1, now.Add(time.Hour)), now), RefusedReplay)
	out := rec(1, now)
	out.Way = WayOut // the same id in the other direction is another thing: two checkouts of one person on one machine
	if err := m.log.add(out, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(m.dir, "teleport-log.json")
	if st, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatal("the log is open to others", err)
	}

	// Full: an entry whose pack has run out makes room; one that is still valid never does.
	full := logFile{Schema: logSchema}
	for i := range maxRecords {
		full.Records = append(full.Records, rec(i+10, now.Add(time.Hour)))
	}
	write := func(v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(full)
	refusedAs(t, m.log.add(rec(1, now), now), RefusedFailed)
	full.Records[7] = rec(99999, now.Add(-time.Hour))
	write(full)
	if err := m.log.add(rec(1, now), now); err != nil {
		t.Fatal(err)
	}
	if rs, _ := m.log.Records(); len(rs) != maxRecords || rs[7].PackID != full.Records[8].PackID {
		t.Fatal("the wrong entry went")
	}

	// Damaged, too large, of another kind, a link, open to others: refused, never started again from nothing.
	for name, text := range map[string]string{"empty": "", "cut": `{"schema":"nexus-teleport-log/1","rec`, "other schema": `{"schema":"x","records":[]}`, "more fields": `{"schema":"nexus-teleport-log/1","records":[],"x":1}`,
		"large":        `{"schema":"nexus-teleport-log/1","records":[]}` + strings.Repeat(" ", maxLogBytes),
		"a short id":   strings.Replace(asLog(rec(1, now)), strings.Repeat("a", 64), "aa", 1),
		"no direction": strings.Replace(asLog(rec(1, now)), `"way":"in"`, `"way":""`, 1)} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := m.log.Records(); Word(err) != RefusedFailed || err == nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := m.log.add(rec(1, now), now); err == nil {
			t.Errorf("%s: written over", name)
		}
	}
	if runtime.GOOS != "windows" {
		write(logFile{Schema: logSchema})
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := m.log.Records(); err == nil {
			t.Error("a log that others can read is used")
		}
		if err := os.Rename(path, path+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".real", path); err != nil {
			t.Fatal(err)
		}
		if _, err := m.log.Records(); err == nil {
			t.Error("a link is followed")
		}
	}
	if _, err := NewLog(""); err == nil {
		t.Error("a log without a name")
	}
}

// TestLogTurns: a reader waits while another program has the log, and a look at a log that is not there makes no file.
func TestLogTurns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.json")
	l, err := NewLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := l.Records(); err != nil || len(rs) != 0 || len(listing(t, filepath.Dir(path))) != 0 {
		t.Fatalf("%v %v, files: %q", rs, err, listing(t, filepath.Dir(path)))
	}
	now := time.Now()
	if err := l.add(entry(Record{PackID: strings.Repeat("1", 32), Way: WayIn, State: StateUnpacked}), now); err != nil {
		t.Fatal(err)
	}
	unlock, err := fleet.LockFile(path+".lock", 0)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan int)
	go func() {
		rs, err := l.Records()
		if err != nil {
			t.Error(err)
		}
		read <- len(rs)
	}()
	select {
	case <-read:
		t.Fatal("the log was read while another program had it")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	if n := <-read; n != 1 {
		t.Fatalf("%d entries", n)
	}
}

// TestLogTwoProcesses lets several processes write one log at once: no entry is lost, and every pack id gets in once.
func TestLogTwoProcesses(t *testing.T) {
	const each = 25
	if path := os.Getenv("TELEPORT_TEST_LOG"); path != "" { // this is one of the processes
		l, err := NewLog(path)
		if err != nil {
			t.Fatal(err)
		}
		mine := 0
		for i := range each {
			now := time.Now()
			// Its own id, and one that every process tries.
			own := entry(Record{PackID: fmt.Sprintf("%016x%016x", os.Getpid(), i), Way: WayIn, State: StateUnpacking, Expires: now.Add(time.Hour).UTC().Format(time.RFC3339)})
			if err := l.add(own, now); err != nil {
				t.Fatal(err)
			}
			if err := l.edit(own.PackID, WayIn, func(r *Record) { r.State = StateUnpacked }); err != nil {
				t.Fatal(err)
			}
			shared := own
			shared.PackID = fmt.Sprintf("%032x", i)
			switch err := l.add(shared, now); Word(err) {
			case "":
				mine++
			case RefusedReplay:
			default:
				t.Fatal(err)
			}
		}
		fmt.Printf("shared=%d\n", mine)
		return
	}
	path := filepath.Join(t.TempDir(), "log.json")
	const procs = 3
	type result struct {
		out []byte
		err error
	}
	results := make(chan result, procs)
	for range procs {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLogTwoProcesses$")
		cmd.Env = append(os.Environ(), "TELEPORT_TEST_LOG="+path)
		go func() {
			out, err := cmd.CombinedOutput()
			results <- result{out, err}
		}()
	}
	won := 0
	for range procs {
		r := <-results
		if r.err != nil {
			t.Fatalf("%v: %s", r.err, r.out)
		}
		n := 0
		if _, err := fmt.Sscanf(string(r.out), "shared=%d", &n); err != nil {
			t.Fatalf("%v: %s", err, r.out)
		}
		won += n
	}
	l, _ := NewLog(path)
	rs, err := l.Records()
	if err != nil || len(rs) != procs*each+each || won != each {
		t.Fatalf("%d entries, %d shared ids won, %v", len(rs), won, err)
	}
	for _, r := range rs {
		if r.PackID[:16] != strings.Repeat("0", 16) && r.State != StateUnpacked {
			t.Fatalf("a change was lost: %+v", r)
		}
	}
}
