package fleetci

// hostile_test.go -- who may ask, for what, and what an asker believes.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

// everywhere is a loopback listener that says it listens for everybody.
type everywhere struct{ net.Listener }

func (everywhere) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero, Port: 1} }

func TestOnlyMembers(t *testing.T) {
	ms := newFleet(t, 3)
	ran := filepath.Join(ms[0].dir, "ran")
	g := serve(t, ms[0], config(t, map[string]Check{"slow": sh("sleep 20"), "touch": sh("touch " + ran)}))
	dir := repo(t)

	// A stranger that made a fleet of its own with the runner in it.
	stranger := newMachine(t)
	stranger.op(fleet.KindAdd, stranger.pub, "home")
	stranger.op(fleet.KindAdd, ms[0].pub, "home")
	c := g.client(stranger)
	_, err := c.Look(bg())
	refusedAs(t, err, teleport.RefusedNotMember)
	_, err = g.send(stranger, dir, "touch")
	refusedAs(t, err, teleport.RefusedNotMember)
	_, err = c.List(bg())
	refusedAs(t, err, teleport.RefusedNotMember)
	refusedAs(t, c.Cancel(bg(), strings.Repeat("ab", 16)), teleport.RefusedNotMember)

	// One device runs a job, the other one waits. Both are removed: the running one ends, the waiting one never starts.
	run := g.background(ms[1], dir, "slow")
	run.until(t, StateRunning)
	wait := g.background(ms[2], dir, "touch")
	wait.until(t, StateQueued)
	ms[0].op(fleet.KindRemove, ms[2].pub, "")
	ms[0].op(fleet.KindRemove, ms[1].pub, "")
	for _, s := range []*sent{run, wait} {
		if r, err := s.end(t); err == nil && r.State != StateRefused {
			t.Fatalf("a removed device got %+v", r)
		}
		eventually(t, "the job of a removed device is over", func() bool {
			r := g.r.store.result(s.Job)
			return r != nil && r.State == StateRefused
		})
	}
	_, err = g.client(ms[1]).Look(bg())
	refusedAs(t, err, teleport.RefusedRemoved)
	_, err = g.client(ms[1]).Follow(bg(), ms[1].asks(), run.Job)
	refusedAs(t, err, teleport.RefusedRemoved)
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("a job of a removed device was started")
	}
}

// TestMemberIsAskedRightBeforeTheStart removes the device at the one moment that neither the connection nor tend sees.
func TestMemberIsAskedRightBeforeTheStart(t *testing.T) {
	ms := newFleet(t, 2)
	ran := filepath.Join(ms[0].dir, "ran")
	g := serve(t, ms[0], config(t, map[string]Check{"touch": sh("touch " + ran)}))
	_, a := g.job(ms[1], repo(t), "touch")
	if err := os.Mkdir(g.r.store.at(a.Job), 0o700); err != nil {
		t.Fatal(err)
	}
	ms[0].op(fleet.KindRemove, ms[1].pub, "")
	if err := g.r.enqueue(Job{Ask: a.Ask}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "refused", func() bool {
		r := g.r.store.result(a.Job)
		return r != nil && r.State == StateRefused && r.Started == ""
	})
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("it was started")
	}
}

func TestOnlyTheOwnersChecks(t *testing.T) {
	ms := newFleet(t, 2)
	g := serve(t, ms[0], config(t, map[string]Check{"good": sh("true")}))
	dir, ran := repo(t), filepath.Join(ms[0].dir, "ran")
	p, a := g.job(ms[1], dir, "good")
	for _, name := range []string{"other", "", "good;touch " + ran, "good\ntouch " + ran, "$(touch " + ran + ")", "../good", "good\x00", "-c", "GOOD", "good ", "`touch " + ran + "`"} {
		b := a
		b.Check = name
		_, was, err := g.client(ms[1]).Send(bg(), ms[1].asks(), p, b)
		refusedAs(t, err, RefusedCheck)
		if was {
			t.Errorf("%q: a refused job counts as sent", name)
		}
	}
	// There is no field for a command, an argument or a variable, and a job id is never taken for a path.
	id := strings.Repeat("ab", 16)
	for _, line := range []string{`{"t":"run","job":"` + id + `","check":"good","steps":[["touch","` + ran + `"]]}`, `{"t":"run","job":"` + id + `","check":"good","env":{"A":"b"}}`,
		`{"t":"run","check":"good","job":"../../x"}`, `{"t":"run","check":"good"}`, `{"t":"exec"}`, `{}`, `[]`, `{"t":"offer"}{"t":"offer"}`, strings.Repeat("a", 5000)} {
		refusedAs(t, g.raw(ms[1], line), teleport.RefusedMalformed)
	}
	refusedAs(t, g.raw(ms[1], `{"t":"follow","job":"../../x"}`), RefusedNoJob)
	if _, err := os.Stat(ran); err == nil || len(g.r.store.ids()) != 0 || strings.Contains(g.audited(), "touch") {
		t.Fatalf("something of a refused job is here: %v\n%s", g.r.store.ids(), g.audited())
	}
	if len(ms[1].asks().Asks()) != 0 {
		t.Error("asks that were refused are kept")
	}
	o, err := g.client(ms[1]).Look(bg())
	if err != nil || !o.Has("good") || o.Has("other") {
		t.Fatalf("offer: %+v %v", o, err)
	}
	if b, _ := json.Marshal(o); strings.Contains(string(b), `"sh"`) {
		t.Error("the offer shows the commands")
	}
}

// raw sends one line of the test's own and returns the refusal.
func (g *rig) raw(m *machine, line string) error {
	g.t.Helper()
	l, done, err := g.client(m).session(bg())
	if err != nil {
		g.t.Fatal(err)
	}
	defer done()
	if _, err := l.w.Write([]byte(line + "\n")); err != nil {
		g.t.Fatal(err)
	}
	_, err = l.next()
	return err
}

func TestPackMustBeTheJob(t *testing.T) {
	ms := newFleet(t, 3)
	g := serve(t, ms[0], config(t, map[string]Check{"good": sh("true"), "small": {Steps: [][]string{{"true"}}, MaxDiskMB: 1}}))
	dir := repo(t)
	send := func(m *machine, p *teleport.Pack, a Asked) error {
		_, _, err := g.client(m).Send(bg(), m.asks(), p, a)
		return err
	}
	p, a := g.job(ms[1], dir, "good")
	other := a
	other.Job = strings.Repeat("ab", 16)
	refusedAs(t, send(ms[1], p, other), teleport.RefusedForged) // announced as another job
	if n := len(g.r.store.ids()); n != 0 {
		t.Fatalf("%d refused job(s) left a folder", n)
	}
	if err := send(ms[1], p, a); err != nil {
		t.Fatal(err)
	}
	// The same pack again, from an asker that forgot it; also after its folder on the runner is gone.
	for _, gone := range []string{ms[1].asks().at(a.Job), g.r.store.at(a.Job)} {
		if err := os.RemoveAll(gone); err != nil {
			t.Fatal(err)
		}
		refusedAs(t, send(ms[1], p, a), teleport.RefusedReplay)
	}
	p, a = g.job(ms[1], dir, "good")
	if err := send(ms[2], p, a); err == nil { // another member passes on what the first one signed
		t.Fatal("a pack of another device was accepted")
	}
	// Uncommitted changes are no part of a job.
	put(t, dir, "hello.txt", "changed\n")
	w, err := teleport.Prepare(bg(), teleport.Options{Dir: dir, Key: ms[1].key, To: ms[0].pub, FleetID: ms[1].log().ID(), MaxBytes: teleport.DefaultMaxPack, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	refusedAs(t, send(ms[1], w, Asked{Ask: AskFor(w, "good"), Made: "x"}), teleport.RefusedMalformed)
	// A checkout larger than the share of the check.
	put(t, dir, "big.txt", strings.Repeat("0123456789abcdef\n", 80000))
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "big")
	p, a = g.job(ms[1], dir, "small")
	refusedAs(t, send(ms[1], p, a), teleport.RefusedTooLarge)
	if n := len(g.r.store.ids()); n != 0 {
		t.Fatalf("%d refused job(s) left a folder", n)
	}
}

func TestTwoAskersAtOnce(t *testing.T) {
	ms := newFleet(t, 3)
	// A job that finds a file of another one fails.
	g := serve(t, ms[0], config(t, map[string]Check{"slow": sh("sleep 20"),
		"apart": sh("test ! -e mine && test ! -e $HOME/mine && touch mine $HOME/mine && sleep 1 && cat hello.txt")}, func(c *Config) { c.Parallel = 2 }))
	dirs := []string{repo(t), repo(t)}
	put(t, dirs[1], "hello.txt", "of the second\n")
	git(t, dirs[1], "commit", "-q", "-a", "-m", "second")
	var jobs []*sent
	for i := range 4 {
		jobs = append(jobs, g.background(ms[1+i%2], dirs[i%2], "apart"))
	}
	for i, s := range jobs {
		r, err := s.end(t)
		if err != nil || r.State != StatePassed || r.From != ms[1+i%2].pub || !strings.Contains(r.LogTail, []string{"committed", "of the second"}[i%2]) {
			t.Fatalf("job %d: %+v %v", i, r, err)
		}
	}
	// Each sees, follows and ends its own jobs only.
	slow := g.background(ms[1], dirs[0], "slow")
	slow.until(t, StateRunning)
	mine, theirs := g.client(ms[1]), g.client(ms[2])
	if l, err := mine.List(bg()); err != nil || len(l) != 3 {
		t.Fatalf("own jobs: %v %v", l, err)
	}
	if l, err := theirs.List(bg()); err != nil || len(l) != 2 {
		t.Fatalf("the other one's jobs: %v %v", l, err)
	}
	unknown, foreign := theirs.Cancel(bg(), strings.Repeat("ab", 16)), theirs.Cancel(bg(), slow.Job)
	refusedAs(t, foreign, RefusedNoJob)
	if unknown == nil || unknown.Error() != foreign.Error() {
		t.Error("the answer tells whether another device's job exists")
	}
	_, err := theirs.Follow(bg(), ms[2].asks(), slow.Job)
	refusedAs(t, err, RefusedNoJob)
	if err := mine.Cancel(bg(), slow.Job); err != nil {
		t.Fatal(err)
	}
	if r, err := slow.end(t); err != nil || r.State != StateCanceled {
		t.Fatalf("canceled: %+v %v", r, err)
	}
	refusedAs(t, mine.Cancel(bg(), slow.Job), RefusedNoJob) // it is over
}

func TestQueue(t *testing.T) {
	ms := newFleet(t, 3)
	k := sh("sleep 20")
	g := serve(t, ms[0], config(t, map[string]Check{"slow": k, "fast": sh("true")}, func(c *Config) { c.Queue, c.QueuePerAsker = 3, 3 }))
	dir := repo(t)
	first := g.background(ms[1], dir, "slow")
	first.until(t, StateRunning)
	second := g.background(ms[1], dir, "slow")
	second.until(t, StateQueued)
	third := g.background(ms[1], dir, "fast")
	third.until(t, StateQueued)
	_, err := g.send(ms[1], dir, "fast") // one device has its share
	refusedAs(t, err, RefusedQueueFull)
	other := g.background(ms[2], dir, "fast")
	other.until(t, StateQueued)
	_, err = g.send(ms[2], dir, "fast") // and the whole is full
	refusedAs(t, err, RefusedQueueFull)
	if o, err := g.client(ms[2]).Look(bg()); err != nil || o.Room() || o.Running != 1 || o.Queued != 3 {
		t.Fatalf("offer of a full queue: %+v %v", o, err)
	}
	if err := g.client(ms[1]).Cancel(bg(), second.Job); err != nil { // a waiting one, by its device
		t.Fatal(err)
	}
	if r, err := second.end(t); err != nil || r.State != StateCanceled || r.Started != "" || r.Step != 0 {
		t.Fatalf("canceled while waiting: %+v %v", r, err)
	}
	// The owner of the runner ends the running one, from another program.
	s, err := OpenStore(filepath.Join(g.r.Dir, "jobs"))
	if err == nil {
		err = s.AskCancel(first.Job)
	}
	if err != nil {
		t.Fatal(err)
	}
	if r, err := first.end(t); err != nil || r.State != StateCanceled || r.Started == "" {
		t.Fatalf("canceled by the owner: %+v %v", r, err)
	}
	for _, s := range []*sent{third, other} {
		if r, err := s.end(t); err != nil || r.State != StatePassed {
			t.Fatalf("the ones behind it: %+v %v", r, err)
		}
	}
	refusedAs(t, s.AskCancel(first.Job), RefusedNoJob)
	refusedAs(t, s.AskCancel("../../x"), RefusedNoJob)
}

// TestTooLittleDisk only asks for more free disk than there is; it fills nothing.
func TestTooLittleDisk(t *testing.T) {
	ms := newFleet(t, 2)
	g := serve(t, ms[0], config(t, map[string]Check{"fast": sh("true")}, func(c *Config) { c.MinFreeMB = 1 << 24 }))
	_, err := g.send(ms[1], repo(t), "fast")
	refusedAs(t, err, teleport.RefusedFailed)
}

// TestCutConnection: the asker goes away and gets its result later.
func TestCutConnection(t *testing.T) {
	ms := newFleet(t, 2)
	g := serve(t, ms[0], config(t, map[string]Check{"job": sh("sleep 2; echo ok")}))
	p, a := g.job(ms[1], repo(t), "job")
	ctx, cancel := context.WithCancel(bg())
	defer cancel()
	c := g.client(ms[1])
	c.OnState = func(state string, _ int) {
		if state == StateRunning {
			cancel()
		}
	}
	if _, was, err := c.Send(ctx, ms[1].asks(), p, a); err == nil || !was {
		t.Fatalf("a cut connection: %t %v", was, err)
	}
	r, err := g.client(ms[1]).Follow(bg(), ms[1].asks(), a.Job)
	if err != nil || r.State != StatePassed {
		t.Fatalf("fetched: %+v %v", r, err)
	}
	if got, err := ms[1].asks().Find(a.Job); err != nil || got.Result == nil || *got.Result != *r {
		t.Fatalf("kept: %+v %v", got, err)
	}
}

func TestResultIsForOneAskOnly(t *testing.T) {
	ms := newFleet(t, 3)
	g := serve(t, ms[0], config(t, map[string]Check{"good": sh("echo fine"), "bad": sh("exit 1")}))
	dir := repo(t)
	good, bad := g.must(ms[1], dir, "good", StatePassed), g.must(ms[1], dir, "bad", StateFailed)
	store := ms[1].asks()
	if ask, err := store.Find(good.Job); err != nil || good.Fits(ask.Ask) != nil {
		t.Fatal(err)
	}

	// Every field that is changed breaks the result.
	raw, _ := json.Marshal(good)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for name, v := range fields {
		was := fields[name]
		switch x := v.(type) {
		case float64:
			fields[name] = x + 1
		case string:
			switch {
			case name == "state":
				fields[name] = StateTimeout
			case name == "sandbox":
				fields[name] = SandboxWrites
			case name == "queued" || name == "started" || name == "ended":
				fields[name] = "2001-01-01T00:00:00Z"
			case len(x) >= 32 && x[0] == '0':
				fields[name] = "1" + x[1:]
			case len(x) >= 32:
				fields[name] = "0" + x[1:]
			default:
				fields[name] = x + "a"
			}
		}
		b, _ := json.Marshal(fields)
		if _, err := ParseResult(b); err == nil {
			t.Errorf("a result with another %s was accepted", name)
		}
		fields[name] = was
	}
	for name, b := range map[string]string{"empty": "", "null": "null", "list": "[]", "extra": strings.Replace(string(raw), "{", `{"more":1,`, 1),
		"two": string(raw) + string(raw), "large": string(raw) + strings.Repeat(" ", MaxResult)} {
		if _, err := ParseResult([]byte(b)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ParseResult(raw); err != nil {
		t.Fatal(err)
	}

	// Signed by the runner itself, and still not the answer.
	forge := func(edit func(*Result)) *Result {
		r := *good
		edit(&r)
		r.sign(ms[0].key)
		return &r
	}
	zero := strings.Repeat("0", 64)
	for name, r := range map[string]*Result{
		"another commit":     forge(func(r *Result) { r.Commit = zero[:40] }),
		"another tree":       forge(func(r *Result) { r.Tree = zero }),
		"another check":      forge(func(r *Result) { r.Check = "other" }),
		"another ask":        forge(func(r *Result) { r.Digest = zero }),
		"another fleet":      forge(func(r *Result) { r.FleetID = zero }),
		"another asker":      forge(func(r *Result) { r.From = ms[2].pub }),
		"a good one for bad": forge(func(r *Result) { r.Job = bad.Job }),
	} {
		if _, err := store.Settle(r); teleport.Word(err) != teleport.RefusedForged {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := *good // another member signs in place of the runner
	other.Runner = ms[2].pub
	other.sign(ms[2].key)
	if _, err := store.Settle(&other); teleport.Word(err) != teleport.RefusedForged {
		t.Errorf("another member's signature: %v", err)
	}
	// The runner changes its mind.
	_, err := store.Settle(forge(func(r *Result) { r.State, r.ExitCode = StateFailed, 1 }))
	refusedAs(t, err, teleport.RefusedReplay)
	if _, err := store.Settle(good); err != nil {
		t.Errorf("the same result again: %v", err)
	}
	_, err = ms[2].asks().Settle(good) // a machine that never asked
	refusedAs(t, err, RefusedNoJob)
	if !strings.HasPrefix(string(good.signed()), "nexus-ci-result-v1\n{") {
		t.Error("no domain separation")
	}
}

// lie answers as the device m: it takes a job as a runner does and then says reply.
func lie(t *testing.T, m *machine, reply message) func(context.Context) (net.Conn, error) {
	t.Helper()
	cfg, err := reach.DeviceServerTLS(m.key, ALPN)
	if err != nil {
		t.Fatal(err)
	}
	ln := listen(t)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn := tls.Server(raw, cfg)
		l := &link{c: conn, w: stepConn{conn}}
		l.br = bufio.NewReaderSize(l.w, 64<<10)
		if req, err := readMessage(l.br, maxRequest); err != nil || req.T != "run" {
			return
		}
		go func() { _, _ = io.Copy(io.Discard, l.br) }()
		for _, r := range []message{{T: "ready"}, {T: "go"}, {T: "accepted"}, reply} {
			if l.say(r) != nil {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}()
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
}

// TestLyingRunner: a member that answers with something else than the result of this job.
func TestLyingRunner(t *testing.T) {
	ms := newFleet(t, 2)
	g := serve(t, ms[0], config(t, map[string]Check{"good": sh("echo fine")}))
	dir := repo(t)
	old := g.must(ms[1], dir, "good", StatePassed)
	g.stop()
	for name, reply := range map[string]func(job string) message{
		"an old result": func(string) message { return message{T: "result", Result: old} },
		"the old result under the new id": func(job string) message {
			r := *old
			r.Job = job
			r.sign(ms[0].key)
			return message{T: "result", Result: &r}
		},
		"no result":        func(string) message { return message{T: "result"} },
		"an unknown state": func(string) message { return message{T: "state", State: "\x1b[2J"} },
		"a strange word":   func(string) message { return message{T: "refused", Word: "\x1b[2J words"} },
	} {
		p, a := g.job(ms[1], dir, "good")
		c := g.client(ms[1])
		c.Dial = lie(t, ms[0], reply(a.Job))
		r, _, err := c.Send(bg(), ms[1].asks(), p, a)
		if err == nil || r != nil || strings.Contains(err.Error(), "\x1b") || strings.Contains(err.Error(), "words") {
			t.Errorf("%s: %+v %v", name, r, err)
		}
		if got, err := ms[1].asks().Find(a.Job); err == nil && got.Result != nil {
			t.Errorf("%s was kept", name)
		}
	}
	c := g.client(ms[1]) // another device of the fleet at the other end of the forward
	c.Dial = lie(t, ms[1], message{T: "done"})
	if _, err := c.Look(bg()); err == nil || !strings.Contains(err.Error(), "another device") {
		t.Errorf("another device: %v", err)
	}
	var no *teleport.Refusal
	if !errors.As(explain("\x1b"), &no) || no.Word != teleport.RefusedFailed {
		t.Error("an unknown word was believed")
	}
}
