package fleetci

// box_test.go: boxes on this machine and borrowed ones (SHP-N8): the places, the owner's rules, hostile requests, limits,
// removed devices and broken connections. The sandbox is the real Landlock one ("writes"), so the tests run on Linux with
// Landlock only. Every command ends by itself within a minute and writes to the test's own folders only.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/sandbox"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

func needLandlock(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" || sandbox.LandlockABI() < 1 {
		t.Skip("boxes need a sandbox: Linux with Landlock")
	}
}

func rules(edit ...func(*BoxRules)) *BoxRules {
	r := &BoxRules{Schema: rulesSchema, Sandbox: SandboxWrites, Path: []string{"/usr/local/bin", "/usr/bin", "/bin"}, Programs: []string{"sh", "cat"},
		TimeoutS: 20, MinFreeMB: 1}
	for _, f := range edit {
		f(r)
	}
	return r
}

func boxes(t *testing.T, m *machine, r *BoxRules) *Boxes {
	t.Helper()
	needLandlock(t)
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	x := &Boxes{Key: m.key, Fleet: m.keeper, Rules: r, Dir: filepath.Join(m.dir, "box"), Now: time.Now}
	if err := x.Prepare(); err != nil {
		t.Fatal(err)
	}
	return x
}

func wantWord(t *testing.T, err error, word string) {
	t.Helper()
	if err == nil || teleport.Word(err) != word {
		t.Fatalf("want %s, got %v", word, err)
	}
}

func runSh(t *testing.T, x *Boxes, owner, id, script string, stdin []byte) *BoxResult {
	t.Helper()
	r, err := x.Run(bg(), owner, id, []string{"sh", "-c", script}, stdin)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBoxRules(t *testing.T) {
	needLandlock(t)
	good := `"schema":"nexus-box-rules/1","sandbox":"writes","path":["/bin"],"programs":["sh"]`
	key := strings.Repeat("a", 64)
	for name, body := range map[string]string{
		"no sandbox":                `{"schema":"nexus-box-rules/1","sandbox":"none","path":["/bin"],"programs":["sh"]}`,
		"no programs":               `{"schema":"nexus-box-rules/1","sandbox":"writes","path":["/bin"]}`,
		"a program with a folder":   `{"schema":"nexus-box-rules/1","sandbox":"writes","path":["/bin"],"programs":["/bin/sh"]}`,
		"a program that climbs":     `{"schema":"nexus-box-rules/1","sandbox":"writes","path":["/bin"],"programs":[".."]}`,
		"a label as borrower":       `{` + good + `,"borrowers":["work"]}`,
		"writes lent without a yes": `{` + good + `,"borrowers":["` + key + `"]}`,
		"an unknown key":            `{` + good + `,"slot":3}`,
		"too many places":           `{` + good + `,"slots":17}`,
		"a secret in env":           `{` + good + `,"env":{"API_TOKEN":"x"}}`,
		"two objects":               `{` + good + `}{}`,
	} {
		f := filepath.Join(t.TempDir(), "rules.json")
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadBoxRules(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := filepath.Join(t.TempDir(), "rules.json")
	_ = os.WriteFile(f, []byte(`{`+good+`}`), 0o600)
	r, err := LoadBoxRules(f)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lends(key) || r.Slots != 1 || r.PerDevice != 1 {
		t.Fatal("the defaults must lend to nobody and hold one box")
	}
	_ = os.Chmod(f, 0o644)
	if _, err := LoadBoxRules(f); err == nil {
		t.Error("a file others can read was accepted")
	}
}

func TestBoxHere(t *testing.T) {
	m := newFleet(t, 1)[0]
	x := boxes(t, m, rules(func(r *BoxRules) { r.Slots, r.PerDevice = 2, 1 }))
	other := strings.Repeat("b", 64)
	b, err := x.Claim(m.pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = x.Claim(m.pub, 0)
	wantWord(t, err, RefusedFull) // per device
	o, err := x.Claim(other, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = x.Claim(strings.Repeat("c", 64), 0)
	wantWord(t, err, RefusedFull) // places

	// The working folder stays between commands, input arrives, and the machine's environment does not.
	t.Setenv("BOX_TEST_MARK", "leak")
	if r := runSh(t, x, m.pub, b.ID, "cat > f && echo $BOX_TEST_MARK.", []byte("hello\n")); r.State != StatePassed || r.Output != ".\n" {
		t.Fatalf("%+v", r)
	}
	if r := runSh(t, x, m.pub, b.ID, "cat f; exit 3", nil); r.State != StateFailed || r.Exit != 3 || r.Output != "hello\n" {
		t.Fatalf("%+v", r)
	}
	// The sandbox: nothing outside the box can be written, its own record neither.
	outside := filepath.Join(t.TempDir(), "x")
	r := runSh(t, x, m.pub, b.ID, "echo x > "+outside+" ; echo x > ../../box.json ; true", nil)
	if _, err := os.Lstat(outside); err == nil {
		t.Fatalf("wrote outside: %s", r.Output)
	}
	if rec, ok := x.record(b.ID); !ok || rec.Owner != m.pub {
		t.Fatal("the command changed the record of its box")
	}

	_, err = x.Run(bg(), m.pub, b.ID, []string{"rm", "-rf", "/"}, nil)
	wantWord(t, err, RefusedProgram)
	_, err = x.Run(bg(), m.pub, b.ID, []string{"/bin/sh", "-c", "true"}, nil)
	wantWord(t, err, RefusedProgram)
	_, err = x.Run(bg(), m.pub, b.ID, []string{"sh", "-c", "a\x00b"}, nil)
	wantWord(t, err, teleport.RefusedMalformed)
	_, err = x.Run(bg(), m.pub, b.ID, []string{"cat"}, make([]byte, maxBoxStdin+1))
	wantWord(t, err, teleport.RefusedMalformed)
	for _, id := range []string{o.ID, "../..", strings.Repeat("0", 32), ""} { // another owner's, no id, never was
		_, err = x.Run(bg(), m.pub, id, []string{"sh"}, nil)
		wantWord(t, err, RefusedNoBox)
		wantWord(t, x.Release(m.pub, id), RefusedNoBox)
	}

	// Release ends a command that runs.
	done := make(chan *BoxResult)
	go func() {
		r, _ := x.Run(bg(), m.pub, b.ID, []string{"sh", "-c", "echo > up; sleep 30"}, nil)
		done <- r
	}()
	waitFile(t, filepath.Join(x.root, b.ID, "run", srcFolder, "up"))
	_, err = x.Run(bg(), m.pub, b.ID, []string{"sh"}, nil)
	wantWord(t, err, RefusedBoxBusy)
	if err := x.Release(m.pub, b.ID); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r == nil || r.State != StateCanceled {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Lstat(filepath.Join(x.root, b.ID)); !os.IsNotExist(err) {
		t.Fatal("the folder of a released box is left")
	}
	if all, _ := x.List(m.pub); len(all) != 0 {
		t.Fatal(all)
	}
}

func waitFile(t *testing.T, name string) {
	t.Helper()
	for i := 0; ; i++ {
		if _, err := os.Lstat(name); err == nil {
			return
		}
		if i > 400 {
			t.Fatalf("no %s", name)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestBoxLimits(t *testing.T) {
	m := newFleet(t, 1)[0]
	x := boxes(t, m, rules(func(r *BoxRules) { r.TimeoutS, r.MaxOutputMB, r.MaxDiskMB, r.MaxLeaseS = 2, 1, 2, 60 }))
	b, err := x.Claim(m.pub, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if end, _ := time.Parse(time.RFC3339, b.Expires); end.After(time.Now().Add(61 * time.Second)) {
		t.Fatalf("lease longer than the rules: %s", b.Expires)
	}
	if r := runSh(t, x, m.pub, b.ID, "sleep 30", nil); r.State != StateTimeout {
		t.Fatalf("%+v", r)
	}
	if r := runSh(t, x, m.pub, b.ID, "while :; do echo yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy; done", nil); r.State != StateOutput || len(r.Output) > maxTail || r.Bytes > 1<<20 {
		t.Fatalf("%s %d %d", r.State, len(r.Output), r.Bytes)
	}
	if r := runSh(t, x, m.pub, b.ID, "dd if=/dev/zero of=a bs=1M count=8 2>/dev/null; sleep 30", nil); r.State == StatePassed {
		t.Fatalf("%+v", r)
	}
	// The lease ends: the command ends with it, and the box goes.
	if err := x.Release(m.pub, b.ID); err != nil {
		t.Fatal(err)
	}
	x.Rules.config.Checks["box"] = func(c Check) Check { c.TimeoutS = 30; return c }(x.Rules.config.Checks["box"])
	short, err := x.Claim(m.pub, 2)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r, err := x.Run(bg(), m.pub, short.ID, []string{"sh", "-c", "sleep 30"}, nil)
	if err != nil || r.State == StatePassed || time.Since(start) > 15*time.Second {
		t.Fatal(r, err)
	}
	if all, _ := x.List(m.pub); len(all) != 0 {
		t.Fatalf("an expired box is still there: %v", all)
	}
}

// lendOn serves x and returns a client of machine from, and the function that switches the lender off.
func lendOn(t *testing.T, x *Boxes, runner, from *machine) (*BoxClient, func(), string) {
	t.Helper()
	ln := listen(t)
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(bg())
	done := make(chan error, 1)
	go func() { done <- x.Serve(ctx, ln) }()
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
			done <- nil
		case <-time.After(30 * time.Second):
			t.Error("the lender does not stop")
		}
	}
	t.Cleanup(stop)
	return client(from, runner.pub, addr), stop, addr
}

func client(from *machine, lender, addr string) *BoxClient {
	return &BoxClient{Key: from.key, Lender: lender, Dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}}
}

func TestBoxBorrow(t *testing.T) {
	ms := newFleet(t, 4)
	home, a, b, unlisted := ms[0], ms[1], ms[2], ms[3]
	x := boxes(t, home, rules(func(r *BoxRules) {
		r.Borrowers, r.BorrowersMayRead = []string{a.pub, fleet.DeviceID(b.pub)}, true
		r.Slots = 2
	}))
	ca, stop, addr := lendOn(t, x, home, a)
	cb := client(b, home.pub, addr)

	box, err := ca.Claim(bg(), 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ca.Run(bg(), box.ID, []string{"sh", "-c", "cat; printf '\\033]0;title\\007'"}, []byte("over there\n"))
	if err != nil || r.State != StatePassed || !strings.HasPrefix(r.Output, "over there\n") || strings.ContainsAny(r.Output, "\x1b\x07") {
		t.Fatal(r, err)
	}
	if all, err := ca.List(bg()); err != nil || len(all) != 1 || all[0].ID != box.ID {
		t.Fatal(all, err)
	}
	// Another device of the fleet cannot see or use it.
	if all, err := cb.List(bg()); err != nil || len(all) != 0 {
		t.Fatal(all, err)
	}
	_, err = cb.Run(bg(), box.ID, []string{"sh", "-c", "true"}, nil)
	wantWord(t, err, RefusedNoBox)
	wantWord(t, cb.Release(bg(), box.ID), RefusedNoBox)
	_, err = ca.Run(bg(), box.ID, []string{"curl", "x"}, nil)
	wantWord(t, err, RefusedProgram)
	// The places are shared with the machine's own boxes.
	if _, err := x.Claim(home.pub, 0); err != nil {
		t.Fatal(err)
	}
	_, err = cb.Claim(bg(), 0)
	wantWord(t, err, RefusedFull)

	// A member that is not listed, and a stranger.
	_, err = client(unlisted, home.pub, addr).Claim(bg(), 0)
	wantWord(t, err, RefusedBorrower)
	stranger := newMachine(t)
	_, err = client(stranger, home.pub, addr).Claim(bg(), 0)
	wantWord(t, err, teleport.RefusedNotMember)

	// A borrower that goes away ends its command.
	up := filepath.Join(x.root, box.ID, "run", srcFolder, "up")
	ctx, cancel := context.WithCancel(bg())
	done := make(chan error)
	go func() {
		_, err := ca.Run(ctx, box.ID, []string{"sh", "-c", "echo > up; sleep 40"}, nil)
		done <- err
	}()
	waitFile(t, up)
	cancel()
	if err := <-done; err == nil {
		t.Fatal("a cancelled run gave a result")
	}
	for i := 0; ; i++ {
		if r, err = ca.Run(bg(), box.ID, []string{"sh", "-c", "rm -f up"}, nil); err == nil {
			break
		}
		if i > 100 {
			t.Fatalf("the command of a borrower that left still runs: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// A removed device loses its box and its running command.
	go func() {
		r, err := ca.Run(bg(), box.ID, []string{"sh", "-c", "echo > up; sleep 40"}, nil)
		if err == nil && r.State == StatePassed {
			err = nil
		} else if err == nil {
			err = context.Canceled
		}
		done <- err
	}()
	waitFile(t, up)
	home.op(fleet.KindRemove, a.pub, "")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the command of a removed device passed")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the command of a removed device goes on")
	}
	for i := 0; ; i++ {
		if _, err := os.Lstat(filepath.Join(x.root, box.ID)); os.IsNotExist(err) {
			break
		}
		if i > 400 {
			t.Fatal("the box of a removed device stays")
		}
		time.Sleep(25 * time.Millisecond)
	}
	_, err = ca.Claim(bg(), 0)
	wantWord(t, err, teleport.RefusedRemoved)

	// A lender that stops takes the lent boxes with it; its own stay.
	if mine, _ := x.List(home.pub); len(mine) == 1 {
		_ = x.Release(home.pub, mine[0].ID)
	}
	lent, err := cb.Claim(bg(), 0)
	if err != nil {
		t.Fatal(err)
	}
	own, err := x.Claim(home.pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := os.Lstat(filepath.Join(x.root, lent.ID)); !os.IsNotExist(err) {
		t.Fatal("a lent box outlives its lender")
	}
	if _, ok := x.record(own.ID); !ok {
		t.Fatal("the machine's own box was removed")
	}
}

// TestBoxHostileRequests sends what no honest client sends.
func TestBoxHostileRequests(t *testing.T) {
	ms := newFleet(t, 2)
	home, a := ms[0], ms[1]
	x := boxes(t, home, rules(func(r *BoxRules) { r.Borrowers, r.BorrowersMayRead = []string{a.pub}, true }))
	_, _, addr := lendOn(t, x, home, a)
	cfg, err := reach.DeviceClientTLS(a.key, BoxALPN, home.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	for name, line := range map[string]string{
		"not JSON":       "hello\n",
		"unknown field":  `{"t":"claim","owner":"` + home.pub + `"}` + "\n",
		"unknown kind":   `{"t":"shell"}` + "\n",
		"a way out":      `{"t":"release","box":"../../.."}` + "\n",
		"a huge request": `{"t":"run","argv":["` + strings.Repeat("a", maxBoxRequest) + `"]}` + "\n",
	} {
		conn, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		go func() { _, _ = conn.Write([]byte(line)) }()
		var m message
		b, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil || json.Unmarshal(b, &m) != nil || m.T != "refused" {
			t.Errorf("%s: %q %v", name, b, err)
		}
		_ = conn.Close()
	}
	if all, _ := x.List(a.pub); len(all) != 0 {
		t.Fatal(all)
	}
	// A public address is refused.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Serve(bg(), ln); err == nil {
		t.Fatal("lent on every address")
	}
}

// TestBoxNative runs a box in the recommended sandbox. It needs the real p2p-nativebox: FLEETCI_TEST_NATIVEBOX is its full
// path, as for TestSandboxNative.
func TestBoxNative(t *testing.T) {
	helper := os.Getenv("FLEETCI_TEST_NATIVEBOX")
	if helper == "" {
		t.Skip("FLEETCI_TEST_NATIVEBOX is not set")
	}
	m := newFleet(t, 1)[0]
	secret := filepath.Join(m.dir, "identity.key")
	if err := os.WriteFile(secret, []byte("not for a box\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	x := boxes(t, m, rules(func(r *BoxRules) { r.Sandbox, r.SandboxHelper = SandboxNative, helper }))
	b, err := x.Claim(m.pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r := runSh(t, x, m.pub, b.ID, "cat > f && cat f", []byte("in\n")); r.State != StatePassed || r.Output != "in\n" {
		t.Fatalf("%+v", r)
	}
	if r := runSh(t, x, m.pub, b.ID, "cat "+secret, nil); r.State != StateFailed || strings.Contains(r.Output, "not for a box") {
		t.Fatalf("a box read a file of this account: %+v", r)
	}
}
