// embodied_body_relay_test.go — tests of the body relay over time and with a device list (embodied_body.go, ENW-26).
// Covers: a signal stays good for as long as the relay keeps it, also with clocks that differ; queues nobody fetches go
// away and strangers cannot keep a node's own signals out (CWE-400, CWE-459, CWE-770); the answers tell a stranger
// nothing about a node (CWE-203); a node's own pull needs its key and its API key (CWE-287, CWE-346); machines on one
// signed device list hear each other without a cert or a registration, and a removed one is cut off (NIST AC-3).
package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedbody"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
)

// bodyClock is one movable clock for the gateway and every machine of a test.
type bodyClock struct{ off time.Duration }

func (c *bodyClock) now() time.Time { return time.Now().Add(c.off) }

// at is the clock of a machine that is d ahead.
func (c *bodyClock) at(d time.Duration) func() time.Time {
	return func() time.Time { return c.now().Add(d) }
}

func bodyEnv(t *testing.T) (*env, *bodyClock) {
	e, c := handsEnv(t), &bodyClock{}
	e.gw.hands.now = c.now
	return e, c
}

// sendBody sends one signal of owner d to the given nodes, in a cert that d signed.
func sendBody(t *testing.T, e *env, c *bodyClock, key string, d fleetDev, n int, nodes ...string) resp {
	t.Helper()
	cert, err := embodiedbody.SignCert(append([]string{d.pub}, nodes...), c.now(), c.now().Add(time.Hour), d.priv)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := embodiedbody.SignSignal(d.pub, "hello", "", fmt.Sprintf("%032x", n), c.now(), d.priv)
	if err != nil {
		t.Fatal(err)
	}
	return e.call("POST", "/v1/embodied/body/signals", key, Map{"cert": Map{"text": cert.Text, "sig": cert.Sig}, "signal": Map{"text": sg.Text, "sig": sg.Sig}})
}

// pullBody is one POST /v1/embodied/body/pull of node d.
func pullBody(t *testing.T, e *env, c *bodyClock, key string, d fleetDev, owners ...string) resp {
	t.Helper()
	ts, sig, err := embodiedbody.NodePullProof(embodiedbody.KeyAudience(key), owners, c.now(), d.priv)
	if err != nil {
		t.Fatal(err)
	}
	return e.call("POST", "/v1/embodied/body/pull", key, Map{"node": d.pub, "owners": owners, "ts": ts, "sig": sig})
}

// ownBody returns two hands providers of one owner cert (ENW-9), both on the clock c.
func ownBody(t *testing.T, e *env, c *bodyClock) (pc, laptop *embodiedhands.Provider, got *[]embodiedbody.Signal, laptopKey string) {
	t.Helper()
	owner, p, l := newFleetDev(t), newFleetDev(t), newFleetDev(t)
	cert, err := embodiedbody.SignCert([]string{p.pub, l.pub}, c.now(), c.now().Add(24*time.Hour), owner.priv)
	if err != nil {
		t.Fatal(err)
	}
	var none []embodiedbody.Signal
	got = &[]embodiedbody.Signal{}
	pc, laptop = bodyNode(t, e, e.userKey(-1), p.priv, cert, &none), bodyNode(t, e, e.userKey(-1), l.priv, cert, got)
	pc.Now, laptop.Now = c.now, c.now
	return pc, laptop, got, l.pub
}

// A laptop that sleeps for five minutes still hears that the build has finished: the relay keeps the signal for ten. So
// does one whose clock is 50 s behind the gateway's when the sender's is 50 s ahead: the gateway takes both.
func TestBodySignalOutlivesAMinute(t *testing.T) {
	for name, x := range map[string]struct{ asleep, sender, receiver time.Duration }{
		"asleep":        {5 * time.Minute, 0, 0},
		"clocks differ": {0, 50 * time.Second, -50 * time.Second},
		"both":          {bodyQueueTTL - time.Second, -50 * time.Second, 50 * time.Second},
	} {
		e, c := bodyEnv(t)
		pc, laptop, got, _ := ownBody(t, e, c)
		pc.Now, laptop.Now = c.at(x.sender), c.at(x.receiver)
		if err := pc.SendSignal(context.Background(), "build.finished", ""); err != nil {
			t.Fatal(err)
		}
		c.off += x.asleep
		if err := laptop.Register(context.Background()); err != nil { // the gateway drops a provider after 90 s of silence
			t.Fatal(err)
		}
		if n, err := laptop.PullSignals(context.Background()); err != nil || n != 1 || len(*got) != 1 {
			t.Fatalf("%s: n=%d err=%v got=%v", name, n, err, *got)
		}
		if n, err := laptop.PullSignals(context.Background()); err != nil || n != 0 {
			t.Fatalf("%s: a second pull gave %d, %v", name, n, err)
		}
	}
}

// Anyone can name a node in a body of their own. While the node does not listen the gateway cannot tell those bodies from
// the node's own, so strangers can take its places; but their signals run out, and nothing stays behind.
func TestBodyQueuesOfStrangersGoAway(t *testing.T) {
	e, c := bodyEnv(t)
	pc, laptop, got, lapPub := ownBody(t, e, c)
	stranger := e.userKey(-1)
	for i := range bodyOwnersNode {
		if r := sendBody(t, e, c, stranger, newFleetDev(t), i, lapPub); r.status != 200 {
			t.Fatalf("stranger %d: %d %s", i, r.status, r.text)
		}
	}
	c.off += bodyQueueTTL + time.Second
	if err := pc.SendSignal(context.Background(), "build.finished", ""); err != nil {
		t.Fatal(err)
	}
	if err := laptop.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, err := laptop.PullSignals(context.Background()); err != nil || n != 1 || len(*got) != 1 {
		t.Fatalf("after the strangers' signals ran out: n=%d err=%v got=%v", n, err, *got)
	}
	c.off += bodyQueueTTL + time.Second
	e.gw.hands.mu.Lock()
	defer e.gw.hands.mu.Unlock()
	if b := e.gw.hands.bodyLocked(c.now()); len(b.queue)+len(b.waiting)+len(b.listen)+len(b.pairs)+len(b.nonces)+len(b.sends) != 0 {
		t.Fatalf("something never runs out: %+v", b)
	}
}

// A node that listens has said which bodies it wants: however many strangers name it, and however long they go on, its own
// signals arrive. The answers to the strangers are the same as for a node that does not listen.
func TestBodyStrangersCannotBlockAListeningNode(t *testing.T) {
	e, c := bodyEnv(t)
	pc, laptop, got, lapPub := ownBody(t, e, c)
	asleep := newFleetDev(t)
	if _, err := laptop.PullSignals(context.Background()); err != nil {
		t.Fatal(err)
	}
	for round := range 3 {
		stranger := e.userKey(-1)
		for i := range 2 * bodyOwnersNode {
			to, silent := sendBody(t, e, c, stranger, newFleetDev(t), i, lapPub), resp{}
			if i < 60-2*bodyOwnersNode {
				silent = sendBody(t, e, c, stranger, newFleetDev(t), i, asleep.pub)
			}
			if to.status != 200 || to.json["queued_for"] != 1.0 || (silent.status != 0 && silent.text != to.text) {
				t.Fatalf("round %d, stranger %d: %d %s, for a node that does not listen %d %s", round, i, to.status, to.text, silent.status, silent.text)
			}
		}
		e.gw.hands.mu.Lock()
		if n := e.gw.hands.body.waiting[lapPub]; n != 0 {
			t.Errorf("round %d: strangers' signals take %d places of a node that listens", round, n)
		}
		e.gw.hands.mu.Unlock()
		if err := pc.SendSignal(context.Background(), "build.finished", ""); err != nil {
			t.Fatal(err)
		}
		c.off += 9 * time.Minute // the laptop looks rarely, but within the ten minutes
		if err := laptop.Register(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n, err := laptop.PullSignals(context.Background()); err != nil || n != 1 || len(*got) != round+1 {
			t.Fatalf("round %d: n=%d err=%v got=%d", round, n, err, len(*got))
		}
	}
}

// The limits of one API key, and what happens at them.
func TestBodyKeyLimits(t *testing.T) {
	e, c := bodyEnv(t)
	key, d := e.userKey(-1), newFleetDev(t)
	nodes := make([]string, bodyKeyPairs+15)
	for i := range nodes {
		nodes[i] = newFleetDev(t).pub
	}
	// 34 signals to 15 other machines each are 510 different ones; the next 15 are too many, two more are not.
	for i := range 34 {
		if r := sendBody(t, e, c, key, d, i, nodes[15*i:15*i+15]...); r.status != 200 || r.json["queued_for"] != 15.0 {
			t.Fatalf("signal %d: %d %s", i, r.status, r.text)
		}
	}
	if r := sendBody(t, e, c, key, d, 100, nodes[510:525]...); r.status != 429 {
		t.Fatalf("more than %d machines: %d %s", bodyKeyPairs, r.status, r.text)
	}
	if r := sendBody(t, e, c, key, d, 100, nodes[510:512]...); r.status != 200 { // the refused signal's id is not used up
		t.Fatalf("the last two: %d %s", r.status, r.text)
	}
	if r := sendBody(t, e, c, key, d, 101, nodes[:15]...); r.status != 200 {
		t.Fatalf("machines it already signalled: %d %s", r.status, r.text)
	}
	if r := sendBody(t, e, c, e.userKey(-1), d, 102, nodes[510:525]...); r.status != 200 {
		t.Fatalf("another key: %d %s", r.status, r.text)
	}
	c.off += bodyQueueTTL + time.Second
	if r := sendBody(t, e, c, key, d, 103, nodes[510:525]...); r.status != 200 {
		t.Fatalf("ten minutes later: %d %s", r.status, r.text)
	}
	// Bodies listened to: two nodes with 255 each fit, a third one still gets its signals but no kept places.
	first, second, third := newFleetDev(t), newFleetDev(t), newFleetDev(t)
	for _, x := range []fleetDev{first, second, third} {
		if r := pullBody(t, e, c, key, x, append(slices.Clone(nodes[:254]), d.pub)...); r.status != 200 {
			t.Fatalf("pull: %d %s", r.status, r.text)
		}
	}
	e.gw.hands.mu.Lock()
	b := e.gw.hands.body
	if len(b.listen) != 2 || b.listen[third.pub] != nil {
		t.Errorf("%d nodes are remembered", len(b.listen))
	}
	e.gw.hands.mu.Unlock()
	if r := sendBody(t, e, c, key, d, 104, third.pub); r.status != 200 {
		t.Fatal(r.text)
	}
	if r := pullBody(t, e, c, key, third, d.pub); r.status != 200 || len(r.json["data"].([]any)) != 1 {
		t.Fatalf("the third node: %d %s", r.status, r.text)
	}
}

// The bounds of the tables, on the relay itself: whatever is sent, asked and fetched, the tables stay within their limits
// and the count of a node's queues stays right.
func TestBodyRelayBounds(t *testing.T) {
	h := newEmbodiedHands()
	now := time.Now()
	b := h.bodyLocked(now)
	check := func(when string) {
		t.Helper()
		count := map[string]int{}
		for p, q := range b.queue {
			count[p.node]++
			if len(q) == 0 || len(q) > bodyQueueNode {
				t.Fatalf("%s: a queue of %d", when, len(q))
			}
		}
		for n, k := range b.waiting {
			if count[n] != k {
				t.Fatalf("%s: %d queues counted as %d", when, count[n], k)
			}
		}
		if len(count) != len(b.waiting) || len(b.queue) > bodyMaxQueues {
			t.Fatalf("%s: %d nodes counted as %d, %d queues", when, len(count), len(b.waiting), len(b.queue))
		}
	}
	kept := 0
	for i := range bodyMaxQueues + 100 {
		if b.putLocked(bodyPair{fmt.Sprint("n", i/bodyOwnersNode), fmt.Sprint("o", i)}, bodyQueued{At: now}) {
			kept++
		}
	}
	if kept != bodyMaxQueues || b.putLocked(bodyPair{"n0", "another"}, bodyQueued{At: now}) {
		t.Fatalf("%d queues kept", kept)
	}
	check("full")
	for i := range 2 * bodyQueueNode { // one queue keeps its newest signals
		if !b.putLocked(bodyPair{"n0", "o0"}, bodyQueued{At: now, Signal: embodiedbody.Signed{Text: fmt.Sprint(i)}}) {
			t.Fatal("no room in a queue that exists")
		}
	}
	if q := b.queue[bodyPair{"n0", "o0"}]; len(q) != bodyQueueNode || q[len(q)-1].Signal.Text != fmt.Sprint(2*bodyQueueNode-1) {
		t.Fatalf("kept %d signals", len(q))
	}
	if out, more := b.takeLocked("n0", []string{"o0", "o1", "nobody"}); len(out) != bodyQueueNode+1 || more {
		t.Fatalf("took %d, more %v", len(out), more)
	}
	check("after a pull")
	if !b.putLocked(bodyPair{"n0", "another"}, bodyQueued{At: now}) {
		t.Fatal("a pull must make room")
	}
	// Bodies listened to by all keys together.
	owners := make([]string, 255)
	for i := range owners {
		owners[i] = fmt.Sprint("o", i)
	}
	for i := range bodyMaxAsks/255 + 5 {
		b.listenLocked(fmt.Sprint("key", i), fmt.Sprint("n", i), owners, now)
	}
	all := 0
	for _, l := range b.listen {
		all += len(l.owners)
	}
	if all > bodyMaxAsks || all < bodyMaxAsks-255 {
		t.Fatalf("%d bodies listened to", all)
	}
	h.bodyLocked(now.Add(bodyQueueTTL))
	check("ten minutes later")
	if len(b.queue)+len(b.listen) != 0 {
		t.Fatalf("%d queues and %d listeners left", len(b.queue), len(b.listen))
	}
}

// More signals than one answer holds come in several, none twice, and the largest answer is small enough for a node.
func TestBodyPullInParts(t *testing.T) {
	e, c := bodyEnv(t)
	key := e.userKey(-1)
	fill := make([]string, 14)
	for i := range fill {
		fill[i] = newFleetDev(t).pub
	}
	// send lets five machines send 32 signals each to a new machine.
	send := func() (me fleetDev, owners []string) {
		me = newFleetDev(t)
		for i, d := range []fleetDev{newFleetDev(t), newFleetDev(t), newFleetDev(t), newFleetDev(t), newFleetDev(t)} {
			owners = append(owners, d.pub)
			k := e.userKey(-1)
			for n := range bodyQueueNode {
				if r := sendBody(t, e, c, k, d, 100*i+n, append(slices.Clone(fill), me.pub)...); r.status != 200 {
					t.Fatalf("%d %s", r.status, r.text)
				}
			}
		}
		return me, owners
	}
	me, owners := send()
	seen := map[string]bool{}
	for i, want := range []int{bodyPullMax, 5*bodyQueueNode - bodyPullMax, 0} {
		r := pullBody(t, e, c, key, me, owners...)
		data := r.json["data"].([]any)
		if r.status != 200 || len(data) != want || r.json["more"] != (i == 0) || len(r.text) > 1<<19 {
			t.Fatalf("answer %d: %d, %d signals of %d, more %v, %d bytes", i, r.status, len(data), want, r.json["more"], len(r.text))
		}
		for _, x := range data {
			seen[x.(map[string]any)["signal"].(map[string]any)["sig"].(string)] = true
		}
	}
	if len(seen) != 5*bodyQueueNode {
		t.Fatalf("%d different signals", len(seen))
	}
	// Signals.Pull reads on until nothing is left.
	me, owners = send()
	s := &embodiedhands.Signals{Gateway: e.srv.URL, Key: key, AllowHTTP: true, NodeKey: me.priv, Now: c.now,
		Members: func() ([]string, error) { return append([]string{me.pub}, owners...), nil }}
	if got, err := s.Pull(context.Background()); err != nil || len(got) != 5*bodyQueueNode {
		t.Fatalf("Pull: %d signals, %v", len(got), err)
	}
}

// What a node's own pull is refused for.
func TestBodyNodePullRefusals(t *testing.T) {
	e, c := bodyEnv(t)
	key, other := e.userKey(-1), e.userKey(-1)
	me, pc := newFleetDev(t), newFleetDev(t)
	if r := sendBody(t, e, c, other, pc, 1, me.pub); r.status != 200 {
		t.Fatal(r.text)
	}
	ts, sig, _ := embodiedbody.NodePullProof(embodiedbody.KeyAudience(key), []string{pc.pub}, c.now(), me.priv)
	good := func(change func(Map)) Map {
		m := Map{"node": me.pub, "owners": []string{pc.pub}, "ts": ts, "sig": sig}
		change(m)
		return m
	}
	many := make([]string, embodiedbody.MaxPullOwners+1)
	for i := range many {
		many[i] = fmt.Sprintf("%064x", i)
	}
	hpTS, hpSig := embodiedbody.PullProof("hp_0123456789abcdef", c.now(), me.priv)
	for name, x := range map[string]struct {
		key    string
		status int
		body   Map
	}{
		"no owners":             {key, 400, good(func(m Map) { delete(m, "owners") })},
		"an empty list":         {key, 400, good(func(m Map) { m["owners"] = []string{} })},
		"an owner twice":        {key, 400, good(func(m Map) { m["owners"] = []string{pc.pub, pc.pub} })},
		"a word as an owner":    {key, 400, good(func(m Map) { m["owners"] = []string{"pc"} })},
		"upper case":            {key, 400, good(func(m Map) { m["owners"] = []string{strings.ToUpper(pc.pub)} })},
		"too many owners":       {key, 400, good(func(m Map) { m["owners"] = many })},
		"a number for a node":   {key, 400, good(func(m Map) { m["node"] = 5 })},
		"a fraction of a time":  {key, 400, good(func(m Map) { m["ts"] = 1.5 })},
		"one more field":        {key, 400, good(func(m Map) { m["hp"] = "hp_0123456789abcdef" })},
		"no signature":          {key, 401, good(func(m Map) { m["sig"] = "" })},
		"another node":          {key, 401, good(func(m Map) { m["node"] = pc.pub })},
		"another body":          {key, 401, good(func(m Map) { m["owners"] = []string{newFleetDev(t).pub} })},
		"another API key":       {other, 401, good(func(Map) {})},
		"a provider's proof":    {key, 401, good(func(m Map) { m["ts"], m["sig"] = hpTS, hpSig })},
		"the time of the proof": {key, 401, good(func(m Map) { m["ts"] = ts + 1 })},
		"no API key":            {"", 401, good(func(Map) {})},
	} {
		if r := e.call("POST", "/v1/embodied/body/pull", x.key, x.body); r.status != x.status {
			t.Errorf("%s: %d %s, want %d", name, r.status, r.text, x.status)
		}
	}
	if r := e.call("GET", "/v1/embodied/body/pull", key, nil); r.status != 405 {
		t.Errorf("GET: %d", r.status)
	}
	c.off += 61 * time.Second
	if r := e.call("POST", "/v1/embodied/body/pull", key, good(func(Map) {})); r.status != 401 {
		t.Errorf("a proof of a minute ago: %d", r.status)
	}
	c.off = 0
	if r := e.call("POST", "/v1/embodied/body/pull", key, good(func(Map) {})); r.status != 200 || len(r.json["data"].([]any)) != 1 {
		t.Errorf("the good one: %d %s", r.status, r.text)
	}
	off := setup(t, nil)
	if r := off.call("POST", "/v1/embodied/body/pull", off.userKey(-1), Map{}); r.status != 404 {
		t.Errorf("hands off: %d", r.status)
	}
}

// machine is one device of a fleet with its own copy of the device list.
type machine struct {
	fleetDev
	log *fleet.Log
	s   *embodiedhands.Signals
}

func (m *machine) take(t *testing.T, ops ...fleet.Op) {
	t.Helper()
	for _, o := range ops {
		if _, err := m.log.Add(o, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
}

// events pulls and returns "event from" words, with names for the machines.
func (m *machine) events(t *testing.T, names map[string]string) string {
	t.Helper()
	got, err := m.s.Pull(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, sg := range got {
		out = append(out, sg.Event+" "+names[sg.From])
	}
	return strings.Join(out, ",")
}

// Three machines of one person, each with its own verified copy of a real device list and nothing else: no body cert, no
// owner key, no hands registration.
func TestFleetSignalsE2E(t *testing.T) {
	e, c := bodyEnv(t)
	ctx := context.Background()
	newMachine := func() *machine {
		m := &machine{fleetDev: newFleetDev(t), log: fleet.New()}
		m.s = &embodiedhands.Signals{Gateway: e.srv.URL, Key: e.userKey(-1), AllowHTTP: true, NodeKey: m.priv, Now: c.now,
			Members: func() (keys []string, err error) {
				for _, x := range m.log.State().Members {
					keys = append(keys, x.Device)
				}
				return keys, nil
			}}
		return m
	}
	phone, laptop, pc := newMachine(), newMachine(), newMachine()
	names := map[string]string{phone.pub: "phone", laptop.pub: "laptop", pc.pub: "pc"}
	g := fleetOp(phone.fleetDev, nil, fleet.KindAdd, phone.pub, "personal")
	addLaptop := fleetOp(phone.fleetDev, &g, fleet.KindAdd, laptop.pub, "work")
	addPC := fleetOp(phone.fleetDev, &addLaptop, fleet.KindAdd, pc.pub, "home")
	for _, m := range []*machine{phone, laptop, pc} {
		m.take(t, g, addLaptop, addPC)
	}
	send := func(m *machine, event string, want int) {
		t.Helper()
		if n, err := m.s.Send(ctx, event, ""); err != nil || n != want {
			t.Fatalf("%s from the %s: %d machines, %v", event, names[m.pub], n, err)
		}
	}
	hear := func(m *machine, want string) {
		t.Helper()
		if got := m.events(t, names); got != want {
			t.Fatalf("the %s heard %q, want %q", names[m.pub], got, want)
		}
	}

	send(pc, "build.finished", 2)
	hear(phone, "build.finished pc")
	hear(laptop, "build.finished pc")
	hear(pc, "")
	hear(phone, "") // once only

	// A stranger with a device list of its own that names the phone is not heard.
	evil := newMachine()
	eg := fleetOp(evil.fleetDev, nil, fleet.KindAdd, evil.pub, "")
	evil.take(t, eg, fleetOp(evil.fleetDev, &eg, fleet.KindAdd, phone.pub, ""))
	send(evil, "door.unlocked", 1)
	hear(phone, "")

	// The laptop is stolen. The phone signs the removal; the PC's copy does not have it yet.
	remove := fleetOp(phone.fleetDev, &addPC, fleet.KindRemove, laptop.pub, "")
	phone.take(t, remove)
	send(laptop, "all.quiet", 2)
	hear(phone, "")                // the phone knows: refused
	hear(pc, "all.quiet laptop")   // the PC does not know yet: the limit that the docs name
	pc.take(t, remove)             // its keeper brings the removal
	send(laptop, "still.quiet", 2) // the thief's copy need not say so
	hear(pc, "")
	hear(phone, "")
	// Nobody signals the laptop any more, and with the removal in its own copy it does not even ask.
	send(pc, "alarm.armed", 1)
	hear(laptop, "")
	hear(phone, "alarm.armed pc")
	laptop.take(t, remove)
	if _, err := laptop.s.Pull(ctx); !errors.Is(err, embodiedhands.ErrNotListed) {
		t.Fatalf("a removed machine pulls: %v", err)
	}
	if _, err := laptop.s.Send(ctx, "hello", ""); !errors.Is(err, embodiedhands.ErrNotListed) {
		t.Fatalf("a removed machine sends: %v", err)
	}
	// The PC's body is the PC: a machine on the list cannot let the removed one speak through a cert of its own.
	cert, _ := embodiedbody.SignCert([]string{pc.pub, phone.pub, laptop.pub}, c.now(), c.now().Add(time.Hour), pc.priv)
	sg, _ := embodiedbody.SignSignal(pc.pub, "door.unlocked", "", strings.Repeat("cd", 16), c.now(), laptop.priv)
	if r := e.call("POST", "/v1/embodied/body/signals", e.userKey(-1), Map{"cert": Map{"text": cert.Text, "sig": cert.Sig}, "signal": Map{"text": sg.Text, "sig": sg.Sig}}); r.status != 200 {
		t.Fatalf("the gateway cannot know: %d %s", r.status, r.text)
	}
	hear(phone, "")
}
