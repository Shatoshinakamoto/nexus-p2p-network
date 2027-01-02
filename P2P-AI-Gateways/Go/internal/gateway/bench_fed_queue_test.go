// Tests of the exchange behind the benchmark queue that a federation shares (bench_fed_queue.go): real gateways as hub and
// members, over TLS.
//
// SECURITY: they assert that only approved members at trust "trusted" take part (CWE-285), that the records of a member
// that loses this trust disappear everywhere (CWE-613), that bad requests and records are refused (CWE-20, CWE-347), that
// a member believes only signed answers to its own request (CWE-294, CWE-345), and the caps (CWE-770).
package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/benchnet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// queueHub is a hub that keeps the shared queue.
func queueHub(t *testing.T, change func(*Config)) *hubEnv {
	t.Helper()
	return newHubEnv(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.BenchFederationHub = "queue"
		if change != nil {
			change(c)
		}
	})
}

// queueMember joins a gateway that uses the shared queue of he, at trust "trusted".
func queueMember(t *testing.T, he *hubEnv, label string, change func(*Config)) *memberGW {
	t.Helper()
	dir := t.TempDir()
	mg := he.realMemberWith(t, he.token(t, label), func(c *Config) {
		benchVerifyCfg(dir, 0, 3)(c)
		c.Fabric.Hub, c.Fabric.HubDir = "on", filepath.Join(dir, "hub")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmPollSec = "both", "federation", 10
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		if change != nil {
			change(c)
		}
	})
	if err := mg.gw.Cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := mg.m.connect(context.Background()); err != nil {
		t.Fatalf("%s connect: %v", label, err)
	}
	beatMember(t, mg)
	he.approve(t, mg.m.memberID, "trusted")
	return mg
}

var queueTestStart = time.Now()

// queueRec is a job record of the peer with this seed; n makes different ones.
func queueRec(t *testing.T, seed byte, n int) []byte {
	t.Helper()
	raw, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchJobFormat, "model_cid": benchCID,
		"pack_cid": benchTestPack, "benchmark": "gsm8k", "tier": "quick", "shards": int64(1), "verify_permille": int64(0),
		"posted_at": benchnet.Stamp(queueTestStart.Add(-time.Duration(n) * time.Second)),
		"needs":     map[string]any{"disk_mb": int64(0), "ram_mb": int64(0), "vram_mb": int64(0), "modality": "text"}},
		peerKey(seed), time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// bring puts a record that this gateway made into its store.
func bring(t *testing.T, s *benchnet.Store, recs ...[]byte) {
	t.Helper()
	for _, raw := range recs {
		if fresh, err := s.Add(raw, benchnet.Origin{}); err != nil || !fresh {
			t.Fatalf("add: %v %v", fresh, err)
		}
	}
}

// holds lists what a store has, as "label:content id", sorted.
func holds(s *benchnet.Store) []string {
	out := []string{}
	for _, x := range s.Since("", 0, 1000, 1<<30, nil).Recs {
		out = append(out, x.Origin.Label+":"+x.CID)
	}
	slices.Sort(out)
	return out
}

func (mg *memberGW) label() string { return benchMemberLabel(mg.m.memberID) }

// sync is one exchange with the hub: "" or its error.
func (mg *memberGW) sync() string {
	if err := mg.gw.benchFedSync(context.Background()); err != nil {
		return err.Error()
	}
	return ""
}

func wantHolds(t *testing.T, what string, s *benchnet.Store, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := holds(s); !slices.Equal(got, want) {
		t.Fatalf("%s holds %d records %v\nwant %v", what, len(got), got, want)
	}
}

func TestBenchFedQueueConfig(t *testing.T) {
	dir := t.TempDir()
	good := func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.Bench, c.Fabric.BenchResultsDir = "on", filepath.Join(dir, "results")
		c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL, c.Fabric.BenchSwarmPollSec = "both", "federation", 10
		c.Federation, c.FederationURL, c.FederationHubKeys = "on", "https://hub.example", []string{strings.Repeat("ab", 32)}
		c.FederationTokenFile, c.FederationKeyFile = filepath.Join(dir, "t"), filepath.Join(dir, "k")
	}
	hub := func(c *Config) {
		good(c)
		hubConfig(dir)(c)
		c.Federation, c.Fabric.BenchFederationHub = "off", "queue"
	}
	for name, x := range map[string]struct {
		change func(*Config)
		want   string // "": valid
	}{
		"member":                 {good, ""},
		"hub":                    {hub, ""},
		"hub without a relay":    {func(c *Config) { hub(c); c.Fabric.BenchSwarm, c.Fabric.BenchSwarmURL = "off", "" }, ""},
		"both":                   {func(c *Config) { hub(c); c.Federation = "on" }, ""},
		"no federation":          {func(c *Config) { good(c); c.Federation = "off" }, "needs GATEWAY_FEDERATION=on"},
		"a hub that was found":   {func(c *Config) { good(c); c.PublicOffer = true }, "GATEWAY_"},
		"small answers":          {func(c *Config) { good(c); c.MaxBodyBytes = 1 << 19 }, "GATEWAY_MAX_BODY_BYTES"},
		"queue without a hub":    {func(c *Config) { good(c); c.Fabric.BenchFederationHub = "queue" }, "needs GATEWAY_FEDERATION_HUB=on"},
		"another word":           {func(c *Config) { hub(c); c.Fabric.BenchFederationHub = "yes" }, "off, on or queue"},
		"another address":        {func(c *Config) { good(c); c.Fabric.BenchSwarmURL = "https://hub.example" }, "or federation"},
		"nothing uses it":        {func(c *Config) { good(c); c.Fabric.BenchSwarm, c.Federation = "off", "off" }, ""},
		"a hub that only relays": {func(c *Config) { hub(c); c.Fabric.BenchFederationHub = "on" }, "GATEWAY_BENCH_FEDERATION_HUB=queue"},
	} {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
		x.change(&c)
		if err := c.Validate(); (err == nil) != (x.want == "") || (err != nil && !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}

// What one gateway brings, all others get, with the hub's word for who brought it.
func TestBenchFedQueueExchange(t *testing.T) {
	he := queueHub(t, nil)
	a, b := queueMember(t, he, "gw-a", nil), queueMember(t, he, "gw-b", nil)
	hub, sa, sb := he.gw.benchQ.store, a.gw.benchSwarm.store, b.gw.benchSwarm.store
	ra, rb, rh := queueRec(t, 1, 0), queueRec(t, 2, 0), queueRec(t, 3, 0)
	ca, cb, ch := sharepkg.CIDOf(ra), sharepkg.CIDOf(rb), sharepkg.CIDOf(rh)
	bring(t, sa, ra)
	bring(t, sb, rb)
	bring(t, hub, rh)
	for _, mg := range []*memberGW{a, b, a} {
		if code := mg.sync(); code != "" {
			t.Fatal(code)
		}
	}
	wantHolds(t, "hub", hub, ":"+ch, a.label()+":"+ca, b.label()+":"+cb)
	wantHolds(t, "a", sa, ":"+ca, "hub:"+ch, b.label()+":"+cb)
	wantHolds(t, "b", sb, ":"+cb, "hub:"+ch, a.label()+":"+ca)
	if logs := he.logs.String(); strings.Count(logs, "bench_queue_joined") != 2 || strings.Contains(logs, "bench_queue_refused") {
		t.Fatalf("hub log: %s", logs)
	}

	// Once the copies are complete, a call carries nothing.
	link := a.gw.benchSwarm.link
	if a.sync() != "" || a.gw.benchSwarm.link.after != link.after || link.after == 0 || len(link.news(sa).Recs) != 0 {
		t.Fatalf("link %+v, then %+v", link, a.gw.benchSwarm.link)
	}

	// A gateway that starts again gets back what it brought, as its own, and does not send it once more.
	a.gw.benchSwarm = newBenchSwarmRelay(a.gw.benchRelayStore())
	sa = a.gw.benchSwarm.store
	if code := a.sync(); code != "" {
		t.Fatal(code)
	}
	wantHolds(t, "a after its restart", sa, ":"+ca, "hub:"+ch, b.label()+":"+cb)
	if news := a.gw.benchSwarm.link.news(sa).Recs; len(news) != 0 {
		t.Fatalf("%d records would go back", len(news))
	}
	more := queueRec(t, 1, 5)
	bring(t, sa, more)
	if a.sync() != "" || b.sync() != "" {
		t.Fatal("no exchange")
	}
	wantHolds(t, "b", sb, ":"+cb, "hub:"+ch, a.label()+":"+ca, a.label()+":"+sharepkg.CIDOf(more))

	// The hub starts again with nothing: the members bring all of theirs, also what they had from an earlier run.
	he.gw.benchQ = newBenchFedQueue()
	hub = he.gw.benchQ.store
	for _, mg := range []*memberGW{a, b, a} {
		if code := mg.sync(); code != "" {
			t.Fatal(code)
		}
	}
	wantHolds(t, "hub after its restart", hub, a.label()+":"+ca, a.label()+":"+sharepkg.CIDOf(more), b.label()+":"+cb)
	wantHolds(t, "a", sa, ":"+ca, ":"+sharepkg.CIDOf(more), b.label()+":"+cb)
	wantHolds(t, "b", sb, ":"+cb, a.label()+":"+ca, a.label()+":"+sharepkg.CIDOf(more))
}

// More records than one call carries, in both directions.
func TestBenchFedQueuePages(t *testing.T) {
	he := queueHub(t, nil)
	a, b := queueMember(t, he, "gw-a", nil), queueMember(t, he, "gw-b", nil)
	const each = benchSyncRecords + 20
	for i := range each {
		bring(t, a.gw.benchSwarm.store, queueRec(t, 1, i))
		bring(t, b.gw.benchSwarm.store, queueRec(t, 2, i))
	}
	for _, mg := range []*memberGW{a, b, a} {
		if code := mg.sync(); code != "" {
			t.Fatal(code)
		}
	}
	for what, s := range map[string]*benchnet.Store{"hub": he.gw.benchQ.store, "a": a.gw.benchSwarm.store, "b": b.gw.benchSwarm.store} {
		if s.Len() != 2*each {
			t.Errorf("%s holds %d records", what, s.Len())
		}
	}
}

// SECURITY: a member that is no longer trusted gets nothing more, and what it brought disappears from all copies.
func TestBenchFedQueueTrustEnds(t *testing.T) {
	he := queueHub(t, nil)
	a, b := queueMember(t, he, "gw-a", nil), queueMember(t, he, "gw-b", nil)
	sa, sb := a.gw.benchSwarm.store, b.gw.benchSwarm.store
	ra, rb := queueRec(t, 1, 0), queueRec(t, 2, 0)
	bring(t, sa, ra)
	bring(t, sb, rb)
	for _, mg := range []*memberGW{a, b, a} {
		if code := mg.sync(); code != "" {
			t.Fatal(code)
		}
	}
	he.approve(t, a.m.memberID, "public")
	if code := a.sync(); code != "not_trusted" {
		t.Fatalf("a: %q", code)
	}
	wantHolds(t, "a", sa, ":"+sharepkg.CIDOf(ra)) // only its own
	if code := b.sync(); code != "" {
		t.Fatal(code)
	}
	wantHolds(t, "hub", he.gw.benchQ.store, b.label()+":"+sharepkg.CIDOf(rb))
	wantHolds(t, "b", sb, ":"+sharepkg.CIDOf(rb))
	if !strings.Contains(he.logs.String(), "bench_queue_forgot") {
		t.Fatal("nothing in the hub's log")
	}
	he.approve(t, a.m.memberID, "trusted") // and back
	if a.sync() != "" || b.sync() != "" {
		t.Fatal("no exchange")
	}
	wantHolds(t, "a", sa, ":"+sharepkg.CIDOf(ra), b.label()+":"+sharepkg.CIDOf(rb))
	wantHolds(t, "b", sb, ":"+sharepkg.CIDOf(rb), a.label()+":"+sharepkg.CIDOf(ra))

	// Revoked: its session has ended too.
	if r := he.call("DELETE", "/v1/admin/federation/members/"+a.m.memberID, adminKey, nil); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.text)
	}
	if code := a.sync(); code != "not_connected" {
		t.Fatalf("a: %q", code)
	}
	if b.sync() != "" {
		t.Fatal("no exchange")
	}
	wantHolds(t, "b", sb, ":"+sharepkg.CIDOf(rb))
}

// SECURITY: what the hub refuses.
func TestBenchFedQueueHubRefuses(t *testing.T) {
	he := queueHub(t, nil)
	rm := he.joinedRaw(t, "trusted", Map{"trusted": 1})
	good := queueRec(t, 1, 0)
	const run, epoch = "00112233445566aa", "aabbccddeeff0011"
	body := func(change func(Map)) Map {
		m := Map{"run": run, "epoch": "", "after": 0, "records": []string{base64.StdEncoding.EncodeToString(good)}}
		if change != nil {
			change(m)
		}
		return m
	}
	for name, x := range map[string]struct {
		change func(Map)
		want   int
	}{
		"as it should be":  {nil, 200},
		"another epoch":    {func(m Map) { m["epoch"], m["after"] = epoch, 7 }, 200},
		"no records":       {func(m Map) { m["records"] = []string{} }, 200},
		"no run":           {func(m Map) { delete(m, "run") }, 400},
		"bad run":          {func(m Map) { m["run"] = "../../etc/passwd" }, 400},
		"bad epoch":        {func(m Map) { m["epoch"] = "x" }, 400},
		"negative place":   {func(m Map) { m["after"] = -1 }, 400},
		"unknown field":    {func(m Map) { m["from"] = "hub" }, 400},
		"not base64":       {func(m Map) { m["records"] = []string{"%%%"} }, 400},
		"too many records": {func(m Map) { m["records"] = slices.Repeat([]string{"e30="}, benchSyncRecords+1) }, 400},
		"too large":        {func(m Map) { m["records"] = []string{strings.Repeat("A", benchSyncMax)} }, 413},
	} {
		if st, out := rm.post(benchSyncPath, rm.session, body(x.change)); st != x.want {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	req, _ := http.NewRequest("POST", he.srv.URL+benchSyncPath, strings.NewReader(`{"run":"`+run+`","epoch":"","after":0,"records":[]} {}`))
	req.Header.Set("Authorization", "Bearer "+rm.session)
	if r, err := he.srv.Client().Do(req); err != nil || r.StatusCode != 400 {
		t.Fatalf("two values: %v %v", r, err)
	}
	// Each record is looked at by itself. SECURITY: nothing of a refused one gets into the answer or the log (CWE-117).
	tampered := bytes.Replace(good, []byte(`"quick"`), []byte(`"full"`), 1)
	st, env := rm.post(benchSyncPath, rm.session, body(func(m Map) {
		m["records"] = []string{base64.StdEncoding.EncodeToString(tampered), base64.StdEncoding.EncodeToString([]byte("<script>")),
			base64.StdEncoding.EncodeToString(make([]byte, benchFedMaxRecord+1)), base64.StdEncoding.EncodeToString(queueRec(t, 2, 0))}
	}))
	raw, _ := json.Marshal(env)
	v, _ := newFedVerifier([]string{he.pubHex()}, 4<<20)
	cmd, code := v.verify(raw, he.h.hubID, time.Now().Unix())
	if st != 200 || code != "" {
		t.Fatalf("%d %q", st, code)
	}
	out := cmd["bench_sync"].(map[string]any)
	if refused := out["refused"].(map[string]any); len(refused) != 3 || refused["too_big"] != float64(1) || refused["bad_json"] != float64(1) ||
		len(out["records"].([]any)) != 0 || out["run"] != run {
		t.Fatalf("answer: %v", out)
	}
	if he.gw.benchQ.store.Len() != 2 || !strings.Contains(he.logs.String(), "bench_queue_refused") || strings.Contains(he.logs.String(), "script") {
		t.Fatalf("%d records; log %s", he.gw.benchQ.store.Len(), he.logs.String())
	}

	// Who may call at all.
	if st, _ := rm.post(benchSyncPath, "", body(nil)); st != 401 {
		t.Fatalf("no session: %d", st)
	}
	he.approve(t, rm.id, "public")
	if st, out := rm.post(benchSyncPath, rm.session, body(nil)); st != 403 {
		t.Fatalf("public trust: %d %v", st, out)
	}
	pending := he.rawMember(t, he.token(t, "pending"))
	if pending.join() != 200 {
		t.Fatal("no session")
	}
	if st, out := pending.post(benchSyncPath, pending.session, body(nil)); st != 403 {
		t.Fatalf("not approved: %d %v", st, out)
	}
	he.approve(t, rm.id, "trusted")
	he.gw.benchQ.calls = NewRateLimiter(0.001, 1, MonoClock, 10)
	if st, _ := rm.post(benchSyncPath, rm.session, body(nil)); st != 200 {
		t.Fatalf("first call: %d", st)
	}
	if st, _ := rm.post(benchSyncPath, rm.session, body(nil)); st != 429 {
		t.Fatalf("too many calls: %d", st)
	}
	he.gw.benchQ = nil
	if st, _ := rm.post(benchSyncPath, rm.session, body(nil)); st != 403 {
		t.Fatalf("no shared queue: %d", st)
	}
}

// alter is a transport that changes the hub's answers to the exchange.
type alter struct {
	http.RoundTripper
	do func([]byte) []byte
}

func (a alter) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := a.RoundTripper.RoundTrip(r)
	if err != nil || r.URL.Path != benchSyncPath {
		return res, err
	}
	raw, err := io.ReadAll(res.Body)
	res.Body.Close()
	raw = a.do(raw)
	res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
	return res, err
}

// SECURITY: a member believes only what its hub signed, for this very request.
func TestBenchFedQueueAnswers(t *testing.T) {
	he := queueHub(t, nil)
	a := queueMember(t, he, "gw-a", nil)
	bring(t, he.gw.benchQ.store, queueRec(t, 3, 0))
	if code := a.sync(); code != "" {
		t.Fatal(code)
	}
	bring(t, he.gw.benchQ.store, queueRec(t, 3, 1))
	plain := a.m.client.Transport
	store, link := a.gw.benchSwarm.store, a.gw.benchSwarm.link
	var kept []byte // an answer that the member has seen already
	signed := func(change func(*benchSyncOut)) func([]byte) []byte {
		return func([]byte) []byte {
			out := benchSyncOut{Run: link.run, Epoch: link.epoch, From: link.after, Next: link.after + 1,
				Records: []benchSyncRecord{{From: "hub", Record: queueRec(t, 4, 0)}}}
			change(&out)
			env, _ := he.h.sign(Map{"command_id": randHex(8), "type": benchSyncType, benchSyncType: out})
			b, _ := json.Marshal(env)
			return b
		}
	}
	other := queueHub(t, nil)
	for name, x := range map[string]struct {
		do   func([]byte) []byte
		want string
	}{
		"not JSON":                        {func([]byte) []byte { return []byte("x") }, "bad_hub_answer"},
		"not signed":                      {func([]byte) []byte { return []byte(`{"bench_sync":{}}`) }, "bad_hub_answer"},
		"another hub":                     {func([]byte) []byte { return signedBy(other.h, benchSyncOut{Run: link.run}) }, "bad_hub_answer"},
		"another type":                    {func([]byte) []byte { return signedAs(he.h, "fed_bench_records", benchSyncOut{Run: link.run}) }, "bad_hub_answer"},
		"another run":                     {signed(func(o *benchSyncOut) { o.Run = "0123456789abcdef" }), "bad_hub_answer"},
		"another place":                   {signed(func(o *benchSyncOut) { o.From++; o.Next++ }), "bad_hub_answer"},
		"back in time":                    {signed(func(o *benchSyncOut) { o.Next = 0 }), "bad_hub_answer"},
		"a new epoch, not from its start": {signed(func(o *benchSyncOut) { o.Epoch = "0123456789abcdef" }), "bad_hub_answer"},
		"no epoch":                        {signed(func(o *benchSyncOut) { o.Epoch, o.From = "", 0 }), "bad_hub_answer"},
		"bad origin":                      {signed(func(o *benchSyncOut) { o.Records[0].From = "swarm" }), "bad_hub_answer"},
		"too many":                        {signed(func(o *benchSyncOut) { o.Records = make([]benchSyncRecord, benchSyncRecords+1) }), "bad_hub_answer"},
		"too long":                        {func([]byte) []byte { return make([]byte, benchSyncMax+1) }, "hub_answer_too_large"},
	} {
		a.m.client.Transport = alter{plain, x.do}
		if code := a.sync(); code != x.want || store.Len() != 1 || a.gw.benchSwarm.link != link {
			t.Errorf("%s: %q, %d records, link %+v", name, code, store.Len(), a.gw.benchSwarm.link)
		}
	}
	// A record that doesn't verify is left out, the others count.
	a.m.client.Transport = alter{plain, signed(func(o *benchSyncOut) {
		o.Records = append(o.Records, benchSyncRecord{From: "hub", Record: bytes.Replace(queueRec(t, 4, 1), []byte("quick"), []byte("full"), 1)})
	})}
	if code := a.sync(); code != "" || store.Len() != 2 {
		t.Fatalf("%q, %d records", code, store.Len())
	}
	// The same answer again, although it fits the request.
	a.gw.benchSwarm.link = link
	a.m.client.Transport = alter{plain, func(raw []byte) []byte { kept = raw; return raw }}
	if code := a.sync(); code != "" {
		t.Fatal(code)
	}
	a.gw.benchSwarm.link = link
	a.m.client.Transport = alter{plain, func([]byte) []byte { return kept }}
	if code := a.sync(); code != "bad_hub_answer" {
		t.Fatalf("replayed: %q", code)
	}
}

func signedAs(h *fedHub, typ string, body any) []byte {
	env, _ := h.sign(Map{"command_id": randHex(8), "type": typ, typ: body})
	b, _ := json.Marshal(env)
	return b
}

func signedBy(h *fedHub, out benchSyncOut) []byte { return signedAs(h, benchSyncType, out) }

// Every other way in which an exchange can fail has its code, and none of them stops the queue.
func TestBenchFedQueueCodes(t *testing.T) {
	he := queueHub(t, nil)
	a := queueMember(t, he, "gw-a", nil)
	status := func(code int) { // the hub answers with this one
		a.m.client.Transport = statusOnly(code)
	}
	plain := a.m.client.Transport
	for code, want := range map[int]string{401: "not_connected", 403: "not_trusted", 429: "hub_busy", 500: "hub_refused", 404: "hub_refused"} {
		status(code)
		if got := a.sync(); got != want {
			t.Errorf("%d: %q", code, got)
		}
	}
	a.m.client.Transport = plain
	a.m.mu.Lock()
	tok := a.m.session
	a.m.session = ""
	a.m.mu.Unlock()
	if got := a.sync(); got != "not_connected" {
		t.Fatalf("no session: %q", got)
	}
	a.m.mu.Lock()
	a.m.session, a.m.hubBenchQueue = tok, false
	a.m.mu.Unlock()
	if got := a.sync(); got != "hub_has_no_queue" {
		t.Fatalf("no queue: %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.m.hubBenchQueue = true
	if err := a.gw.benchFedSync(ctx); err == nil || err.Error() != "hub_unreachable" {
		t.Fatalf("out of time: %v", err)
	}
	if r := a.call("GET", "/v1/bench/swarm", a.userKey(-1), nil); r.status != 200 || r.json["via"] != "federation" || r.json["records"] != float64(0) {
		t.Fatalf("status: %d %s", r.status, r.text)
	}
}

type statusOnly int

func (c statusOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: int(c), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"error":{"code":"x%d"}}`, c))), Request: r}, nil
}
