package gateway

// Tests for the answer check of attached nodes (node_attach.go collect, NODE-SPEC 3.3): the text
// the gateway received must hash to the completed event's result_sha256 and, when the node sends
// token_events, exactly that many token events must have arrived. Found by the comparison runs
// (scripts/volunteer_compare.sh, 2026-11-12): token events that the per-IP limit refused with 429
// were lost and the answer came back as 200 with no text.
//
// SECURITY: a node's events cross the network one POST at a time, so a lost one must end the job
// with an error (failover), never a truncated success (CWE-354, NIST SI-7). The count value comes
// from the node and is validated (CWE-20).

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

func hexSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// integrityNode is an attached fake node that answers every run_inference with events.
func integrityNode(t *testing.T, events func() []Map) (*attachEnv, string) {
	t.Helper()
	ae := setupAttach(t, nil)
	f := newFakeNode(t, ae)
	f.onRun = func(Map) []Map { return events() }
	f.attach(enroll)
	f.run()
	// Wait until the fake node's capabilities/heartbeat route it before issuing requests (avoids Windows CI no_capacity flake).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ae.gw.attach.mu.Lock()
		p := ae.gw.attach.peers[f.peer]
		routed := p != nil && p.node != nil
		ae.gw.attach.mu.Unlock()
		if routed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(f.shutdown)
	return ae, ae.userKey(-1)
}

func tokenEv(s string) Map { return Map{"type": "token", "token": s} }

func TestAttachedAnswerChecked(t *testing.T) {
	full := "hello world"
	for _, c := range []struct {
		name   string
		events []Map
		status int
		text   string
	}{
		{"complete answer with hash and count", []Map{tokenEv("hello "), tokenEv("world"),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "token_events": 2}}, 200, full},
		{"upper-case hash is accepted", []Map{tokenEv("hello "), tokenEv("world"),
			{"type": "completed", "tokens": 2, "result_sha256": strings.ToUpper(hexSum(full))}}, 200, full},
		{"node without hash or count is not checked", []Map{tokenEv("hello "), tokenEv("world"),
			{"type": "completed", "tokens": 2}}, 200, full},
		{"lost token event is an error, not a short answer", []Map{tokenEv("hello "),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full)}}, 503, ""},
		{"every token event lost is an error, not an empty answer", []Map{
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "token_events": 2}}, 503, ""},
		{"lost event with the full result attached is rebuilt", []Map{tokenEv("hello "),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "result_gzip_b64": gzipB64(t, []byte(full))}}, 200, full},
		{"count short: a lost event may have held tool calls, so no rebuild", []Map{tokenEv("hello "),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "token_events": 2,
				"result_gzip_b64": gzipB64(t, []byte(full))}}, 503, ""},
		{"rebuild refused when the attached result does not match its hash", []Map{tokenEv("hello "),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "result_gzip_b64": gzipB64(t, []byte("hello there"))}}, 503, ""},
		{"count claims more events than arrived", []Map{tokenEv("hello "), tokenEv("world"),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "token_events": 3}}, 503, ""},
		{"count that is not a number never matches", []Map{tokenEv("hello "), tokenEv("world"),
			{"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "token_events": "2"}}, 503, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			evs := c.events
			ae, k := integrityNode(t, func() []Map { return evs })
			r := ae.call("POST", "/v1/chat/completions", k, chat("hi", nil))
			if c.status == 200 {
				eq(t, r.status, 200, r.text)
				eq(t, r.json["choices"].([]any)[0].(Map)["message"].(Map)["content"], c.text, "content")
				return
			}
			if r.status < 500 {
				t.Fatalf("status %d, want a server error: %s", r.status, r.text)
			}
			if strings.Contains(r.text, "hello") {
				t.Fatalf("a partial answer reached the client: %s", r.text)
			}
		})
	}
}

// A streamed answer has already sent its first tokens when the loss shows, so it must end with an
// error line instead of a clean "done".
func TestAttachedStreamWithLostTokenEndsInError(t *testing.T) {
	full := "hello world"
	ae, k := integrityNode(t, func() []Map {
		return []Map{tokenEv("hello "), {"type": "completed", "tokens": 2, "result_sha256": hexSum(full), "token_events": 2}}
	})
	s := ae.call("POST", "/api/chat", k, chat("hi", nil))
	if strings.Contains(s.text, `"done":true`) {
		t.Fatalf("stream ended as a success after a lost token: %q", s.text)
	}
	if !strings.Contains(s.text, "error") {
		t.Fatalf("stream did not end with an error: %s", s.text)
	}
}

func TestTokenEventsMatch(t *testing.T) {
	for _, c := range []struct {
		v    any
		n    int
		want bool
	}{
		{nil, 5, true}, // absent (see below)
		{float64(3), 3, true},
		{float64(0), 0, true},
		{float64(3), 2, false},
		{float64(-1), 0, false},
		{2.5, 2, false},
		{float64(2e9), 0, false},
		{"3", 3, false},
		{true, 1, false},
	} {
		ev := Map{"type": "completed"}
		if c.v != nil {
			ev["token_events"] = c.v
		}
		if got := tokenEventsMatch(ev, c.n); got != c.want {
			t.Errorf("tokenEventsMatch(%v, %d) = %v, want %v", c.v, c.n, got, c.want)
		}
	}
	// An explicit JSON null is present but not a number: it never matches.
	if tokenEventsMatch(Map{"token_events": nil}, 0) {
		t.Error("token_events null matched")
	}
}

// An attached node's requests go to its own bucket, so API clients and other nodes behind the same
// address no longer use up its allowance; the bucket is still bounded, and requests without a live
// session keep the per-IP limit (NIST SC-5).
func TestAttachedPeerHasItsOwnRateBucket(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.IPRateRPS, c.IPRateBurst = 1, 3 })
	f := newFakeNode(t, ae)
	f.attach(enroll) // hello and auth use two of the address's three tokens
	hb := Map{"status": Map{"active_jobs": 0}}
	for i := 0; i < 25; i++ { // over the per-IP burst (3), within the peer's own (30)
		if st, m := f.post("/v1/node/heartbeat", f.token, hb); st != 200 {
			t.Fatalf("heartbeat %d = %d %v: the peer was charged to the per-IP bucket", i, st, m)
		}
	}
	limited := false
	for i := 0; i < 15 && !limited; i++ {
		st, _ := f.post("/v1/node/heartbeat", f.token, hb)
		limited = st == 429
	}
	if !limited {
		t.Fatal("the peer's own bucket did not limit 40 heartbeats in a row")
	}
	// No session: the per-IP bucket, which hello and auth left with one token.
	codes := []int{}
	for i := 0; i < 3; i++ {
		r, err := http.Get(ae.node.URL + "/health")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		codes = append(codes, r.StatusCode)
	}
	if codes[len(codes)-1] != 429 {
		t.Fatalf("requests without a session were not limited per IP: %v", codes)
	}
}
