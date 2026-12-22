package gateway

// shared_relay_trace_test.go -- relayed trace joining (GATEWAY_RELAY_TRACE_JOIN, PRC-B-41): a user request on replica B
// runs on a node attached to replica A through the replica relay. With the switch on, A's spans (relay.serve and the
// node's node.ack_wait / node.generate / backend.*) land in B's trace under B's node.attempt span; with it off, A
// records nothing for the relayed job. Security coverage: the parent travels inside the HMAC-checked forward request
// only (a client traceparent still never reaches A, CWE-345); no prompt or answer reaches the collector (CWE-532).

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

func TestRelayTraceJoin(t *testing.T) {
	for _, on := range []bool{false, true} {
		col := newCollector(t)
		mr := miniredis.RunT(t)
		key := filepath.Join(t.TempDir(), "node.key")
		trace := func(c *Config) {
			c.NodeKeyFile = key
			c.Tracing, c.TracingEndpoint = "otlp", col.srv.URL
		}
		a := setupAttach(t, trace)
		b := setup(t, trace)
		for _, g := range []*Gateway{a.gw, b.gw} {
			g.Cfg.ReplicaRelay, g.Cfg.RelayTraceJoin = true, on
			if err := g.UseSharedState(sharedClient(t, mr)); err != nil {
				t.Fatal(err)
			}
			g.relay.start()
		}
		f := newFakeNode(t, a)
		f.attach(enroll)
		f.mu.Lock()
		f.onRun = func(Map) []Map {
			return []Map{{"type": "token", "token": "relayed-secret-answer"},
				{"type": "completed", "tokens": 3, "eval_duration": 2e6}}
		}
		f.mu.Unlock()
		f.run()
		waitFor(t, func() bool { return len(attachedNodes(a.gw)) == 1 }, "node routed on A")
		a.gw.relay.syncOnce()
		b.gw.relay.syncOnce()
		prompt := "relayed-private-prompt-42"
		r := b.call("POST", "/api/chat", b.userKey(-1), chat(prompt, Map{"stream": false}))
		eq(t, r.status, 200, r.text)
		f.shutdown()
		// The home replica (A) ends its spans after the answer has left for B, so on a busy machine they can miss the
		// first flush. Flush until they are there; when they never come, waitFor fails the test.
		var ss []exportedSpan
		waitFor(t, func() bool {
			flushTraces(a.gw)
			flushTraces(b.gw)
			ss = col.spans(t)
			return !on || (len(findSpans(ss, "relay.serve")) > 0 && len(findSpans(ss, "node.generate")) > 0)
		}, "the home replica's spans relay.serve and node.generate")
		attempts := findSpans(ss, "node.attempt")
		serves := findSpans(ss, "relay.serve")
		gens := findSpans(ss, "node.generate")
		if len(attempts) != 1 || attempts[0].Attrs["p2p.node.transport"] != "relay" {
			t.Fatalf("on=%v: caller attempt spans: %+v", on, attempts)
		}
		if !on {
			if len(serves) != 0 || len(gens) != 0 {
				t.Fatalf("trace join off, yet the home replica recorded spans: %+v", ss)
			}
			continue
		}
		if len(serves) != 1 || len(gens) != 1 {
			t.Fatalf("home replica spans missing: %+v", ss)
		}
		s, at := serves[0], attempts[0]
		if s.TraceID != at.TraceID || s.ParentSpanID != at.SpanID {
			t.Fatalf("relay.serve did not join the caller's trace: serve %+v attempt %+v", s, at)
		}
		if gens[0].TraceID != at.TraceID || gens[0].ParentSpanID != s.SpanID {
			t.Fatalf("node.generate is not under relay.serve: %+v", gens[0])
		}
		if ev := findSpans(ss, "backend.eval"); len(ev) != 1 || ev[0].ParentSpanID != gens[0].SpanID {
			t.Fatalf("backend.eval: %+v", ev)
		}
		all := col.all()
		for _, secret := range []string{prompt, "relayed-secret-answer"} {
			if strings.Contains(all, secret) {
				t.Fatalf("%q reached the trace collector", secret)
			}
		}
	}
}
