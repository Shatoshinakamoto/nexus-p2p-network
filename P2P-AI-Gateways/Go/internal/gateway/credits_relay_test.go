package gateway

// credits_relay_test.go -- contributor credits for relayed jobs (PC-RS-4 finding, 2026-12-12): two replicas of one
// deployment share Redis (approvals, credits ledger, replica relay). A node attached to replica A is approved for a
// contributor; users chat on A (local) and on B (relayed, and with GATEWAY_NODE_SESSIONS=failover home-less). Every
// served chat must earn the contributor exactly once: never zero (the bug: a request entering at B earned nothing),
// never twice (both replicas booking the same job).

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func TestRelayedJobsEarnCreditsExactlyOnce(t *testing.T) {
	for _, mode := range []string{"local", "failover"} {
		t.Run(mode, func(t *testing.T) {
			mr := miniredis.RunT(t)
			key := filepath.Join(t.TempDir(), "node.key")
			clock := &testClock{t: time.Unix(1_800_000_000, 0)}
			start := func() *attachEnv {
				e := creditsEnv(t, func(c *Config) { c.NodeKeyFile = key })
				e.gw.attach.approvals.now = clock.now
				e.gw.Cfg.ReplicaRelay, e.gw.Cfg.NodeSessions = true, mode // after Validate: the test passes its own Redis
				if err := e.gw.UseSharedState(sharedClient(t, mr)); err != nil {
					t.Fatal(err)
				}
				e.gw.relay.start()
				return e
			}
			a, b := start(), start()
			contrib := a.call("POST", "/v1/admin/keys", adminKey, Map{"name": "contributor", "monthly_token_cap": 0})
			eq(t, contrib.status, 201, contrib.text)
			cid := contrib.json["id"].(string)
			f := newFakeNode(t, a)
			f.attach(enroll)
			f.run()
			t.Cleanup(f.shutdown)
			r := a.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public", "contributor_key": cid})
			eq(t, r.status, 200, r.text)
			waitFor(t, func() bool { return len(attachedNodes(a.gw)) == 1 }, "node routed on A")
			clock.add(approvalSyncInterval) // B sees the shared approval
			a.gw.relay.syncOnce()
			b.gw.relay.syncOnce()
			if len(relayed(b.gw)) != 1 {
				t.Fatal("B does not route A's node")
			}
			pending := func(e *attachEnv) int64 {
				v := e.gw.credits.view(cid)
				if v == nil {
					return 0
				}
				return v["pending"].(int64)
			}
			// One chat on A (the node's replica): the unit of credit for one answer.
			eq(t, a.call("POST", "/api/chat", a.userKey(-1), chat("hi", Map{"stream": false})).status, 200, "chat on A")
			one := pending(a)
			if one <= 0 {
				t.Fatal("a local chat earned nothing")
			}
			// One chat on B (relayed): earns once more, seen the same on both replicas (shared ledger).
			c := b.call("POST", "/api/chat", b.userKey(-1), chat("hi", Map{"stream": false}))
			eq(t, c.status, 200, c.text)
			if got := pending(b); got != 2*one {
				t.Fatalf("after a relayed chat pending = %d, want %d (booked %s)", got, 2*one,
					map[bool]string{true: "twice", false: "not at all"}[got > 2*one])
			}
			if pending(a) != pending(b) {
				t.Fatalf("replicas disagree: A %d, B %d", pending(a), pending(b))
			}
			// Streamed relayed chat: once again.
			s := b.call("POST", "/api/chat", b.userKey(-1), chat("hi", Map{"stream": true}))
			eq(t, s.status, 200, s.text)
			waitFor(t, func() bool { return pending(b) >= 3*one }, "streamed relayed chat booked")
			time.Sleep(200 * time.Millisecond)
			if got := pending(b); got != 3*one {
				t.Fatalf("after a streamed relayed chat pending = %d, want %d", got, 3*one)
			}
		})
	}
}
