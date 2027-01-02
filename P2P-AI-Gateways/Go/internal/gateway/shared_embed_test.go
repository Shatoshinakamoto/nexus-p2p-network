package gateway

// shared_embed_test.go -- embeddings on a node of another replica (shared_embed.go, PRC-E-03), on the two-replica
// fixture of shared_node_failover_test.go.
//
// Security coverage: the vectors arrive although the node's replica stopped in the middle; a result from a node the
// command was not sent to is dropped (CWE-639); invalid vectors are refused (CWE-20); a request whose answer could
// not fit goes nowhere (CWE-770); without failover mode a relayed node is never asked; no job record is left behind.

import (
	"strings"
	"testing"
	"time"
)

// takeEmbed heartbeats f until an embed command arrives and returns its command id and body.
func takeEmbed(t *testing.T, f *fakeNode) (string, Map) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		st, m := f.post("/v1/node/heartbeat", f.token, Map{"status": Map{"active_jobs": 0,
			"loaded": []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}}}})
		if st != 200 {
			continue
		}
		cmds, _ := m["commands"].([]any)
		for _, c := range cmds {
			cmd, err := f.verify(c.(Map))
			if err != nil {
				t.Fatalf("a command failed the node's envelope check: %v", err)
			}
			if cmd["type"] == "embed" {
				return cmd["command_id"].(string), cmd["embed"].(Map)
			}
		}
	}
	t.Fatal("no embed command reached the node")
	return "", nil
}

// newEmbedPair is newFailPair with a node that lists embed_v1, relayed to B.
func newEmbedPair(t *testing.T) *failPair {
	t.Helper()
	p := newFailPair(t)
	p.f.sendCapsWith(Map{"features": []any{"embed_v1"}})
	p.a.gw.relay.syncOnce()
	p.b.gw.relay.syncOnce()
	if r := relayed(p.b.gw); len(r) != 1 || !r[0].Embeds {
		t.Fatalf("B routes %d relayed nodes; want one that offers embeddings", len(r))
	}
	return p
}

func TestRelayedEmbedSurvivesTheHolder(t *testing.T) {
	p := newEmbedPair(t)
	done := make(chan resp, 1)
	go func() {
		done <- p.b.call("POST", "/v1/embeddings", p.b.userKey(-1), Map{"model": "m", "input": []string{"abc", "de"}})
	}()
	cid, body := takeEmbed(t, p.f) // through Redis to A's heartbeat
	eq(t, body["model_digest"], strings.Repeat("a", 64), "the command pins the digest")
	p.crashA()
	res := honestEmbed(body)
	res["command_id"] = cid
	if st, _ := p.f.post("/v1/node/command_result", p.f.token, res); st != 200 { // B takes the session over
		t.Fatalf("command_result on B = %d", st)
	}
	select {
	case r := <-done:
		eq(t, r.status, 200, "embeddings after the crash: "+r.text)
		data := r.json["data"].([]any)
		eq(t, len(data), 2, "two vectors")
		eq(t, data[0].(Map)["embedding"].([]any)[0].(float64), 3.0, "first vector is for abc")
	case <-time.After(10 * time.Second):
		t.Fatal("the embeddings request hung after its node's replica stopped")
	}
	for _, k := range p.mr.Keys() {
		if strings.Contains(k, ":nsess:job:") || strings.Contains(k, ":nsess:cmd:") {
			t.Fatalf("the finished job left %s in Redis", k)
		}
	}
}

func TestRelayedEmbedChecksTheAnswer(t *testing.T) {
	p := newEmbedPair(t)
	done := make(chan resp, 1)
	go func() {
		done <- p.b.call("POST", "/v1/embeddings", p.b.userKey(-1), Map{"model": "m", "input": "abc"})
	}()
	cid, body := takeEmbed(t, p.f)
	// SECURITY: another node of the network cannot answer this job (CWE-639).
	other := newFakeNode(t, p.a)
	other.attach(enroll)
	forged := honestEmbed(body)
	forged["command_id"] = cid
	other.post("/v1/node/command_result", other.token, forged)
	select {
	case r := <-done:
		t.Fatalf("a foreign node's result ended the job: %d %s", r.status, r.text)
	case <-time.After(300 * time.Millisecond):
	}
	// SECURITY: a vector of the wrong length is refused (CWE-20).
	p.f.post("/v1/node/command_result", p.f.token, Map{"command_id": cid, "ok": true,
		"embed": Map{"dims": 3, "vectors_b64": []string{packVec([]float32{1, 2})}}})
	select {
	case r := <-done:
		if r.status != 502 {
			t.Fatalf("invalid vectors = %d %s, want 502", r.status, r.text)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no answer")
	}
}

func TestRelayedEmbedBounds(t *testing.T) {
	if !remoteEmbedFits(100, 4096, 4<<20) || remoteEmbedFits(256, 4096, 4<<20) || remoteEmbedFits(12, maxEmbedDims, 4<<20) {
		t.Fatal("remoteEmbedFits does not follow the body limit")
	}
	p := newEmbedPair(t)
	many := make([]string, 256)
	for i := range many {
		many[i] = "x"
	}
	if r := p.b.call("POST", "/v1/embeddings", p.b.userKey(-1), Map{"model": "m", "input": many}); r.status != 502 {
		t.Fatalf("an answer that cannot fit = %d %s, want 502", r.status, r.text)
	}
	// Without failover mode a relayed node is not asked for embeddings.
	n := relayed(p.b.gw)[0]
	p.b.gw.attach.ns.failover = false
	if p.b.gw.embedCapable(n) {
		t.Fatal("a relayed node was offered for embeddings without failover mode")
	}
	p.b.gw.attach.ns.failover = true
}
