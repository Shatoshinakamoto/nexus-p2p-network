// embodied_trust_test.go — tests of remote-hands trust signals (embodied_trust.go: ENW-13 receipt-backed reputation,
// ENW-5 witnessed done, ENW-15 physical rehearsal).
//
// Covers: start-up refusal of bad log keys (NIST CM-6); proofs refused without pinned keys, with a tree head signed by
// an unpinned key or for another receipt (CWE-345, CWE-347); only the requester or the provider owner attaching proofs
// and only the requester disputing or asking witnesses (CWE-639); disputes once, menu words only (CWE-20); witness
// independence (CWE-284), signature check of verdicts with the witness node key; reputation counting only logged,
// undisputed, unrejected work; physical "done" refused without a passing rehearsal; one receipt counting for one
// task from the report on (CWE-294, ENW-27); a proof that arrives after its outcome left the bounded book not being
// counted again (CWE-770).
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
)

type logSigner struct {
	pub  string
	priv ed25519.PrivateKey
}

func newLogSigner() logSigner {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return logSigner{hex.EncodeToString(pub), priv}
}

// sth signs a tree head the way the Private master's receipt log does (receiptlog.STHPrefix + canonical JSON).
func (l logSigner) sth(root [32]byte, size int) Map {
	ts := time.Now().UnixMilli()
	canon := fmt.Sprintf(`{"kind":"receipt_log_sth","root":"%x","size":%d,"timestamp":%d,"v":1}`, root, size, ts)
	sig := ed25519.Sign(l.priv, []byte("P2P-RECEIPT-LOG-STH-V1\n"+canon))
	return Map{"sth": Map{"kind": "receipt_log_sth", "root": hex.EncodeToString(root[:]), "size": size, "timestamp": ts, "v": 1},
		"sig": hex.EncodeToString(sig), "log_key": l.pub}
}

func leafH(d []byte) [32]byte { return sha256.Sum256(append([]byte{0}, d...)) }

func nodeH(a, b [32]byte) [32]byte { return sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...)) }

// twoLeafProof returns the root of a 2-leaf tree [other, digest] and the inclusion proof of digest (index 1).
func twoLeafProof(digest string) ([32]byte, []string) {
	d, _ := hex.DecodeString(digest)
	other := leafH([]byte(strings.Repeat("o", 32)))
	return nodeH(other, leafH(d)), []string{hex.EncodeToString(other[:])}
}

func trustEnv(t *testing.T, logKeys string) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.EmbodiedHands = "on"
		c.Fabric.EmbodiedReceiptLogKeys = logKeys
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
}

var trustScopeN = 1000

// runTask registers a provider for prov (advert adv), submits a scope from req, polls and reports. It returns the
// provider id, task id and the report answer.
func runTask(t *testing.T, e *env, prov, req string, adv Map, mod func(*embodiedscope.Scope), report Map) (string, string, resp) {
	t.Helper()
	r := e.call("POST", "/v1/embodied/hands", prov, adv)
	if r.status != 201 {
		t.Fatalf("register: %d %s", r.status, r.text)
	}
	hp := r.json["id"].(string)
	trustScopeN++
	sc := handsScope(t, adv["node_key"].(string), trustScopeN, mod)
	s := e.call("POST", "/v1/embodied/hands/"+hp+"/tasks", req, Map{"scope": sc})
	if s.status != 201 {
		t.Fatalf("submit: %d %s", s.status, s.text)
	}
	tid := s.json["id"].(string)
	if p := e.call("GET", "/v1/embodied/hands/"+hp+"/tasks?wait_s=0", prov, nil); p.status != 200 {
		t.Fatalf("poll: %d", p.status)
	}
	return hp, tid, e.call("POST", "/v1/embodied/hands/"+hp+"/tasks/"+tid, prov, report)
}

func TestEmbodiedTrustConfig(t *testing.T) {
	f := defaultFabric()
	f.EmbodiedReceiptLogKeys = "nothex"
	if f.validate() == nil {
		t.Fatal("bad log key must fail start-up")
	}
	f.EmbodiedReceiptLogKeys = strings.TrimSuffix(strings.Repeat(newNodeKey()+",", 9), ",")
	if f.validate() == nil {
		t.Fatal("more than 8 log keys must fail start-up")
	}
}

func TestTrustLoggedAndDispute(t *testing.T) {
	ls := newLogSigner()
	e := trustEnv(t, ls.pub)
	prov, req, other := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	node := newNodeKey()
	digest := strings.Repeat("ab", 32)
	_, tid, rep := runTask(t, e, prov, req, handsAdvertBody(node), nil, Map{"status": "done", "receipt_digest": digest, "steps": 2})
	if rep.status != 200 {
		t.Fatalf("report: %d %s", rep.status, rep.text)
	}
	if r := e.call("GET", "/v1/embodied/reputation/"+node, other, nil); r.json["tasks"] != float64(1) || r.json["good"] != float64(0) {
		t.Fatalf("self-report must not count as good: %s", r.text)
	}
	root, proof := twoLeafProof(digest)
	path := "/v1/embodied/hands/tasks/" + tid + "/logged"
	// SECURITY: an unpinned log key, a proof for another receipt and a stranger are all refused.
	if r := e.call("POST", path, req, Map{"sth": newLogSigner().sth(root, 2), "index": 1, "proof": proof}); r.status != 400 {
		t.Fatalf("unpinned key: want 400, got %d %s", r.status, r.text)
	}
	otherRoot, otherProof := twoLeafProof(strings.Repeat("cd", 32))
	if r := e.call("POST", path, req, Map{"sth": ls.sth(otherRoot, 2), "index": 1, "proof": otherProof}); r.status != 400 {
		t.Fatalf("proof of another receipt: want 400, got %d %s", r.status, r.text)
	}
	if r := e.call("POST", path, req, Map{"sth": ls.sth(root, 2), "index": 0, "proof": proof}); r.status != 400 {
		t.Fatalf("wrong index: want 400, got %d", r.status)
	}
	if r := e.call("POST", path, other, Map{"sth": ls.sth(root, 2), "index": 1, "proof": proof}); r.status != 404 {
		t.Fatalf("stranger: want 404, got %d", r.status)
	}
	if r := e.call("POST", path, prov, Map{"sth": ls.sth(root, 2), "index": 1, "proof": proof}); r.status != 200 || r.json["logged"] != true {
		t.Fatalf("logged by provider owner: %d %s", r.status, r.text)
	}
	r := e.call("GET", "/v1/embodied/reputation/"+node, other, nil)
	if r.json["good"] != float64(1) || r.json["score"].(float64) <= 0 {
		t.Fatalf("logged work must count: %s", r.text)
	}
	if b := e.call("GET", "/v1/embodied/bodies", other, nil); !strings.Contains(b.text, `"reputation"`) {
		t.Fatalf("directory without reputation: %s", b.text)
	}
	dp := "/v1/embodied/hands/tasks/" + tid + "/dispute"
	if r := e.call("POST", dp, prov, Map{"reason": "not_done"}); r.status != 404 {
		t.Fatalf("provider cannot dispute: want 404, got %d", r.status)
	}
	if r := e.call("POST", dp, req, Map{"reason": "the agent was rude"}); r.status != 400 {
		t.Fatalf("free-text reason: want 400, got %d", r.status)
	}
	if r := e.call("POST", dp, req, Map{"reason": "wrong_result"}); r.status != 200 || r.json["disputed"] != "wrong_result" {
		t.Fatalf("dispute: %d %s", r.status, r.text)
	}
	if r := e.call("POST", dp, req, Map{"reason": "other"}); r.status != 409 {
		t.Fatalf("second dispute: want 409, got %d", r.status)
	}
	if r := e.call("GET", "/v1/embodied/reputation/"+node, other, nil); r.json["good"] != float64(0) || r.json["disputed"] != float64(1) {
		t.Fatalf("disputed work must not count: %s", r.text)
	}
}

// TestTrustReceiptCountsOnce: the digest of one logged receipt reported for a second task (same or another machine)
// is refused, so it cannot raise a score twice (CWE-294).
func TestTrustReceiptCountsOnce(t *testing.T) {
	ls := newLogSigner()
	e := trustEnv(t, ls.pub)
	digest := strings.Repeat("ab", 32)
	root, proof := twoLeafProof(digest)
	node := newNodeKey()
	for i, nk := range []string{node, node, newNodeKey()} {
		prov, req := e.userKey(-1), e.userKey(-1)
		hp, tid, rep := runTask(t, e, prov, req, handsAdvertBody(nk), nil, Map{"status": "done", "receipt_digest": digest, "steps": 1})
		body := Map{"sth": ls.sth(root, 2), "index": 1, "proof": proof}
		if i == 0 {
			// The same proof again for the same task changes nothing and is no error.
			r := e.call("POST", "/v1/embodied/hands/tasks/"+tid+"/logged", req, body)
			if a := e.call("POST", "/v1/embodied/hands/tasks/"+tid+"/logged", req, body); r.status != 200 || a.status != 200 {
				t.Fatalf("first task: %d, again %d %s", r.status, a.status, a.text)
			}
			continue
		}
		// ENW-27 (same rule as NXDB): the report itself is refused, by the same node or another one; the task
		// stays running and can still be reported with its own receipt.
		if rep.status != 409 || !strings.Contains(rep.text, "receipt_reused") {
			t.Fatalf("task %d: want 409 receipt_reused at the report, got %d %s", i, rep.status, rep.text)
		}
		if r := e.call("POST", "/v1/embodied/hands/tasks/"+tid+"/logged", req, body); r.status != 409 || !strings.Contains(r.text, "not_done") {
			t.Fatalf("task %d: a refused report must not be loggable: %d %s", i, r.status, r.text)
		}
		if i == 1 {
			own := strings.Repeat("cd", 32)
			if r := e.call("POST", "/v1/embodied/hands/"+hp+"/tasks/"+tid, prov, Map{"status": "done", "receipt_digest": own, "steps": 1}); r.status != 200 {
				t.Fatalf("report with its own receipt: %d %s", r.status, r.text)
			}
		}
	}
	if r := e.call("GET", "/v1/embodied/reputation/"+node, e.userKey(-1), nil); r.json["good"] != float64(1) || r.json["tasks"] != float64(2) {
		t.Fatalf("one receipt, one good task: %s", r.text)
	}
}

// TestTrustLateProofAfterEviction: the book keeps the newest 512 outcomes per node. A task whose outcome has left
// the book may still attach its proof, but that must not put its receipt back into the receipts table, where
// nothing would ever remove it again (CWE-770), and it must not change the node's numbers.
func TestTrustLateProofAfterEviction(t *testing.T) {
	ls := newLogSigner()
	e := trustEnv(t, ls.pub)
	h := e.gw.hands
	digest := strings.Repeat("a1", 32)
	root, proof := twoLeafProof(digest)
	node := newNodeKey()
	prov, req := e.userKey(-1), e.userKey(-1)
	_, tid, rep := runTask(t, e, prov, req, handsAdvertBody(node), nil, Map{"status": "done", "receipt_digest": digest, "steps": 1})
	if rep.status != 200 {
		t.Fatalf("report: %d %s", rep.status, rep.text)
	}
	h.mu.Lock()
	if h.receipts[digest] == nil {
		h.mu.Unlock()
		t.Fatal("a done report must take its receipt")
	}
	// Fill the node's book past its bound with failed outcomes, as later tasks would.
	for i := 0; i < trustOutcomesNode; i++ {
		h.recordOutcomeLocked(&handsTask{Status: "failed", NodeKey: node})
	}
	held, books := h.receipts[digest], len(h.rep[node])
	h.mu.Unlock()
	if held != nil || books != trustOutcomesNode {
		t.Fatalf("the oldest outcome must leave the book with its receipt: held=%v book=%d", held != nil, books)
	}
	before := e.call("GET", "/v1/embodied/reputation/"+node, req, nil)
	r := e.call("POST", "/v1/embodied/hands/tasks/"+tid+"/logged", req, Map{"sth": ls.sth(root, 2), "index": 1, "proof": proof})
	if r.status != 200 {
		t.Fatalf("a late proof is still accepted for the task: %d %s", r.status, r.text)
	}
	h.mu.Lock()
	held, n := h.receipts[digest], len(h.receipts)
	h.mu.Unlock()
	if held != nil || n != 0 {
		t.Fatalf("a late proof must not count the receipt again: held=%v table=%d", held != nil, n)
	}
	after := e.call("GET", "/v1/embodied/reputation/"+node, req, nil)
	if before.text != after.text || after.json["logged"] != float64(0) {
		t.Fatalf("numbers changed by a proof for an outcome outside the book:\n%s\n%s", before.text, after.text)
	}
}

func TestTrustNoLogKeys(t *testing.T) {
	e := trustEnv(t, "")
	prov, req := e.userKey(-1), e.userKey(-1)
	digest := strings.Repeat("ef", 32)
	_, tid, _ := runTask(t, e, prov, req, handsAdvertBody(newNodeKey()), nil, Map{"status": "done", "receipt_digest": digest, "steps": 1})
	root, proof := twoLeafProof(digest)
	if r := e.call("POST", "/v1/embodied/hands/tasks/"+tid+"/logged", req, Map{"sth": newLogSigner().sth(root, 2), "index": 1, "proof": proof}); r.status != 409 {
		t.Fatalf("no pinned keys: want 409, got %d %s", r.status, r.text)
	}
}

func TestTrustWitness(t *testing.T) {
	e := trustEnv(t, "")
	prov, req, witOwner := e.userKey(-1), e.userKey(-1), e.userKey(-1)
	node := newNodeKey()
	digest := strings.Repeat("12", 32)
	_, tid, _ := runTask(t, e, prov, req, handsAdvertBody(node), nil, Map{"status": "done", "receipt_digest": digest, "steps": 1})
	// A witness provider owned by the provider's own key is not independent.
	same := handsAdvertBody(newNodeKey())
	same["witness"] = true
	sameID := e.call("POST", "/v1/embodied/hands", prov, same).json["id"].(string)
	wpub, wpriv, _ := ed25519.GenerateKey(rand.Reader)
	wadv := handsAdvertBody(hex.EncodeToString(wpub))
	wadv["witness"] = true
	wr := e.call("POST", "/v1/embodied/hands", witOwner, wadv)
	wid := wr.json["id"].(string)
	plain := e.call("POST", "/v1/embodied/hands", witOwner, handsAdvertBody(newNodeKey())).json["id"].(string)
	crit := Map{"kind": "url_sha256", "url": "https://example.org/report.pdf", "value": strings.Repeat("9", 64)}
	ask := "/v1/embodied/hands/tasks/" + tid + "/witness"
	if r := e.call("POST", ask, req, Map{"witness": sameID, "criterion": crit}); r.status != 400 || r.json["error"].(Map)["code"] != "not_independent" {
		t.Fatalf("same owner witness: %d %s", r.status, r.text)
	}
	if r := e.call("POST", ask, req, Map{"witness": plain, "criterion": crit}); r.status != 404 {
		t.Fatalf("provider that does not witness: want 404, got %d", r.status)
	}
	for _, c := range []Map{{"kind": "url_sha256", "url": "https://10.0.0.1/x", "value": strings.Repeat("9", 64)},
		{"kind": "url_sha256", "url": "http://example.org/x", "value": strings.Repeat("9", 64)}, {"kind": "shell", "url": "https://example.org", "value": "x"}} {
		if r := e.call("POST", ask, req, Map{"witness": wid, "criterion": c}); r.status != 400 {
			t.Fatalf("bad criterion %v: want 400, got %d", c, r.status)
		}
	}
	if r := e.call("POST", ask, prov, Map{"witness": wid, "criterion": crit}); r.status != 404 {
		t.Fatalf("only the requester may ask: want 404, got %d", r.status)
	}
	if r := e.call("POST", ask, req, Map{"witness": wid, "criterion": crit}); r.status != 200 || r.json["witness_pending"] != wid {
		t.Fatalf("ask: %d %s", r.status, r.text)
	}
	if r := e.call("POST", ask, req, Map{"witness": wid, "criterion": crit}); r.status != 409 {
		t.Fatalf("second pending ask: want 409, got %d", r.status)
	}
	if r := e.call("GET", "/v1/embodied/hands/"+wid+"/witness", req, nil); r.status != 404 {
		t.Fatalf("poll by non-owner: want 404, got %d", r.status)
	}
	pl := e.call("GET", "/v1/embodied/hands/"+wid+"/witness", witOwner, nil)
	if pl.status != 200 || len(pl.json["data"].([]any)) != 1 {
		t.Fatalf("witness poll: %d %s", pl.status, pl.text)
	}
	st := embodiedwitness.Statement{Task: tid, Receipt: digest, Verdict: "confirmed",
		Criterion: embodiedwitness.Criterion{Kind: "url_sha256", URL: "https://example.org/report.pdf", Value: strings.Repeat("9", 64)}}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	badSig, _ := embodiedwitness.Sign(st, otherPriv)
	vp := "/v1/embodied/hands/" + wid + "/witness/" + tid
	if r := e.call("POST", vp, witOwner, Map{"verdict": "confirmed", "sig": badSig}); r.status != 400 {
		t.Fatalf("verdict signed by another key: want 400, got %d", r.status)
	}
	sig, _ := embodiedwitness.Sign(st, wpriv)
	if r := e.call("POST", vp, witOwner, Map{"verdict": "rejected", "sig": sig}); r.status != 400 {
		t.Fatalf("signature over another verdict: want 400, got %d", r.status)
	}
	r := e.call("POST", vp, witOwner, Map{"verdict": "confirmed", "sig": sig})
	if r.status != 200 || !strings.Contains(r.text, sig) {
		t.Fatalf("verdict: %d %s", r.status, r.text)
	}
	// The stored co-signature verifies for anyone with the witness node key.
	if embodiedwitness.Verify(st, hex.EncodeToString(wpub), sig) != nil {
		t.Fatal("co-signature does not verify")
	}
	if r := e.call("GET", "/v1/embodied/reputation/"+node, req, nil); r.json["witnessed"] != float64(1) {
		t.Fatalf("witnessed count: %s", r.text)
	}
	if r := e.call("POST", ask, req, Map{"witness": wid, "criterion": crit}); r.status != 400 {
		t.Fatalf("same witness node twice: want 400, got %d", r.status)
	}
}

func TestTrustPhysicalRehearsal(t *testing.T) {
	e := trustEnv(t, "")
	prov, req := e.userKey(-1), e.userKey(-1)
	adv := handsAdvertBody(newNodeKey())
	adv["capabilities"], adv["sandboxes"], adv["apps"] = []string{"robot.move"}, []string{"device_envelope"}, []string{"arm1"}
	robot := func(s *embodiedscope.Scope) {
		s.Capability, s.Sandbox, s.Apps, s.Intents = "robot.move", "device_envelope", []string{"arm1"}, []string{"move_robot"}
		s.Envelope = &embodiedscope.Envelope{MaxSpeedMMS: 50, MaxForceN: 5, Zone: "bench"}
	}
	digest := strings.Repeat("77", 32)
	hp, tid, r := runTask(t, e, prov, req, adv, robot, Map{"status": "done", "receipt_digest": digest, "steps": 1})
	if r.status != 400 || r.json["error"].(Map)["code"] != "rehearsal_required" {
		t.Fatalf("physical done without rehearsal: %d %s", r.status, r.text)
	}
	path := "/v1/embodied/hands/" + hp + "/tasks/" + tid
	if r := e.call("POST", path, prov, Map{"status": "done", "receipt_digest": digest, "steps": 1,
		"rehearsal": Map{"sim": "mujoco", "run": strings.Repeat("5", 64), "result": "fail"}}); r.status != 400 {
		t.Fatalf("done after failed rehearsal: want 400, got %d", r.status)
	}
	if r := e.call("POST", path, prov, Map{"status": "done", "receipt_digest": digest, "steps": 1,
		"rehearsal": Map{"sim": "Mu Joco!", "run": "x", "result": "pass"}}); r.status != 400 {
		t.Fatalf("malformed rehearsal: want 400, got %d", r.status)
	}
	ok := e.call("POST", path, prov, Map{"status": "done", "receipt_digest": digest, "steps": 1,
		"rehearsal": Map{"sim": "mujoco", "run": strings.Repeat("5", 64), "result": "pass"}})
	if ok.status != 200 || ok.json["rehearsal"].(Map)["sim"] != "mujoco" {
		t.Fatalf("physical done with rehearsal: %d %s", ok.status, ok.text)
	}
	// A desktop task needs no rehearsal and a failed physical task may report without one.
	if _, _, r := runTask(t, e, prov, req, handsAdvertBody(newNodeKey()), nil, Map{"status": "done", "steps": 0}); r.status != 200 {
		t.Fatalf("desktop done: %d %s", r.status, r.text)
	}
}
