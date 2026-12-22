package gateway

// embodied_executor_test.go — tests of scored executors for remote hands (embodied_executor.go, ENW-22).
//
// Covers: a verified executor score is shown in the directory as tag, model CID and benchmark ids only (no
// hardware text, CWE-359); min_score at submit passes only with a confirming result from an admitted key, and
// refuses with fixed words otherwise (no_card, below_minimum, not_confirmed); a card made for another node id, a
// node_sig by another key, an oversized or malformed score are refused at registration (CWE-345, CWE-294,
// CWE-400, CWE-20); with GATEWAY_BENCH_HOSTS off neither the advert part nor min_score is accepted unchecked
// (CWE-636); an unknown provider is still a 404.

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// execAdvert builds a hands advert for the node key of nodeSeed with an executor score signed by benchSeed's
// benchmark key over recs. mod may damage the score before it is sent.
func execAdvert(t *testing.T, nodeSeed, benchSeed byte, mod func(Map), recs ...[]byte) (Map, string) {
	t.Helper()
	nodeKey := hostTestKey(nodeSeed)
	node := hex.EncodeToString(nodeKey.Public().(ed25519.PublicKey))
	adv := Map{"node_key": node, "os": "windows:11", "capabilities": []string{"desktop.app"}, "apps": []string{"notepad"},
		"sandboxes": []string{"vm"}}
	if len(recs) > 0 {
		e := hostTestEntry(t, embodiedhands.HandsNodeID(node), benchSeed, recs[0])
		texts := []any{}
		for _, r := range recs {
			texts = append(texts, string(r))
		}
		e["results"] = texts
		sig := ed25519.Sign(nodeKey, embodiedhands.ExecutorSigText(node, "m", sharepkg.CIDOf([]byte(e["card"].(string)))))
		e["node_sig"] = hex.EncodeToString(sig)
		if mod != nil {
			mod(e)
		}
		adv["executor_score"] = e
	}
	return adv, node
}

func execEnv(t *testing.T, benchHosts string) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.EmbodiedHands = "on"
		c.Fabric.BenchHosts = benchHosts
		c.Fabric.BenchHostKeys = hostTestPub(3) // the admitted confirming key
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
}

func TestHandsExecutorScore(t *testing.T) {
	e := execEnv(t, "on")
	prov, req := e.userKey(-1), e.userKey(-1)
	submit := func(hp, node string, n int, score any) resp {
		b := Map{"scope": handsScope(t, node, n, nil)}
		if score != nil {
			b["min_score"] = score
		}
		return e.call("POST", "/v1/embodied/hands/"+hp+"/tasks", req, b)
	}
	ask := func(min float64) Map { return Map{"benchmark": "gsm8k", "min": min} }

	// Provider A: 80/100 on gsm8k by its own key 1, confirmed by admitted key 3 with the same answers.
	advA, nodeA := execAdvert(t, 5, 1, nil, hostScoreRecord(t, 1, 80), hostScoreRecord(t, 3, 80))
	ra := e.call("POST", "/v1/embodied/hands", prov, advA)
	if ra.status != 201 {
		t.Fatalf("register with score: %d %s", ra.status, ra.text)
	}
	hpA := ra.json["id"].(string)
	dir := e.call("GET", "/v1/embodied/bodies", req, nil)
	if !strings.Contains(dir.text, `"executor":{"benchmarks":["gsm8k"],"model":"m","model_cid":"`+hostCID+`"}`) {
		t.Fatalf("directory must show the executor summary: %s", dir.text)
	}
	if strings.Contains(dir.text, "gpu-24g") {
		t.Fatalf("the card's hardware text must not be shown: %s", dir.text)
	}
	if r := submit(hpA, nodeA, 101, ask(0.7)); r.status != 201 {
		t.Fatalf("0.8 confirmed must meet 0.7: %d %s", r.status, r.text)
	}
	hostRefused(t, submit(hpA, nodeA, 102, ask(0.9)), 409, "below_minimum")
	hostRefused(t, submit(hpA, nodeA, 103, Map{"benchmark": "gsm8k", "min": 0.7, "model_cid": hostOther}), 409, "other_model")
	hostRefused(t, submit(hpA, nodeA, 104, Map{"benchmark": "gsm8k", "max": 0.7}), 400, "higher is better")
	hostRefused(t, submit(hpA, nodeA, 105, Map{"benchmark": "nope", "min": 0.7}), 400, "not a known benchmark")
	hostRefused(t, e.call("POST", "/v1/embodied/hands/"+hpA+"/tasks", req, Map{"scope": handsScope(t, nodeA, 106, nil), "extra": 1}), 400, "invalid_request")

	// Provider B: the same claim with nobody confirming it. Asking confirm 0 does not help: its own word is not enough.
	advB, nodeB := execAdvert(t, 6, 2, nil, hostScoreRecord(t, 2, 80))
	hpB := e.call("POST", "/v1/embodied/hands", e.userKey(-1), advB).json["id"].(string)
	hostRefused(t, submit(hpB, nodeB, 107, Map{"benchmark": "gsm8k", "min": 0.7, "confirm": 0}), 409, "not_confirmed")
	if r := submit(hpB, nodeB, 108, nil); r.status != 201 {
		t.Fatalf("no min_score: served as before: %d %s", r.status, r.text)
	}

	// Provider C shows no score at all.
	advC, nodeC := execAdvert(t, 7, 0, nil)
	hpC := e.call("POST", "/v1/embodied/hands", e.userKey(-1), advC).json["id"].(string)
	hostRefused(t, submit(hpC, nodeC, 109, ask(0.1)), 409, "no_card")
	hostRefused(t, submit("hp_0000000000000000", nodeC, 110, ask(0.1)), 404, "not_found")

	// Refused at registration.
	k := e.userKey(-1)
	reg := func(adv Map) resp { return e.call("POST", "/v1/embodied/hands", k, adv) }
	// A card whose proof names another node id (copied from node 5 to node 8).
	stolen, _ := execAdvert(t, 8, 1, nil, hostScoreRecord(t, 1, 80))
	stolen["executor_score"] = advA["executor_score"]
	hostRefused(t, reg(stolen), 400, "bad_proof")
	// The right proof, but node_sig made by a key that is not the advert's node key.
	forged, _ := execAdvert(t, 8, 1, func(m Map) {
		m["node_sig"] = hex.EncodeToString(ed25519.Sign(hostTestKey(9), []byte("x")))
	}, hostScoreRecord(t, 1, 80))
	hostRefused(t, reg(forged), 400, "bad_node_sig")
	many, _ := execAdvert(t, 8, 1, nil, hostScoreRecord(t, 1, 80), hostScoreRecord(t, 1, 81), hostScoreRecord(t, 1, 82),
		hostScoreRecord(t, 1, 83), hostScoreRecord(t, 1, 84))
	hostRefused(t, reg(many), 400, "too_many_results")
	extra, _ := execAdvert(t, 8, 1, func(m Map) { m["note"] = "hello" }, hostScoreRecord(t, 1, 80))
	hostRefused(t, reg(extra), 400, "bad_format")
	damaged, _ := execAdvert(t, 8, 1, func(m Map) { m["card"] = strings.Replace(m["card"].(string), "gpu-24g", "gpu-48g", 1) },
		hostScoreRecord(t, 1, 80))
	hostRefused(t, reg(damaged), 400, "bad_executor_score")
}

// TestHandsExecutorScoreNeverUnchecked: with GATEWAY_BENCH_HOSTS off the gateway refuses both parts instead of
// accepting them unverified (CWE-636); plain hands work as before.
func TestHandsExecutorScoreNeverUnchecked(t *testing.T) {
	e := execEnv(t, "off")
	adv, _ := execAdvert(t, 5, 1, nil, hostScoreRecord(t, 1, 80))
	hostRefused(t, e.call("POST", "/v1/embodied/hands", e.userKey(-1), adv), 400, "min_score_off")
	plain, node := execAdvert(t, 5, 0, nil)
	r := e.call("POST", "/v1/embodied/hands", e.userKey(-1), plain)
	if r.status != 201 {
		t.Fatalf("plain advert: %d %s", r.status, r.text)
	}
	hp, req := r.json["id"].(string), e.userKey(-1)
	hostRefused(t, e.call("POST", "/v1/embodied/hands/"+hp+"/tasks", req,
		Map{"scope": handsScope(t, node, 201, nil), "min_score": Map{"benchmark": "gsm8k", "min": 0.5}}), 400, "min_score_off")
	if ok := e.call("POST", "/v1/embodied/hands/"+hp+"/tasks", req, Map{"scope": handsScope(t, node, 202, nil)}); ok.status != 201 {
		t.Fatalf("plain task: %d %s", ok.status, ok.text)
	}
}
