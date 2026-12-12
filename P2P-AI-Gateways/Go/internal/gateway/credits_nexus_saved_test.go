// File: P2P-AI-Gateways/Go/internal/gateway/credits_nexus_saved_test.go
// Purpose: tests for GATEWAY_CREDITS_NEXUS_SAVED (owner decision 2026-12-12: opt-in, off by default). When it is on,
//
//	prompt tokens a NEXUS node reports it saved by packing the prompt are credited to its contributor like served
//	tokens (credits.go nexusSavedCredit, creditLedger.servedSaved).
//
// Security checks covered: the option is off unless set to a true word and needs GATEWAY_CREDITS (fail closed, NIST
// CM-7); only NEXUS nodes or native nexus/ models earn it (CWE-345); a node's `saved` number is capped by the
// request's own size and never raises the per-request ceiling (CWE-20); bad numbers earn nothing (CWE-20); negative
// ledger values are refused on load (CWE-20); saved credit waits out the holding period and a strike voids it.
//
// Dependencies: Go standard library and the package's own test helpers (credits_test.go, node_attach_test.go).
package gateway

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nexusRes is a node's final answer with prompt/output counts and a NEXUS token ledger.
func nexusRes(prompt, output float64, ledger any) Map {
	m := Map{"prompt_eval_count": prompt, "eval_count": output}
	if ledger != nil {
		m[nexusTokensField] = ledger
	}
	return m
}

func ledgerMap(original, packed, saved any) Map {
	return Map{"original": original, "packed": packed, "saved": saved}
}

// The bounds of nexusSavedCredit: who may earn it and how much at most.
func TestNexusSavedCreditBounds(t *testing.T) {
	nexus := &Node{Name: "nx", ModelEngine: "nexus-proxy"}
	plain := &Node{Name: "pl"}
	body := chat(strings.Repeat("x", 400), nil) // model "m": not a native nexus/ model
	native := chat(strings.Repeat("x", 400), Map{"model": "nexus/m"})
	est := creditPromptEstimate(body)
	if est < 100 {
		t.Fatalf("estimate %v: the test needs a prompt of at least 100 tokens", est)
	}
	cases := []struct {
		name string
		n    *Node
		body Map
		res  Map
		want int64
	}{
		{"honest packing", nexus, body, nexusRes(30, 10, ledgerMap(100.0, 30.0, 70.0)), 70},
		{"native nexus/ model on any node", plain, native, nexusRes(30, 10, ledgerMap(100.0, 30.0, 70.0)), 70},
		// SECURITY: an ordinary node cannot earn by sending a nexus_tokens field (CWE-345).
		{"ordinary node", plain, body, nexusRes(30, 10, ledgerMap(100.0, 30.0, 70.0)), 0},
		// SECURITY: a claim larger than the request is capped at the gateway's own estimate plus 64 (CWE-20).
		{"inflated claim", nexus, body, nexusRes(1, 10, ledgerMap(1e9, 1.0, 1e9-1)), int64(est) + 64},
		// SECURITY: prompt tokens already at the ceiling leave nothing for saved tokens (CWE-20).
		{"prompt at ceiling", nexus, body, nexusRes(1e9, 10, ledgerMap(100.0, 30.0, 70.0)), 0},
		{"saved more than original", nexus, body, nexusRes(30, 10, ledgerMap(10.0, 30.0, 70.0)), 0},
		{"fractional", nexus, body, nexusRes(30, 10, ledgerMap(100.0, 30.0, 70.5)), 0},
		{"negative", nexus, body, nexusRes(30, 10, ledgerMap(100.0, 30.0, -70.0)), 0},
		{"not numbers", nexus, body, nexusRes(30, 10, ledgerMap("100", "30", "70")), 0},
		{"NaN", nexus, body, nexusRes(30, 10, ledgerMap(100.0, 30.0, math.NaN())), 0},
		{"no ledger", nexus, body, nexusRes(30, 10, nil), 0},
		{"ledger not a map", nexus, body, nexusRes(30, 10, "70"), 0},
		{"nil answer", nexus, body, nil, 0},
		{"nil node", nil, body, nexusRes(30, 10, ledgerMap(100.0, 30.0, 70.0)), 0},
	}
	for _, c := range cases {
		if got := nexusSavedCredit(c.n, c.body, c.res); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// SECURITY: whatever a node reports, the option never lets one request earn more than the most it could earn with
// the option off (output cap plus prompt cap; CWE-20).
func TestNexusSavedCreditNeverRaisesCeiling(t *testing.T) {
	nexus := &Node{Name: "nx", ModelEngine: "nexus-proxy"}
	for _, size := range []int{0, 1, 40, 400, 40_000} {
		body := chat(strings.Repeat("y", size), nil)
		ceiling := int64(defaultCreditOutput) + int64(creditPromptCap(body))
		for _, prompt := range []float64{0, 1, 50, 1e5, 1e9} {
			for _, saved := range []float64{0, 1, 99, 1e5, 1e9} {
				res := nexusRes(prompt, 1e9, ledgerMap(1e9, 0.0, saved))
				if got := creditTokens(body, res) + nexusSavedCredit(nexus, body, res); got > ceiling {
					t.Fatalf("size %d prompt %v saved %v: %d credited, ceiling %d", size, prompt, saved, got, ceiling)
				}
			}
		}
	}
}

// The ledger keeps saved credit apart, holds it like served credit and voids it on a strike.
func TestCreditLedgerServedSaved(t *testing.T) {
	l, now := ledgerAt(1, "")
	l.servedSaved("k", "node-a", 100, 40)
	v := l.view("k")
	if v["pending"] != int64(140) || v["nexus_saved"] != int64(40) || v["balance"] != int64(0) {
		t.Fatalf("after one answer: %v", v)
	}
	if m, _ := v["served_this_month"].(Map); m["tokens"] != int64(100) || m["requests"] != int64(1) {
		t.Fatalf("saved tokens must not count as served work: %v", v)
	}
	// SECURITY: negative or empty amounts change nothing (CWE-20).
	l.servedSaved("k", "node-a", -5, -5)
	l.servedSaved("k", "node-a", 0, 0)
	l.servedSaved("bad key;", "node-a", 10, 10)
	if v = l.view("k"); v["pending"] != int64(140) || v["nexus_saved"] != int64(40) {
		t.Fatalf("invalid amounts changed the ledger: %v", v)
	}
	// Saved credit waits out the holding period like served credit.
	*now = now.Add(48 * time.Hour)
	if v = l.view("k"); v["balance"] != int64(140) || v["pending"] != int64(0) {
		t.Fatalf("after the holding period: %v", v)
	}
	// A strike voids pending saved credit too.
	l.servedSaved("k", "node-b", 0, 25)
	l.void("node-b")
	if v = l.view("k"); v["pending"] != int64(0) || v["voided"] != int64(25) || v["nexus_saved"] != int64(65) {
		t.Fatalf("a strike did not void saved credit: %v", v)
	}
}

// The ledger file keeps nexus_saved and refuses a negative value.
func TestCreditLedgerFileNexusSaved(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "credits.json")
	l, _ := ledgerAt(1, p)
	l.servedSaved("k", "n", 10, 5)
	l.save()
	l2, _ := ledgerAt(1, p)
	if err := l2.load(); err != nil || l2.view("k")["nexus_saved"] != int64(5) {
		t.Fatalf("round trip: %v %v", err, l2.view("k"))
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"version":1,"records":{"k":{"nexus_saved":-1}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l3, _ := ledgerAt(1, bad)
	if err := l3.load(); err == nil {
		t.Fatal("a negative nexus_saved was accepted")
	}
	r := &contribRecord{NexusSaved: -1}
	if validRecord(r) {
		t.Fatal("a shared record with a negative nexus_saved was accepted")
	}
}

// SECURITY: the setting is off unless set to a true word, and needs GATEWAY_CREDITS (fail closed, NIST CM-7).
func TestCreditsNexusSavedConfig(t *testing.T) {
	if DefaultConfig().CreditsNexusSaved {
		t.Fatal("GATEWAY_CREDITS_NEXUS_SAVED must default to off")
	}
	// Without GATEWAY_CREDITS, a value read as "on" stops start-up with the needs-credits error and any other value
	// is off; this checks the parsing and the dependency in one go.
	base := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_ENROLL_TOKEN": enroll}
	for val, on := range map[string]bool{"": false, "false": false, "0": false, "maybe": false, "on": true, "TRUE": true, "1": true, "yes": true} {
		env := map[string]string{"GATEWAY_CREDITS_NEXUS_SAVED": val}
		for k, v := range base {
			env[k] = v
		}
		c, err := ConfigFromEnv(func(k string) string { return env[k] })
		switch {
		case on && (err == nil || !strings.Contains(err.Error(), "GATEWAY_CREDITS_NEXUS_SAVED needs GATEWAY_CREDITS=on")):
			t.Errorf("%q: read as off or wrong error: %v", val, err)
		case !on && (err != nil || c.CreditsNexusSaved):
			t.Errorf("%q: should be off: %v %v", val, err, c.CreditsNexusSaved)
		}
	}
	c := DefaultConfig()
	c.AdminKey, c.EnrollToken, c.SigningKey = adminKey, enroll, signKey
	c.CreditsNexusSaved = true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_CREDITS_NEXUS_SAVED needs GATEWAY_CREDITS=on") {
		t.Fatalf("without credits: %v", err)
	}
}

// Through the gateway: an approved node's contributor gets saved credit only when the operator opted in.
func TestCreditServedNexusSavedOptIn(t *testing.T) {
	for _, on := range []bool{false, true} {
		ae := creditsEnv(t, func(c *Config) { c.CreditsNexusSaved = on })
		g := ae.gw
		contrib := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "contributor", "monthly_token_cap": 0})
		eq(t, contrib.status, 201, contrib.text)
		cid := contrib.json["id"].(string)
		f := newFakeNode(t, ae)
		f.attach(enroll)
		f.run()
		a := ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "public", "contributor_key": cid})
		eq(t, a.status, 200, a.text)
		n := attachedNodes(g)[0]
		// A native nexus/ model counts as NEXUS whatever engine the fake node reports.
		body := chat(strings.Repeat("z", 400), Map{"model": "nexus/m"})
		res := nexusRes(30, 10, ledgerMap(100.0, 30.0, 70.0))
		g.creditServed(n, body, res, false)
		v := g.credits.view(cid)
		wantSaved, wantPending := int64(0), creditTokens(body, res)
		if on {
			wantSaved, wantPending = 70, wantPending+70
		}
		if v["nexus_saved"] != wantSaved || v["pending"] != wantPending {
			t.Errorf("on=%v: %v (want saved %d, pending %d)", on, v, wantSaved, wantPending)
		}
		// Checks (canaries, duplicates) earn nothing, saved tokens included.
		g.creditServed(n, body, res, true)
		if g.credits.view(cid)["pending"] != wantPending {
			t.Errorf("on=%v: a check earned credits", on)
		}
		f.shutdown()
	}
}
