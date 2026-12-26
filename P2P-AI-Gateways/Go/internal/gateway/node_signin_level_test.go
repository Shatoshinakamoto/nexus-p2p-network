package gateway

// node_signin_level_test.go -- two rules of node sign-in and approval: node sign-ins and client credentials have
// separate failure counters (Gateway.nodeFails, CWE-645, CWE-307), and approvals, their audit line, contributor rules
// and credits use the level a node really works at (nodeAttach.levelOf, CWE-269, NIST AU-3).

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

func TestWrongClientKeysDoNotLockNodesOut(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.AuthFailLimit = 3 })
	f := newFakeNode(t, ae)
	f.attach(enroll)
	m := newMock(t)
	reg := Map{"name": "lan-1", "kind": "gpu", "vram_gb": 8, "endpoint": m.srv.URL, "models": []string{"m"}}
	tok := ae.call("POST", "/v1/nodes/register", enroll, reg).json["node_token"].(string)
	for i := 0; i < 3; i++ {
		eq(t, ae.call("GET", "/v1/models", "wrong", nil).status, 401, "wrong key")
	}
	eq(t, ae.call("GET", "/v1/models", adminKey, nil).status, 429, "client keys are locked out")
	if st, _, _ := f.hello(enroll); st != 200 {
		t.Fatalf("node sign-in after wrong client keys = %d, want 200", st)
	}
	eq(t, ae.call("POST", "/v1/nodes/heartbeat", tok, Map{}).status, 200, "heartbeat of a server registered over HTTP")
	// SECURITY: a node that signs in must not clear the count of wrong client keys.
	f.attach(enroll)
	eq(t, ae.call("GET", "/v1/models", adminKey, nil).status, 429, "still locked after a node sign-in")
}

func TestWrongNodeSignInsAreStillLocked(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.AuthFailLimit = 3 })
	f := newFakeNode(t, ae)
	// SECURITY: both doors for enrollment tokens share one counter, so a guesser gets no second budget.
	eq(t, ae.call("POST", "/v1/nodes/register", "wrong", Map{}).status, 401, "wrong token")
	eq(t, ae.call("POST", "/v1/nodes/heartbeat", "wrong", Map{}).status, 401, "wrong node token")
	if st, _, _ := f.hello("wrong"); st != 401 {
		t.Fatalf("hello with a wrong token = %d", st)
	}
	if st, _, _ := f.hello(enroll); st != 429 {
		t.Fatalf("hello after 3 failures = %d, want 429", st)
	}
	eq(t, ae.call("POST", "/v1/nodes/register", enroll, Map{}).status, 429, "register after 3 failures")
	eq(t, ae.call("GET", "/v1/models", adminKey, nil).status, 200, "clients are not affected")
	// An admin key can be tried on DELETE /v1/nodes/{id}: that counts as a client key.
	for i := 0; i < 3; i++ {
		eq(t, ae.call("DELETE", "/v1/nodes/node-x", "wrong", nil).status, 401, "delete with a wrong key")
	}
	eq(t, ae.call("GET", "/v1/models", adminKey, nil).status, 429, "guesses on DELETE count as client keys")
}

func TestApprovalOfOpenNodeReportsPublic(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { openCfg(c); approvalOn("")(c); c.NodeTrust = "trusted" })
	f := newFakeNode(t, ae)
	f.attach("") // no token
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	for _, b := range []Map{{"peer_id": f.peer}, {"peer_id": f.peer, "trust": "private"}} {
		buf.Reset()
		r := ae.call("POST", "/v1/admin/nodes/approve", adminKey, b)
		eq(t, r.status, 200, r.text)
		eq(t, r.json["effective_trust"], "public", "answer")
		if s := buf.String(); !strings.Contains(s, "trust=public") || strings.Contains(s, "trust=trusted") || strings.Contains(s, "trust=private") {
			t.Fatalf("audit line: %s", s)
		}
	}
	if n := attachedNodes(ae.gw); len(n) != 1 || n[0].Trust() != TrustPublic {
		t.Fatalf("routed: %+v", n)
	}
}

// With GATEWAY_CONTRIBUTOR_ACCOUNTS=require a node that joined without the token is a public node, whatever level the
// gateway gives by default or the admin names.
func TestOpenNodeNeedsContributorBinding(t *testing.T) {
	ce := setupContrib(t, func(c *Config) { openCfg(c); c.ContributorAccounts, c.NodeTrust = "require", "trusted" })
	f := newFakeNode(t, ce.attachEnv)
	f.attach("")
	eq(t, ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer}).status, 409, "default level")
	eq(t, ce.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer, "trust": "trusted"}).status, 409, "named level")
}
