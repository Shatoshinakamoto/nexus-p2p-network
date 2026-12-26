package gateway

// b_faults_test.go -- regression tests for faults found while the public pages were written (2026-12-22): small
// attachments, mixture models, key creation, observe keys, open joining without a token, refused modes and cut answers.

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func TestSmallAttachmentIsPacked(t *testing.T) {
	for _, n := range []int{0, 1, 40, 971, 5000} {
		in := bytes.Repeat([]byte("a"), n)
		zr, err := gzip.NewReader(bytes.NewReader(gzipAlways(in)))
		if err != nil {
			t.Fatalf("%d bytes: not gzip: %v", n, err)
		}
		if out, err := io.ReadAll(zr); err != nil || !bytes.Equal(in, out) {
			t.Fatalf("%d bytes: changed by packing (%v)", n, err)
		}
	}
}

func TestMixtureModelCountsEveryExpert(t *testing.T) {
	for model, want := range map[string]float64{"mix:7b": 5.2, "mix:8x7b": 34.6, "mix:8x22b-q4": 106.6, "mix:1x7b": 5.2, "m:1.5b": 1.9, "plain": 4} {
		if got := ModelVRAMGB(model, nil); got != want {
			t.Errorf("%s: %v GB, want %v", model, got, want)
		}
	}
}

func TestKeyCreationTakesEveryCapAndRefusesTheRest(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	r := e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "a", "monthly_request_cap": 5, "project_monthly_token_cap": 7})
	mustStatus(t, r, 201, "caps at creation")
	if r.json["monthly_request_cap"] != 5.0 || r.json["project_monthly_token_cap"] != 7.0 {
		t.Fatalf("caps not stored: %s", r.text)
	}
	before := len(e.gw.Keys.List())
	for _, b := range []Map{{"name": "b", "expires": "2027-01-01"}, {"name": "b", "monthly_request_cap": -1}, {"name": "b", "montly_token_cap": 1}} {
		mustStatus(t, e.call("POST", "/v1/admin/keys", adminKey, b), 400, "refused field")
	}
	if n := len(e.gw.Keys.List()); n != before {
		t.Fatalf("a refused request left a key behind: %d, had %d", n, before)
	}
}

func TestObserveKeyMayExplain(t *testing.T) {
	const p = "/v1/admin/scheduler/explain"
	for _, role := range []string{roleAdminObserve, roleAdminPropose} {
		if !adminScopeAllows(role, "POST", p) || adminScopeAllows(role, "GET", p) || adminScopeAllows(role, "DELETE", p) {
			t.Errorf("%s: explain must be POST only", role)
		}
	}
	if adminScopeAllows("user", "POST", p) || adminScopeAllows(roleAdminObserve, "POST", "/v1/admin/config/validate") {
		t.Error("the scope got wider than the one route")
	}
}

func TestOpenJoiningNeedsNoToken(t *testing.T) {
	c := DefaultConfig()
	c.AdminKey, c.Listen, c.NodeListen, c.NodeKeyFile = adminKey, "127.0.0.1:0", "127.0.0.1:8090", "k"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "GATEWAY_ENROLL_TOKEN") {
		t.Fatalf("closed joining without a token must be refused: %v", err)
	}
	c.NodeOpenEnrollment = true
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "ENROLL_TOKEN") {
		t.Fatalf("open joining still wants a token: %v", err)
	}
}

func TestCutAnswerSaysLength(t *testing.T) {
	for in, want := range map[any]string{"length": "length", "stop": "stop", "<b>": "stop", nil: "stop", 3.0: "stop"} {
		if got := chatChunk("m", "x", nil, "", true, Map{"done_reason": in}, 1)["done_reason"]; got != want {
			t.Errorf("node says %v: %v, want %s", in, got, want)
		}
	}
}

func TestCapacityRefusalIsBusyNotAFault(t *testing.T) {
	a := &nodeAttach{}
	if r := a.failedResponse("resource_exhausted"); !nodeBusy(r) || r.StatusCode != 503 {
		t.Error("a full node must count as busy")
	}
}

func TestNodeWhoseModeRefusesGetsNoModelWork(t *testing.T) {
	for mode, refuses := range map[string]bool{"": false, "PUBLIC": false, "PRIVATE": true, "TRUSTED": true, "ADMIN_ONLY": true, "DISABLED": true} {
		if peerServesOrigin(Map{"mode": mode}, "public") == refuses {
			t.Errorf("mode %q", mode)
		}
	}
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return 1 })
	n := &Node{Name: "n", Models: []string{"m"}, LastSeen: 1}
	if why := r.excludeReason(n, "m", 1); why != "" {
		t.Fatalf("the open node is refused: %s", why)
	}
	n.modeRefuses = true
	if why := r.excludeReason(n, "m", 1); !strings.Contains(why, "mode") {
		t.Error("the node is still offered")
	}
}
