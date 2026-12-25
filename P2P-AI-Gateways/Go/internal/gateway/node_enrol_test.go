// node_enrol_test.go - protocol version negotiation and a node's own job limits on register/heartbeat
// (PRC-B-54, PRC-B-52; added 2026-12-12). Security: malformed or out-of-range claims are refused (CWE-20).
package gateway

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestNegotiateNodeProtocol(t *testing.T) {
	for _, c := range []struct {
		b    Map
		want int
		code string
	}{
		{Map{}, 1, ""}, // legacy node: v1
		{Map{"protocol_min": 1.0, "protocol_max": 1.0}, 1, ""}, // exact
		{Map{"protocol_min": 1.0, "protocol_max": 5.0}, 1, ""}, // highest common is the gateway's max
		{Map{"protocol_min": 2.0, "protocol_max": 3.0}, 0, errUnsupportedProtocol},
		{Map{"protocol_min": 1.0}, 0, "invalid_request"}, // half a range
		{Map{"protocol_min": 3.0, "protocol_max": 1.0}, 0, "invalid_request"},
		{Map{"protocol_min": 1.5, "protocol_max": 2.0}, 0, "invalid_request"},
		{Map{"protocol_min": "1", "protocol_max": "1"}, 0, "invalid_request"},
		{Map{"protocol_min": 0.0, "protocol_max": 1.0}, 0, "invalid_request"},
	} {
		v, e := negotiateNodeProtocol(c.b)
		if c.code == "" && (e != nil || v != c.want) || c.code != "" && (e == nil || e.code != c.code) {
			t.Fatalf("%v: got %d, %v; want %d, %q", c.b, v, e, c.want, c.code)
		}
	}
}

func TestRegisterNegotiatesAndReadsLimits(t *testing.T) {
	e := setup(t, nil)
	reg := func(extra Map) resp {
		m := newMock(t)
		body := Map{"name": "n1", "kind": "gpu", "vram_gb": 12, "endpoint": m.srv.URL}
		for k, v := range extra {
			body[k] = v
		}
		return e.call("POST", "/v1/nodes/register", enroll, body)
	}
	r := reg(Map{"max_concurrent_jobs": 2, "rate_limit_per_min": 90, "protocol_min": 1, "protocol_max": 4})
	if r.status != 201 || r.json["protocol_version"] != 1.0 {
		t.Fatalf("register: %d %s", r.status, r.text)
	}
	tok, _ := r.json["node_token"].(string)
	n, _ := e.gw.Reg.ByToken(tok)
	if n == nil || n.JobLimit != 2 || n.RatePerMin != 90 {
		t.Fatalf("limits not stored: %+v", n)
	}
	// Heartbeat may lower or change them; the scheduler then honours the new value.
	if h := e.call("POST", "/v1/nodes/heartbeat", tok, Map{"max_concurrent_jobs": 1}); h.status != 200 || n.JobLimit != 1 {
		t.Fatalf("heartbeat: %d %s limit %d", h.status, h.text, n.JobLimit)
	}
	if h := e.call("POST", "/v1/nodes/heartbeat", tok, Map{"max_concurrent_jobs": 99999}); h.status != 400 {
		t.Fatalf("out-of-range heartbeat limit: %d", h.status)
	}
	if h := e.call("POST", "/v1/nodes/heartbeat", tok, Map{}); h.status != 200 || n.JobLimit != 1 {
		t.Fatal("a heartbeat without limits must leave them alone")
	}
	// Refusals: stable code, 426 for no overlap; bad limits are 400.
	if r := reg(Map{"protocol_min": 2, "protocol_max": 3}); r.status != 426 || r.json["error"] == nil {
		t.Fatalf("no common version: %d %s", r.status, r.text)
	}
	if r := reg(Map{"max_concurrent_jobs": 0}); r.status != 400 {
		t.Fatalf("zero jobs: %d", r.status)
	}
	if r := reg(Map{"rate_limit_per_min": 1.5}); r.status != 400 {
		t.Fatalf("fractional rate: %d", r.status)
	}
	// Legacy node: nothing sent, v1, no limits.
	if r := reg(Map{"name": "legacy"}); r.status != 201 || r.json["protocol_version"] != 1.0 {
		t.Fatalf("legacy: %d %s", r.status, r.text)
	}
}

// The scheduler uses the smaller of the gateway cap and the node's own limit.
func TestEffectiveCapIsTheSmaller(t *testing.T) {
	r, _ := testRegistry(t)
	r.sched.MaxInflight = 1
	n := addTestNode(t, r, &Node{Name: "n", VRAMGB: 12, JobLimit: 4})
	a, ok := r.Acquire(n, "m", 4)
	if !ok {
		t.Fatal("first job")
	}
	if _, ok := r.Acquire(n, "m", 4); ok {
		t.Fatal("gateway cap 1 must beat node limit 4")
	}
	r.Release(a, Outcome{})
}

func TestCrossVersionNodeAttachCompatibilityMatrix(t *testing.T) {
	ae := setupAttach(t, nil)
	fn := newFakeNode(t, ae)
	cn := strings.Repeat("aa", 32)
	ident := Map{
		"peer_id":        fn.peer,
		"public_key_hex": hex.EncodeToString(fn.pub),
		"key_algorithm":  "ed25519",
	}

	cases := []struct {
		name       string
		payload    Map
		wantStatus int
		wantProto  float64
		wantCode   string
	}{
		{
			name:       "legacy v1 hello without range",
			payload:    Map{"protocol_version": 1, "client_nonce_hex": cn, "identity": ident},
			wantStatus: 200,
			wantProto:  1,
		},
		{
			name:       "v1 + future upper range negotiates down to v1",
			payload:    Map{"protocol_version": 1, "protocol_min": 1, "protocol_max": 3, "client_nonce_hex": cn, "identity": ident},
			wantStatus: 200,
			wantProto:  1,
		},
		{
			name:       "unknown higher major range [2,3] fails closed with 426 unsupported_protocol_version",
			payload:    Map{"protocol_version": 2, "protocol_min": 2, "protocol_max": 3, "client_nonce_hex": cn, "identity": ident},
			wantStatus: 426,
			wantCode:   errUnsupportedProtocol,
		},
		{
			name:       "unnegotiated major version 2 without range fails closed with 400",
			payload:    Map{"protocol_version": 2, "client_nonce_hex": cn, "identity": ident},
			wantStatus: 400,
			wantCode:   "invalid_request",
		},
		{
			name:       "inverted range [3,1] fails closed with 400",
			payload:    Map{"protocol_version": 1, "protocol_min": 3, "protocol_max": 1, "client_nonce_hex": cn, "identity": ident},
			wantStatus: 400,
			wantCode:   "invalid_request",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, out := fn.post("/v1/node/hello", enroll, tc.payload)
			if st != tc.wantStatus {
				t.Fatalf("status=%d (%v), want %d", st, out, tc.wantStatus)
			}
			if tc.wantStatus == 200 && out["protocol_version"] != tc.wantProto {
				t.Fatalf("protocol_version=%v, want %v", out["protocol_version"], tc.wantProto)
			}
			if tc.wantCode != "" {
				errObj, _ := out["error"].(Map)
				if errObj == nil || errObj["code"] != tc.wantCode {
					t.Fatalf("error=%v, want code %q", out["error"], tc.wantCode)
				}
			}
		})
	}
}
