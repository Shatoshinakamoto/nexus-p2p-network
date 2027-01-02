package main

// remote_test.go — `p2pai remote`: the flag order, the opt-in default, id escaping and hostile device names.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRemoteCommand(t *testing.T) {
	var paths []string
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		paths, bodies = append(paths, r.Method+" "+r.URL.EscapedPath()), append(bodies, string(b))
		switch {
		case r.URL.Path == "/v1/remote/devices" && r.Method == "GET":
			json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "rdv_1", "device_name": "\x1b[2Jevil"}}})
		case r.URL.Path == "/v1/remote/pairings" && r.Method == "GET":
			json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		case r.Method == "POST" && r.URL.Path == "/v1/remote/pairings":
			json.NewEncoder(w).Encode(map[string]any{"pairing_id": "rdv_1", "code": "ABCD-EFGH", "page": "/remote"})
		default:
			json.NewEncoder(w).Encode(map[string]any{"paired": true})
		}
	}))
	defer srv.Close()
	env := map[string]string{"P2P_AI_URL": srv.URL, "P2P_AI_KEY": "k-test"}
	do := func(args ...string) (int, string) {
		var out, errw bytes.Buffer
		code := run(context.Background(), append([]string{"remote"}, args...), func(k string) string { return env[k] },
			strings.NewReader(""), &out, &errw)
		return code, out.String() + errw.String()
	}
	if code, out := do("pair"); code != 0 || !strings.Contains(out, "ABCD-EFGH") || !strings.Contains(out, srv.URL+"/remote") {
		t.Fatalf("pair: %d %q", code, out)
	}
	for _, c := range []struct {
		args    []string
		publish string
	}{
		{[]string{"confirm", "rdv_1", "123456"}, `"allow_publish":false`},
		{[]string{"confirm", "rdv_1", "123456", "--allow-publish"}, `"allow_publish":true`},
		{[]string{"confirm", "--allow-publish", "rdv_1", "123456"}, `"allow_publish":true`},
	} {
		if code, out := do(c.args...); code != 0 || !strings.Contains(bodies[len(bodies)-1], c.publish) {
			t.Fatalf("%v: %d %q %s", c.args, code, out, bodies[len(bodies)-1])
		}
	}
	if code, out := do("list"); code != 0 || strings.Contains(out, "\x1b") {
		t.Fatalf("list: %d %q", code, out)
	}
	if code, out := do("revoke", "rdv_1"); code != 0 || paths[len(paths)-1] != "DELETE /v1/remote/devices/rdv_1" {
		t.Fatalf("revoke: %d %q %s", code, out, paths[len(paths)-1])
	}
	// SECURITY: a hostile id never leaves the client (CWE-22).
	sent := len(paths)
	for _, id := range []string{"../../admin/keys/x", "a/b", "a?x=1"} {
		if code, _ := do("revoke", id); code == 0 {
			t.Fatalf("revoke %q accepted", id)
		}
		if code, _ := do("confirm", id, "123456"); code == 0 {
			t.Fatalf("confirm %q accepted", id)
		}
	}
	if len(paths) != sent {
		t.Fatalf("sent: %v", paths[sent:])
	}
	for _, bad := range [][]string{nil, {"nope"}, {"confirm", "rdv_1"}, {"pair", "x"}, {"revoke"}} {
		if code, _ := do(bad...); code != 2 {
			t.Fatalf("%v: exit %d", bad, code)
		}
	}
}
