package node

// space_client_test.go -- the node's part of spaces (space_client.go): the signed command goes to the broker unchanged,
// the node's own policy comes first, and a broker that offers no spaces gets no command.
//
// SECURITY: CWE-345 (exact signed bytes), NIST AC-3 (origin and mode), CWE-770 (bounded work and answers).
//
// Dependencies: Go standard library; the package's fake gateway.

import (
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeSpaces struct {
	mu        sync.Mutex
	offer     bool
	envelopes []map[string]any
	answer    func(http.ResponseWriter)
}

func (f *fakeSpaces) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.envelopes) }

func startSpaces(t *testing.T, f *fakeSpaces) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "b.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/compose/info" {
			info := map[string]any{"version": "0.2.0", "network": "none", "engine": map[string]any{"ok": true}}
			f.mu.Lock()
			if f.offer {
				info["spaces"] = map[string]any{"max": 2}
			}
			f.mu.Unlock()
			writeJSON(w, info)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.envelopes = append(f.envelopes, sub(body, "envelope"))
		ans := f.answer
		f.mu.Unlock()
		if ans != nil {
			ans(w)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"path": r.URL.Path}})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func spaceOp(id, op, origin string) map[string]any {
	return cmd(id, "space_op", map[string]any{"space_id": "sp_" + strings.Repeat("a", 32), "op": op, "origin": origin})
}

func TestSpaceCommandIsForwardedUnchanged(t *testing.T) {
	gw, _, n := setup(t)
	f := &fakeSpaces{offer: true}
	n.Cfg.ComposeSocket = startSpaces(t, f)
	cycle(t, n)
	if sub(sub(gw.Caps, "compose"), "spaces")["max"] == nil {
		t.Fatalf("capabilities do not offer spaces: %v", gw.Caps["compose"])
	}
	env := gw.Envelope(spaceOp("s1", "status", ""), EnvOpts{})
	gw.mu.Lock()
	gw.Queue = append(gw.Queue, env)
	gw.mu.Unlock()
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("s1") != nil })
	if r := gw.Result("s1"); r["ok"] != true || str(sub(r, "result"), "path") != "/v1/spaces" {
		t.Fatalf("result = %v", r)
	}
	if f.count() != 1 || str(f.envelopes[0], "payload_b64") != env.PayloadB64 || str(f.envelopes[0], "signature_hex") != env.SignatureHex {
		t.Fatalf("forwarded = %v", f.envelopes)
	}
	// The broker's own words pass only as a known code.
	f.mu.Lock()
	f.answer = func(w http.ResponseWriter) {
		w.WriteHeader(502)
		_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"made_up","message":"no room","reason":"BAD WORD"}}`))
	}
	f.mu.Unlock()
	gw.Send(spaceOp("s2", "status", ""), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("s2") != nil })
	if r := gw.Result("s2"); errCode(r) != "internal" || r["error_reason"] != nil {
		t.Fatalf("result = %v", r)
	}
}

func TestSpacePolicyAppliesBeforeForwarding(t *testing.T) {
	gw, _, n := setup(t)
	gw.Send(spaceOp("p0", "status", ""), EnvOpts{})
	cycle(t, n)
	if r := gw.Result("p0"); errMsg(r) != "spaces_disabled" {
		t.Fatalf("no broker: %v", r)
	}
	f := &fakeSpaces{offer: true}
	n.Cfg.ComposeSocket = startSpaces(t, f)
	n.Cfg.Mode = "ADMIN_ONLY"
	gw.Send(spaceOp("p1", "exec", "public"), EnvOpts{})
	cycle(t, n)
	if r := gw.Result("p1"); errMsg(r) != "origin_denied" {
		t.Fatalf("origin: %v", r)
	}
	n.Cfg.Mode = "DISABLED"
	gw.Send(spaceOp("p2", "exec", "admin"), EnvOpts{})
	cycle(t, n)
	if r := gw.Result("p2"); errMsg(r) != "disabled" || f.count() != 0 {
		t.Fatalf("disabled: %v", r)
	}
	n.Cfg.Mode = "PUBLIC"
	f.mu.Lock()
	f.offer = false
	f.mu.Unlock()
	gw.Send(spaceOp("p3", "exec", ""), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("p3") != nil })
	if r := gw.Result("p3"); errCode(r) != "unavailable" || f.count() != 0 {
		t.Fatalf("no offer: %v", r)
	}
	// SECURITY: work above the bound is refused, not queued.
	n.spaceOps.Store(maxSpaceOps)
	gw.Send(spaceOp("p4", "exec", ""), EnvOpts{})
	cycle(t, n)
	if r := gw.Result("p4"); errCode(r) != "resource_exhausted" {
		t.Fatalf("bound: %v", r)
	}
}
