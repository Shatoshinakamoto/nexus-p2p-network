package node

// b_faults_test.go -- regression tests for faults found while the public pages were written (2026-12-22): slot updates
// to the other gateways, requests the engine refuses, a status port in use, project copies switched off, and the reason
// "length" on the completed event.

import (
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
)

// A job of the second gateway holds the only slot; when it ends, the main gateway hears about it without a heartbeat.
func TestFreeSlotIsToldToTheOtherGateway(t *testing.T) {
	gw1, gw2, _, n, s := setupTwo(t, map[string]any{"main_idle_s": 0, "max_concurrent_jobs": 1, "reserve_for_main": 0})
	gw1.Features = []string{slotUpdateFeature} // gw2 is an older gateway: it must get nothing
	cycle(t, n)
	if err := s.Cycle(); err != nil {
		t.Fatal(err)
	}
	n.Exec.Sched.SetOnline(MainUpstream, true) // Run does this after each heartbeat
	n.Exec.Sched.SetOnline(s.Upstream(), true)
	count := func(g *MockGateway) int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.SlotUpdates) }
	if why := n.Exec.AdmitFrom(s.Upstream(), "j"); why != "" {
		t.Fatal(why)
	}
	n.Exec.Release("j")
	waitFor(t, func() bool { return count(gw1) == 1 })
	gw1.mu.Lock()
	up := gw1.SlotUpdates[0]
	gw1.mu.Unlock()
	if up["available_slots"] != 1.0 || up["standby"] != false || len(up) != 3 {
		t.Fatalf("slot update = %v", up)
	}
	// The other way round: gw2 did not ask for slot updates.
	if why := n.Exec.AdmitFrom(MainUpstream, "k"); why != "" {
		t.Fatal(why)
	}
	n.Exec.Release("k")
	n.wg.Wait()
	if count(gw2) != 0 || count(gw1) != 1 {
		t.Fatalf("updates: main %d, second %d", count(gw1), count(gw2))
	}
}

func TestEngineRefusalIsAboutTheRequest(t *testing.T) {
	_, ol, n := setup(t)
	pic := map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x", "images": []any{"aGk="}}}}
	tools := map[string]any{"tools": []any{map[string]any{"type": "function"}}}
	text := map[string]any{"prompt": "x"}
	caps := func(c ...any) {
		ol.mu.Lock()
		ol.ShowReply, ol.ShowStatus = map[string]any{"capabilities": c}, 0
		ol.mu.Unlock()
	}
	check := func(what string, status int, body map[string]any, want bool) {
		t.Helper()
		if got := n.Ol.refusesRequest(&HTTPError{status}, "llama3.2:1b", body); got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	caps("completion")
	check("400", 400, text, true)
	check("501", 501, text, true)
	check("404 is a missing model", 404, pic, false)
	check("500 on text", 500, text, false)
	check("500 on a picture, text-only model", 500, pic, true)
	check("500 on tools, model without tools", 500, tools, true)
	caps("completion", "vision")
	check("500 on a picture, vision model", 500, pic, false)
	caps()
	check("an engine that lists no capabilities", 500, pic, false)
	ol.mu.Lock()
	ol.ShowReply, ol.ShowStatus = nil, http.StatusInternalServerError
	ol.mu.Unlock()
	check("no answer about capabilities", 500, pic, false)
	if n.Ol.refusesRequest(net.ErrClosed, "llama3.2:1b", pic) {
		t.Error("a lost connection is a fault, not a refusal")
	}
}

func TestStatusPortInUseIsSaid(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, addr := range []string{ln.Addr().String(), "192.0.2.1:8081"} {
		_, _, n := setup(t)
		n.Cfg.StatusListen = addr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stderr
		os.Stderr = w
		code := n.Run(true)
		os.Stderr = old
		_ = w.Close()
		buf := make([]byte, 4096)
		k, _ := r.Read(buf)
		if code != 1 || !strings.Contains(string(buf[:k]), "status_listen") || !strings.Contains(string(buf[:k]), addr) {
			t.Errorf("%s: exit %d, said %q", addr, code, buf[:k])
		}
	}
}

func TestEmptyWorkspaceRootSwitchesCopiesOff(t *testing.T) {
	gw, _, _, n, _ := setupTwo(t, map[string]any{"workspace_root": ""})
	if n.Workspaces != nil {
		t.Fatal("copies are still on")
	}
	cycle(t, n)
	if f, _ := sub(gw.Caps, "workspace")["features"].([]any); len(f) != 0 {
		t.Fatalf("still advertised: %v", f)
	}
	gw.Send(cmd("w", "workspace_list", map[string]any{"workspace_id": "a", "path": "."}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("w") != nil })
	if gw.Result("w")["ok"] != false {
		t.Fatal("a copy command was carried out")
	}
}

func TestCompletedEventSaysLength(t *testing.T) {
	ev := map[string]any{}
	addBackendTimings(ev, map[string]any{"done_reason": "length"})
	if ev["done_reason"] != "length" {
		t.Fatal(ev)
	}
	for _, odd := range []any{"stop", "load", "<b>x</b>", 1.0, nil} {
		ev = map[string]any{}
		addBackendTimings(ev, map[string]any{"done_reason": odd})
		if _, has := ev["done_reason"]; has {
			t.Errorf("%v was passed on", odd)
		}
	}
	s := newJobStream(func(map[string]any) {})
	defer s.close()
	s.token("a")
	s.cut = true
	if ev = s.finish(jobStreamConfig{}, map[string]any{}); ev["done_reason"] != "length" {
		t.Fatal("the node's own cut is not said")
	}
}

func TestPlainHTTPToAnotherComputerIsNoted(t *testing.T) {
	for u, want := range map[string]bool{
		"http://127.0.0.1:8090": false, "http://localhost:8090": false, "http://gateway:8090": false, "http://[::1]:8090": false,
		"http://host.docker.internal:8090": false, "https://gw.example.org": false,
		"http://192.168.1.5:8090": true, "http://gw.example.org": true,
	} {
		if got := plainToOtherComputer(u); got != want {
			t.Errorf("%s: %v, want %v", u, got, want)
		}
	}
}
