package main

// dispatch_test.go -- `p2pnode --fleet-op dispatch` (SHP-N6) against a small gateway that checks the ask as the real one
// does: the ranking as a table and as JSON, one nonce per ask, and answers that name other people's machines, hold
// terminal codes or are too large.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// rankingGateway answers POST /v1/fleet/dispatch with what answer returns.
type rankingGateway struct {
	mu     sync.Mutex
	asks   []fleet.Ask
	answer func(a fleet.Ask) (int, any)
}

func (g *rankingGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var body struct {
		Ask fleet.Ask `json:"ask"`
	}
	if r.Header.Get("Authorization") != "Bearer "+fleetTestKey || r.Method != "POST" || r.URL.Path != "/v1/fleet/dispatch" ||
		json.NewDecoder(r.Body).Decode(&body) != nil || body.Ask.Check(time.Now()) != nil {
		w.WriteHeader(400)
		return
	}
	g.asks = append(g.asks, body.Ask)
	code, v := g.answer(body.Ask)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// rankingFleet makes a gateway and two machines of one fleet.
func rankingFleet(t *testing.T) (*rankingGateway, device, device) {
	t.Helper()
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	g := &rankingGateway{}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	a, b := newDevice(t, srv.URL), newDevice(t, srv.URL)
	offline(t, a, fleetFlags{op: "genesis", label: "work"})
	offline(t, a, fleetFlags{op: "add", device: b.pub, label: "home"})
	copyFile(t, a.log, b.log)
	return g, a, b
}

func dispatchCall(t *testing.T, a fleetFlags, cfg string) (code int, out, text string) {
	t.Helper()
	var o, e bytes.Buffer
	a.op = "dispatch"
	code = fleetRun(a, cfg, strings.NewReader(""), &o, &e)
	if strings.Contains(o.String()+e.String(), fleetTestKey) || strings.ContainsAny(o.String()+e.String(), "\x1b\x00\r") {
		t.Fatalf("the API key or the gateway's raw text was printed: %q %q", o.String(), e.String())
	}
	return code, o.String(), e.String()
}

func TestDispatchClient(t *testing.T) {
	g, a, b := rankingFleet(t)
	three := 3
	row := func(id string) map[string]any {
		return map[string]any{"rank": 1, "device_id": id, "label": "forged", "node": "tower", "free_slots": &three, "inflight": 1, "vram_gb": 24,
			"ram_gb": 32, "cpu_cores": 8, "has_model": true, "decode_tps": 61.5, "fit_source": "card", "path": "attached", "why": []string{"free_slot", "fit_card"}}
	}
	good := func(k fleet.Ask) (int, any) {
		return 200, map[string]any{"object": "fleet.dispatch", "fleet_id": k.Fleet, "read_only": true, "ranked": []any{row(fleet.DeviceID(b.pub))},
			"unavailable": []any{map[string]any{"device_id": fleet.DeviceID(a.pub), "reason": "offline"}}, "not_known": []string{"x"}}
	}
	g.answer = good
	code, out, text := dispatchCall(t, fleetFlags{log: a.log}, a.cfg)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, text)
	}
	for _, want := range []string{"PLACE", fleet.DeviceID(b.pub)[:12], "home", "tower", "61.5", "free slot, fit card", "Not now:", "work", "offline"} {
		if !strings.Contains(out, want) {
			t.Errorf("the table does not show %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "forged") {
		t.Error("the label came from the gateway, not from the own log")
	}
	code, out, _ = dispatchCall(t, fleetFlags{log: a.log, dispatchFlags: dispatchFlags{model: "qwen2.5:7b", vramGB: 8, json: true}}, a.cfg)
	var ans struct {
		OK     bool               `json:"ok"`
		Ranked []node.DispatchRow `json:"ranked"`
	}
	if json.Unmarshal([]byte(out), &ans) != nil || code != 0 || !ans.OK || len(ans.Ranked) != 1 || ans.Ranked[0].Device != b.pub || *ans.Ranked[0].FreeSlots != 3 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if k := g.asks[1]; k.Model != "qwen2.5:7b" || k.MinVRAMGB != 8 || k.Signer != a.pub || k.Nonce == g.asks[0].Nonce {
		t.Fatalf("the ask is not what was asked for, or a nonce came twice: %+v", k)
	}
	g.answer = func(fleet.Ask) (int, any) {
		return 403, map[string]any{"error": map[string]any{"code": "forbidden", "message": "\x1b[31mred"}}
	}
	if code, out, _ = dispatchCall(t, fleetFlags{log: a.log}, a.cfg); code != 1 || !strings.Contains(out, "forbidden") {
		t.Fatalf("a refusal: %d %s", code, out)
	}

	// A gateway that says something else than a ranking of this fleet.
	stranger := newDevice(t, "https://unused.example.org")
	for name, change := range map[string]func(m map[string]any){
		"a machine of somebody else": func(m map[string]any) { m["ranked"] = []any{row(fleet.DeviceID(stranger.pub))} },
		"another fleet":              func(m map[string]any) { m["fleet_id"] = strings.Repeat("ab", 32) },
		"a machine twice": func(m map[string]any) {
			m["unavailable"] = []any{map[string]any{"device_id": fleet.DeviceID(b.pub), "reason": "busy"}}
		},
		"an id that is no id":    func(m map[string]any) { m["ranked"] = []any{row("x")} },
		"a wrong place":          func(m map[string]any) { r := row(fleet.DeviceID(b.pub)); r["rank"] = 7; m["ranked"] = []any{r} },
		"less than nothing free": func(m map[string]any) { r := row(fleet.DeviceID(b.pub)); r["free_slots"] = -1; m["ranked"] = []any{r} },
		"too much text":          func(m map[string]any) { m["object"] = strings.Repeat("x", 2<<20) },
	} {
		g.answer = func(k fleet.Ask) (int, any) {
			c, v := good(k)
			change(v.(map[string]any))
			return c, v
		}
		if code, out, _ = dispatchCall(t, fleetFlags{log: a.log}, a.cfg); code != 1 || strings.Contains(out, "PLACE") {
			t.Errorf("%s was believed: %d %s", name, code, out)
		}
	}
	// Terminal codes in a name and unknown words are not repeated.
	g.answer = func(k fleet.Ask) (int, any) {
		r := row(fleet.DeviceID(b.pub))
		r["node"], r["why"], r["path"] = "\x1b[31mred", []string{"\x1b]0;title\a"}, "a\nb"
		return 200, map[string]any{"fleet_id": k.Fleet, "ranked": []any{r}}
	}
	if code, out, _ = dispatchCall(t, fleetFlags{log: a.log}, a.cfg); code != 0 || !strings.Contains(out, "other") || strings.Contains(out, "red") {
		t.Fatalf("%d %q", code, out)
	}
}

// TestDispatchArguments: nothing is sent for arguments that do not fit, or by a device that is not in the fleet.
func TestDispatchArguments(t *testing.T) {
	g, a, _ := rankingFleet(t)
	g.answer = func(fleet.Ask) (int, any) { t.Error("an ask was sent"); return 500, nil }
	for name, tc := range map[string]struct {
		f   fleetFlags
		cfg string
	}{
		"no config":     {fleetFlags{log: a.log, key: a.key}, ""},
		"no log":        {fleetFlags{}, a.cfg},
		"bad label":     {fleetFlags{log: a.log, label: "x"}, a.cfg},
		"too much VRAM": {fleetFlags{log: a.log, dispatchFlags: dispatchFlags{vramGB: 5000}}, a.cfg},
		"a yes":         {fleetFlags{log: a.log, yes: true}, a.cfg},
	} {
		if code, out, _ := dispatchCall(t, tc.f, tc.cfg); code != 2 || out != "" {
			t.Errorf("%s: exit %d %s", name, code, out)
		}
	}
	if code, _, _ := dispatchCall(t, fleetFlags{log: a.log, dispatchFlags: dispatchFlags{model: "a b;c"}}, a.cfg); code != 1 {
		t.Errorf("a model name outside its rules: exit %d", code)
	}
	if code, _, _ := fleetCall(t, fleetFlags{op: "devices", log: a.log, dispatchFlags: dispatchFlags{json: true}}, "", ""); code != 2 {
		t.Errorf("--json with another action: exit %d", code)
	}
	b, err := os.ReadFile(a.log)
	if err != nil {
		t.Fatal(err)
	}
	lone := newDevice(t, "https://unused.example.org")
	if err := os.WriteFile(lone.log, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if json.Unmarshal([]byte(readText(t, a.cfg)), &cfg) != nil {
		t.Fatal("config")
	}
	cfg["identity_key_file"] = lone.key
	b, _ = json.Marshal(cfg)
	other := filepath.Join(t.TempDir(), "node.json")
	if err := os.WriteFile(other, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := dispatchCall(t, fleetFlags{log: lone.log}, other); code != 1 || !strings.Contains(out, "not a live member") {
		t.Errorf("a device outside the fleet: exit %d %s", code, out)
	}
}
