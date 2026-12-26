package gateway

// routing_presets_test.go — tests for NR-13 RS-2d (routing_presets.go): off by default and admin-only, the dry run
// uses the gateway's own checks (tiers, policies, settings), store / list / get / delete, bounds, hostile presets
// refused without echo (CWE-20, CWE-93, CWE-113, CWE-209), and the file fails closed.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func presetsOnCfg(c *Config) { c.Fabric = defaultFabric(); c.Fabric.RoutingProfiles = "on" }

// studioPreset is a preset exactly as the studio's buildProfile writes it.
func studioPreset(target string, headers map[string]string, env ...string) Map {
	if env == nil {
		env = []string{"GATEWAY_ENGINE_ROUTING=auto", "GATEWAY_AUTO_CLUSTERS=off"}
	}
	return Map{"kind": "p2p-ai-routing-preset", "version": 1, "target": target, "headers": headers,
		"gateway_env": env, "warnings": []string{}}
}

func TestRoutingPresetsOffByDefaultAndAdminOnly(t *testing.T) {
	e := setup(t, nil)
	if r := e.call("GET", presetsRoute, adminKey, nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
	on := setup(t, presetsOnCfg)
	if r := on.call("GET", presetsRoute, "", nil); r.status != 401 && r.status != 403 {
		t.Fatalf("no key: %d", r.status)
	}
	if r := on.call("GET", presetsRoute, adminKey, nil); r.status != 200 {
		t.Fatalf("admin: %d %s", r.status, r.text)
	}
}

func TestRoutingPresetsCheckUsesTheGatewaysRules(t *testing.T) {
	e := setup(t, presetsOnCfg)
	check := func(p Map) resp {
		t.Helper()
		r := e.call("POST", presetsRoute+"/check", adminKey, p)
		if r.status != 200 {
			t.Fatalf("check: %d %s", r.status, r.text)
		}
		return r
	}
	ok := check(studioPreset("run", map[string]string{"X-P2P-Engine-Policy": "nexus", "X-P2P-Route": "until-solved:edge,apex"}))
	if ok.json["valid"] != true || len(ok.json["problems"].([]any)) != 0 {
		t.Fatalf("valid preset refused: %s", ok.text)
	}
	// This gateway runs engine routing off, so the preset's auto differs and is noted.
	if !strings.Contains(ok.text, "GATEWAY_ENGINE_ROUTING differs") {
		t.Fatalf("no difference note: %s", ok.text)
	}
	bad := []Map{
		studioPreset("chat", map[string]string{"X-P2P-Route": "until-solved"}),                      // run-only mode on chat
		studioPreset("run", map[string]string{"X-P2P-Route": "until-solved:moon"}),                  // unknown tier here
		studioPreset("chat", map[string]string{"X-P2P-Engine-Policy": "turbo"}),                     // unknown policy
		studioPreset("chat", map[string]string{"X-P2P-Route": "custom:edge/auto"}),                  // auto not a step engine
		studioPreset("chat", nil, "GATEWAY_ENGINE_ROUTING=fast"),                                    // gateway refuses value
		studioPreset("chat", nil, "GATEWAY_AUTO_CLUSTERS=engine", "GATEWAY_CLUSTER_SIZE_NEXUS=999"), // out of range
	}
	for i, p := range bad {
		if r := check(p); r.json["valid"] != false {
			t.Errorf("bad preset %d accepted: %s", i, r.text)
		}
	}
	// Shadow and headers without auto are explained.
	sh := check(studioPreset("chat", map[string]string{"X-P2P-Engine-Policy": "nexus"}, "GATEWAY_ENGINE_ROUTING=shadow"))
	if !strings.Contains(sh.text, "ignored unless") || !strings.Contains(sh.text, "shadow routes like off") {
		t.Fatalf("notes: %s", sh.text)
	}
}

func TestRoutingPresetsRefuseHostileShapes(t *testing.T) {
	e := setup(t, presetsOnCfg)
	hostile := []any{
		json.RawMessage(`{"kind":"p2p-ai-routing-preset","version":1,"target":"chat","headers":{},"gateway_env":[],"warnings":[],"extra":1}`),
		json.RawMessage(`{"kind":"other","version":1,"target":"chat"}`),
		json.RawMessage(`{"kind":"p2p-ai-routing-preset","version":2,"target":"chat"}`),
		json.RawMessage(`{"kind":"p2p-ai-routing-preset","version":1,"target":"admin"}`),
		json.RawMessage(`[1,2]`),
		studioPreset("chat", map[string]string{"X-Evil": "1"}),
		studioPreset("chat", map[string]string{"X-P2P-Route": "climb-up\r\nX-Admin: 1"}),
		studioPreset("chat", nil, "GATEWAY_ADMIN_KEY=abc"),
		studioPreset("chat", nil, "PATH=/tmp"),
		studioPreset("chat", nil, "GATEWAY_FIT_ROUTING=on", "GATEWAY_FIT_ROUTING=off"),
		studioPreset("chat", nil, "GATEWAY_FIT_ROUTING=on\nGATEWAY_ADMIN_KEY=x"),
		Map{"kind": "p2p-ai-routing-preset", "version": 1, "target": "chat", "warnings": []string{"<script>"}},
	}
	for i, h := range hostile {
		r := e.call("POST", presetsRoute+"/check", adminKey, h)
		if r.status != 400 {
			t.Errorf("hostile %d: %d %s", i, r.status, r.text)
		}
		// SECURITY: refusals use fixed text, never the input (CWE-209).
		if strings.Contains(r.text, "X-Admin") || strings.Contains(r.text, "abc") || strings.Contains(r.text, "<script>") {
			t.Errorf("hostile %d echoed: %s", i, r.text)
		}
	}
	big := studioPreset("chat", map[string]string{"X-P2P-Route": strings.Repeat("a", presetMaxBody)})
	if r := e.call("POST", presetsRoute+"/check", adminKey, big); r.status != 413 {
		t.Fatalf("oversized: %d", r.status)
	}
	for _, name := range []string{"..", "Bad", "a/b", strings.Repeat("a", 49)} {
		if r := e.call("POST", presetsRoute+"/"+name, adminKey, studioPreset("chat", nil)); r.status != 404 && r.status != 400 {
			t.Errorf("name %q: %d", name, r.status)
		}
	}
}

func TestRoutingPresetsStoreListGetDeleteAndPersist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "profiles.json")
	cfg := func(c *Config) { presetsOnCfg(c); c.Fabric.RoutingProfilesFile = file }
	e := setup(t, cfg)
	p := studioPreset("chat", map[string]string{"X-P2P-Route": "climb-up"})
	r := e.call("POST", presetsRoute+"/coding", adminKey, p)
	if r.status != 200 || len(r.json["sha256"].(string)) != 64 {
		t.Fatalf("store: %d %s", r.status, r.text)
	}
	// A preset the gateway would refuse is not stored.
	if r := e.call("POST", presetsRoute+"/broken", adminKey, studioPreset("run", map[string]string{"X-P2P-Route": "until-solved:moon"})); r.status != 400 {
		t.Fatalf("invalid stored: %d", r.status)
	}
	if r := e.call("GET", presetsRoute, adminKey, nil); len(r.json["profiles"].([]any)) != 1 {
		t.Fatalf("list: %s", r.text)
	}
	if r := e.call("GET", presetsRoute+"/coding", adminKey, nil); r.status != 200 || r.json["valid"] != true {
		t.Fatalf("get: %d %s", r.status, r.text)
	}
	// SECURITY: owner-only mode (CWE-732); POSIX modes do not apply on Windows (Go reports 0666 there).
	if fi, err := os.Stat(file); err != nil || (!isWindows() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("file mode: %v %v", fi, err)
	}
	// A new gateway on the same file sees the preset.
	e2 := setup(t, cfg)
	if r := e2.call("GET", presetsRoute+"/coding", adminKey, nil); r.status != 200 {
		t.Fatalf("persisted: %d", r.status)
	}
	if r := e2.call("DELETE", presetsRoute+"/coding", adminKey, nil); r.status != 200 {
		t.Fatalf("delete: %d", r.status)
	}
	if r := e2.call("GET", presetsRoute+"/coding", adminKey, nil); r.status != 404 {
		t.Fatalf("after delete: %d", r.status)
	}
	// Bounded store (CWE-770).
	for i := 0; i < presetMaxStored; i++ {
		if r := e2.call("POST", fmt.Sprintf("%s/p%d", presetsRoute, i), adminKey, p); r.status != 200 {
			t.Fatalf("fill %d: %d", i, r.status)
		}
	}
	if r := e2.call("POST", presetsRoute+"/one-more", adminKey, p); r.status != 409 {
		t.Fatalf("over the cap: %d", r.status)
	}
	// A corrupt file fails closed and is not overwritten.
	if err := os.WriteFile(file, []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	e3 := setup(t, cfg)
	if r := e3.call("POST", presetsRoute+"/x", adminKey, p); r.status != 503 {
		t.Fatalf("corrupt file: %d", r.status)
	}
	if raw, _ := os.ReadFile(file); string(raw) != "{nope" {
		t.Fatal("corrupt file overwritten")
	}
	if err := (Config{Fabric: FabricConfig{RoutingProfiles: "yes"}}).Fabric.validate(); err == nil {
		t.Fatal("bad GATEWAY_ROUTING_PROFILES accepted")
	}
}

// TestRoutingPresetsAcceptTheStudiosOwnOutput feeds presets written by the private master's studio (routing.ts
// buildProfile at Private 3575044, 2026-12-07) into the dry run, so the two sides agree on the document.
func TestRoutingPresetsAcceptTheStudiosOwnOutput(t *testing.T) {
	e := setup(t, presetsOnCfg)
	for _, f := range []string{"run-auto-fit.json", "chat-shadow-clusters.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "routing-presets", f))
		if err != nil {
			t.Fatal(err)
		}
		r := e.call("POST", presetsRoute+"/check", adminKey, json.RawMessage(raw))
		if r.status != 200 || r.json["valid"] != true {
			t.Fatalf("%s: %d %s", f, r.status, r.text)
		}
	}
}
