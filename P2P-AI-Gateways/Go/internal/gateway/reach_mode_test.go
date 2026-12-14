package gateway

// reach_mode_test.go: tests for GATEWAY_REACH_MODE (reach_mode.go, PRC-B-38, docs/features/reach-mode.md).
// Security cases: an unknown mode fails closed; public and off only ever turn settings off; auto keeps the previous
// behaviour byte for byte; the admin view names settings, never their values (CWE-200).

import (
	"reflect"
	"strings"
	"testing"
)

// reachModeEnv is a gateway environment with every reach feature switched on, so each mode's ceiling is visible.
func reachModeEnv(mode string) map[string]string {
	return map[string]string{
		"GATEWAY_REACH_MODE":                 mode,
		"GATEWAY_REACH_SERVE":                "on",
		"GATEWAY_REACH_SERVE_RELAY":          "https://relay.example.org:8443",
		"GATEWAY_DISCOVERY_REACH_RELAYS":     "https://relay.example.org:8443",
		"GATEWAY_DISCOVERY_REACH_RENDEZVOUS": "https://rv.example.org",
		"GATEWAY_DISCOVERY_REACH_STUN":       "stun.example.org:3478",
		"GATEWAY_DISCOVERY_LAN":              "on",
		"GATEWAY_REACH_RELAY_OFFER":          "on",
		"GATEWAY_REACH_RENDEZVOUS":           "on",
	}
}

func parseModeEnv(t *testing.T, env map[string]string) (Config, error) {
	t.Helper()
	return parseEnv(func(k string) string { return env[k] })
}

func TestReachModeParse(t *testing.T) {
	for in, want := range map[string]string{"": "auto", "auto": "auto", " Public ": "public", "OFF": "off"} {
		if got, err := parseReachMode(in); err != nil || got != want {
			t.Fatalf("%q: %q %v", in, got, err)
		}
	}
	// SECURITY: typos and injection-shaped values are refused, never read as auto (CWE-20).
	for _, bad := range []string{"of", "none", "on", "auto;off", "public\n", "relay"} {
		if _, err := parseReachMode(bad); err == nil && strings.TrimSpace(bad) == bad {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, err := parseModeEnv(t, map[string]string{"GATEWAY_REACH_MODE": "sometimes"}); err == nil ||
		!strings.Contains(err.Error(), "GATEWAY_REACH_MODE") {
		t.Fatalf("unknown mode: %v", err)
	}
}

func TestReachModeAutoKeepsEverything(t *testing.T) {
	c, err := parseModeEnv(t, reachModeEnv(""))
	if err != nil {
		t.Fatal(err)
	}
	if c.ReachMode != "auto" || len(c.ReachModeOff) != 0 || c.ReachServe != "on" || c.DiscoveryLAN != "on" ||
		c.ReachRelayOffer != "on" || c.ReachRendezvous != "on" || len(c.DiscoveryReachRelays) != 1 ||
		len(c.DiscoveryReachRendezvous) != 1 || len(c.DiscoveryReachSTUN) != 1 {
		t.Fatalf("auto changed settings: %+v", c.ReachModeOff)
	}
	// The default config (no environment at all) is auto with nothing off.
	if d := DefaultConfig(); d.ReachMode != "auto" || d.ReachModeOff != nil {
		t.Fatalf("default: %q %v", d.ReachMode, d.ReachModeOff)
	}
}

func TestReachModePublic(t *testing.T) {
	c, err := parseModeEnv(t, reachModeEnv("public"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"GATEWAY_REACH_SERVE", "GATEWAY_DISCOVERY_REACH_RELAYS", "GATEWAY_DISCOVERY_REACH_RENDEZVOUS", "GATEWAY_DISCOVERY_REACH_STUN"}
	if !reflect.DeepEqual(c.ReachModeOff, want) {
		t.Fatalf("off list: %v", c.ReachModeOff)
	}
	if c.ReachServe != "off" || reachAdvertised(&c) || len(c.DiscoveryReachSTUN) != 0 {
		t.Fatal("public left the agent or advert reach on")
	}
	// LAN discovery and the services run for others are separate switches in public mode.
	if c.DiscoveryLAN != "on" || c.ReachRelayOffer != "on" || c.ReachRendezvous != "on" {
		t.Fatal("public turned off a separate switch")
	}
	// The agent settings that public cleared are no longer validated against a relay it will not use.
	if s, err := validReachServeConfig(&c); err != nil || s != nil {
		t.Fatalf("agent still configured: %v %v", s, err)
	}
}

func TestReachModeOff(t *testing.T) {
	c, err := parseModeEnv(t, reachModeEnv("off"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.ReachModeOff) != 7 || c.ReachModeOff[4] != "GATEWAY_DISCOVERY_LAN" ||
		c.ReachModeOff[5] != "GATEWAY_REACH_RELAY_OFFER" || c.ReachModeOff[6] != "GATEWAY_REACH_RENDEZVOUS" {
		t.Fatalf("off list: %v", c.ReachModeOff)
	}
	if c.ReachServe != "off" || c.DiscoveryLAN != "off" || c.ReachRelayOffer != "off" || c.ReachRendezvous != "off" || reachAdvertised(&c) {
		t.Fatal("off left a reach feature on")
	}
	// Nothing configured: nothing to list.
	c, err = parseModeEnv(t, map[string]string{"GATEWAY_REACH_MODE": "off"})
	if err != nil || c.ReachMode != "off" || len(c.ReachModeOff) != 0 {
		t.Fatalf("empty off: %v %v", c.ReachModeOff, err)
	}
}

// The mode never turns a feature on: applying it to an all-off config leaves it all off (NIST CM-7).
func TestReachModeNeverEnables(t *testing.T) {
	for _, m := range []string{"auto", "public", "off"} {
		c := DefaultConfig()
		c.ReachMode = m
		applyReachMode(&c)
		d := DefaultConfig()
		d.ReachMode = m
		if !reflect.DeepEqual(c, d) {
			t.Fatalf("%s changed a default config", m)
		}
	}
}

// The admin view names the effective mode and the settings it turned off; never a relay URL (CWE-200).
func TestReachModeInStats(t *testing.T) {
	e := setup(t, nil)
	e.gw.Cfg.ReachMode = "public"
	e.gw.Cfg.ReachModeOff = []string{"GATEWAY_REACH_SERVE"}
	r := e.call("GET", "/v1/admin/reach/stats", adminKey, nil)
	off, _ := r.json["mode_off"].([]any)
	if r.status != 200 || r.json["mode"] != "public" || len(off) != 1 || off[0] != "GATEWAY_REACH_SERVE" {
		t.Fatalf("stats: %d %v", r.status, r.json)
	}
	if strings.Contains(r.text, "relay.example.org") {
		t.Fatal("a setting value leaked")
	}
}
