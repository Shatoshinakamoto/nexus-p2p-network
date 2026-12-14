package node

// reach_mode_test.go: node.json reach_mode (reach_mode.go, PRC-B-38, docs/features/reach-mode.md).
// Security cases: unknown modes fail closed; public/off never keep a relayed path and refuse a relay-name gateway;
// off also stops LAN discovery; auto changes nothing; discovery skips relay-only adverts under public/off.

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/lanfind"
)

const rmKey = `"gateway_public_key_hex":"` + "1111111111111111111111111111111111111111111111111111111111111111" + `"`

func TestReachModeParse(t *testing.T) {
	base := `{"node_name":"n","gateway_url":"https://gw.example.org","gateway_id":"g",` + rmKey
	for in, want := range map[string]string{``: "auto", `,"reach_mode":"auto"`: "auto", `,"reach_mode":" Public "`: "public", `,"reach_mode":"OFF"`: "off"} {
		c, err := ParseConfig([]byte(base + in + `}`))
		if err != nil || c.ReachMode != want || len(c.ReachModeOff) != 0 {
			t.Fatalf("%q: %q %v %v", in, c.ReachMode, c.ReachModeOff, err)
		}
	}
	// SECURITY: typos and non-strings are refused, never read as auto (CWE-20, CWE-1287).
	for _, bad := range []string{`"of"`, `"none"`, `"on"`, `true`, `1`, `"auto;off"`} {
		if _, err := ParseConfig([]byte(base + `,"reach_mode":` + bad + `}`)); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestReachModeRelayNameGateway(t *testing.T) {
	relayURL := "https://" + strings.Repeat("ab", 20) + ".reach.p2p-ai.invalid:8443"
	raw := `{"node_name":"n","gateway_url":"` + relayURL + `","gateway_id":"g",` + rmKey + `,"reach":{"relays":["https://relay.example.org"]}%s}`
	// auto: exactly as before, the relayed gateway keeps its block.
	if c, err := ParseConfig([]byte(strings.Replace(raw, "%s", "", 1))); err != nil || !c.Reach.Active() || c.ReachModeOff != nil {
		t.Fatalf("auto: %+v %v", c.Reach, err)
	}
	// SECURITY: public/off refuse a gateway only a relay can reach (CWE-636), with a message naming reach_mode.
	for _, m := range []string{"public", "off"} {
		_, err := ParseConfig([]byte(strings.Replace(raw, "%s", `,"reach_mode":"`+m+`"`, 1)))
		if err == nil || !strings.Contains(err.Error(), "reach_mode "+m) {
			t.Fatalf("%s: %v", m, err)
		}
	}
}

func TestReachModeCeiling(t *testing.T) {
	c := Defaults()
	c.GatewayURL = "https://gw.example.org"
	punch := true
	c.Reach = ReachConfig{Punch: &punch, TURN: &ReachTURNConfig{Borrow: true}}
	c.DiscoveryLAN = true
	c.Upstreams = []UpstreamConfig{{GatewayURL: "https://up.example.org", Reach: ReachConfig{STUN: []string{"stun.example.org:3478"}}}}
	c.ReachMode = "public"
	if err := applyReachMode(&c); err != nil {
		t.Fatal(err)
	}
	if !reachEmpty(c.Reach) || !reachEmpty(c.Upstreams[0].Reach) || !c.DiscoveryLAN ||
		strings.Join(c.ReachModeOff, ",") != "reach,upstreams[0].reach" {
		t.Fatalf("public: %v lan=%v", c.ReachModeOff, c.DiscoveryLAN)
	}
	c.ReachMode, c.DiscoveryLAN = "off", true
	if err := applyReachMode(&c); err != nil || c.DiscoveryLAN || strings.Join(c.ReachModeOff, ",") != "discovery_lan" {
		t.Fatalf("off: %v lan=%v %v", c.ReachModeOff, c.DiscoveryLAN, err)
	}
	// A relay-name upstream (also from upstreams_file) is refused.
	c.Upstreams = []UpstreamConfig{{GatewayURL: "https://" + strings.Repeat("cd", 20) + ".reach.p2p-ai.invalid"}}
	if err := applyUpstreamReachMode(&c); err == nil {
		t.Fatal("relay-name upstream accepted")
	}
	// auto never touches anything (NIST CM-7: the switch cannot turn a feature on either).
	d := Defaults()
	d.DiscoveryLAN = true
	if err := applyReachMode(&d); err != nil || d.ReachMode != "auto" || !d.DiscoveryLAN || d.ReachModeOff != nil {
		t.Fatalf("auto: %+v", d.ReachModeOff)
	}
}

func TestReachModeRelayOnlyAdvert(t *testing.T) {
	relay := "https://" + strings.Repeat("ef", 20) + ".reach.p2p-ai.invalid/"
	if !relayOnlyAdvert(&advert{Attach: relay, Probe: relay}) {
		t.Fatal("relay advert not seen")
	}
	if relayOnlyAdvert(&advert{Attach: "https://gw.example.org/", Probe: "https://gw.example.org/"}) {
		t.Fatal("public advert seen as relay-only")
	}
	// Found on this LAN: joined directly at its LAN address, so allowed in public mode.
	if relayOnlyAdvert(&advert{Attach: relay, Probe: relay, lan: lanfind.Found{IP: net.IPv4(192, 168, 1, 5)}}) {
		t.Fatal("LAN advert seen as relay-only")
	}
	// Discover with reach_mode off and discovery off returns early; with suggest and no directories nothing is listed.
	c := Defaults()
	c.ReachMode = ReachModeOff
	got, rej := Discover(context.Background(), c, time.Now, nil, false)
	if len(got) != 0 || rej["discovery"] != "off" {
		t.Fatalf("discover: %v %v", got, rej)
	}
}
