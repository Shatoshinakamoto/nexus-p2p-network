// advert_rendezvous_test.go: rendezvous-only adverts (ADR-026 option C, 2026-12-07). The node's advert parser matches
// the shared vectors (a gateway with no relay, only rendezvous services and STUN servers), auto mode turns such a pick
// into a reach block that punches (no relays, the advert's STUN servers), the probe client punches too, and the
// volunteer setup's one-shot pick never prints one (its relay sidecar cannot punch). The punch path itself is covered
// by internal/reach TestRendezvousOnlyGatewayIsReachedOverQUIC.
// Security tests: every refused vector (missing or empty STUN, private or local STUN hosts, bad ports, URLs, duplicates,
// too many, not a list, IPv6 literals) fails on shape (CWE-20, CWE-918).
package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rvVectors(t *testing.T) (now int64, good string, refused []struct{ Name, Error, Text string }) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "decentralized", "protocol", "vectors", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now     int64                                `json:"now"`
		Good    string                               `json:"advert_reach_rendezvous"`
		Refused []struct{ Name, Error, Text string } `json:"advert_reach_rendezvous_refused"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Now, v.Good, v.Refused
}

func TestRendezvousOnlyAdvertVectors(t *testing.T) {
	now, good, refused := rvVectors(t)
	a, code := verifyAdvert(good, now, false)
	if a == nil {
		t.Fatalf("rendezvous-only vector refused: %s", code)
	}
	if len(a.Relays) != 0 || len(a.Rendezvous) != 1 || strings.Join(a.STUN, ",") != "stun.example.org:3478,203.0.113.9:3478" ||
		!isReachHost(a.Attach) {
		t.Fatalf("fields: %+v", a)
	}
	if len(refused) != 13 {
		t.Fatalf("%d refusal cases", len(refused))
	}
	for _, c := range refused {
		if _, code := verifyAdvert(c.Text, now, false); code != c.Error {
			t.Errorf("%s: got %q, want %q", c.Name, code, c.Error)
		}
	}
}

func TestRendezvousOnlyPickPunchesAndIsPrintedWithRendezvous(t *testing.T) {
	now, good, _ := rvVectors(t)
	a, _ := verifyAdvert(good, now, false)
	pick := DiscoveryEntry{GatewayID: a.GatewayID, Attach: a.Attach, Enrollment: "open", NodeGatewayID: "gw-1",
		NodePublicKey: strings.Repeat("11", 32), Relays: relaysFor(a), Rendezvous: rendezvousFor(a), STUN: stunFor(a)}
	cfg := Defaults()
	cfg.GatewayURL, cfg.GatewayID, cfg.GatewayPublicKeyHex = strings.TrimRight(pick.Attach, "/"), pick.NodeGatewayID, pick.NodePublicKey
	cfg.Reach = ReachConfig{Relays: pick.Relays, Rendezvous: pick.Rendezvous, STUN: pick.STUN}
	// The reach block auto mode builds is valid without relays: punching (default on) with the advert's STUN servers.
	if err := validateReach(cfg.Reach, "reach", cfg.GatewayURL, "", false); err != nil {
		t.Fatalf("rendezvous-only reach block refused: %v", err)
	}
	if !PunchOnly(cfg, pick) {
		t.Fatal("not recognised as punch-only")
	}
	// 2026-12-07 follow-up: the setup may take it (p2pnode --join-pick-punch): empty relays, the rendezvous printed.
	lines, err := JoinPickLines(cfg, pick)
	if err != nil || !strings.Contains(lines, "\nrelays=\nrendezvous=https://hub.example.org\n") {
		t.Fatalf("punch-only pick lines: %q %v", lines, err)
	}
	// ADR-039 follow-up: a hub behind NAT can be an extra upstream; the Dev-Orchestrator pick prints it the same way
	// (p2pnode --join-pick-orch skips punch-only hubs unless --join-pick-punch).
	if ol, err := JoinPickOrchLines(cfg, pick); err != nil || ol != lines+"role=dev-orchestrator\n" {
		t.Fatalf("punch-only Dev-Orchestrator pick lines: %q %v", ol, err)
	}
	// The discovery probe punches for such a gateway (no relay to carry it).
	d, err := probeReach(a.Relays, a.Rendezvous, a.STUN, false, false)
	if err != nil || !d.Punch || len(d.Relays) != 0 || len(d.STUN) != 2 {
		t.Fatalf("probe dialer: %+v %v", d, err)
	}
	// With a relay, probes stay on the relay.
	if d, err := probeReach([]string{"https://relay.example.org/"}, nil, nil, false, false); err != nil || d.Punch {
		t.Fatalf("relayed probe dialer: %+v %v", d, err)
	}
}
