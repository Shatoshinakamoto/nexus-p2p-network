// main_test.go -- tests of p2pegress's configuration parsing (docs/commands/p2pegress.md).
//
// Security: the settings are the volunteer's trusted input, but every one fails closed when out of range
// (NIST CM-6, CWE-20); these tests pin the ranges, so a later change to a ceiling is a visible, reviewed
// change.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// TestMaxConnSecondsRange checks the tunnel lifetime setting: default, both ends of the range, and the
// first value outside each end.
func TestMaxConnSecondsRange(t *testing.T) {
	cases := []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"", 120 * time.Second, true},
		{"5", 5 * time.Second, true},
		{"900", 900 * time.Second, true},
		{"14400", 4 * time.Hour, true},
		{"4", 0, false},
		{"14401", 0, false},
		{"1e3", 0, false},
	}
	for _, c := range cases {
		t.Setenv("P2P_EGRESS_MODE", "docs")
		t.Setenv("P2P_EGRESS_ALLOW_DEFAULTS", "0")
		t.Setenv("P2P_EGRESS_ALLOW_HOSTS", ".microsoft.com")
		t.Setenv("P2P_EGRESS_MAX_CONN_S", c.value)
		cfg, _, err := loadConfig()
		if c.ok {
			if err != nil {
				t.Errorf("MAX_CONN_S=%q: unexpected error %v", c.value, err)
			} else if cfg.MaxConnTime != c.want {
				t.Errorf("MAX_CONN_S=%q: got %v, want %v", c.value, cfg.MaxConnTime, c.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "P2P_EGRESS_MAX_CONN_S") {
			t.Errorf("MAX_CONN_S=%q: want a P2P_EGRESS_MAX_CONN_S error, got %v", c.value, err)
		}
	}
}

// TestMicrosoftOnlyAllowList checks the configuration compose.windows.yml gives the Windows VM's proxy: the
// built-in list off and only names below microsoft.com allowed.
func TestMicrosoftOnlyAllowList(t *testing.T) {
	t.Setenv("P2P_EGRESS_MODE", "docs")
	t.Setenv("P2P_EGRESS_ALLOW_DEFAULTS", "0")
	t.Setenv("P2P_EGRESS_ALLOW_HOSTS", ".microsoft.com")
	t.Setenv("P2P_EGRESS_MAX_CONN_S", "14400")
	cfg, _, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	for _, host := range []string{"www.microsoft.com", "software-static.download.prss.microsoft.com", "go.microsoft.com"} {
		if !cfg.Policy.Allow.Match(host) {
			t.Errorf("%s should be allowed", host)
		}
	}
	for _, host := range []string{"archive.org", "dl.bobpony.com", "microsoft.com.example.org", "evilmicrosoft.com", "pypi.org"} {
		if cfg.Policy.Allow.Match(host) {
			t.Errorf("%s should not be allowed", host)
		}
	}
}

// TestGatewayModeReachRelays: P2P_EGRESS_REACH_RELAYS turns on the relay-name dialer (ADR-026 phase 1) and every
// bad value stops the start (fail closed, NIST CM-6).
func TestGatewayModeReachRelays(t *testing.T) {
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", "0123456789abcdef0123456789abcdef01234567.reach.p2p-ai.invalid:8090")
	cfg, _, err := loadRelayConfig()
	if err != nil || cfg.ReachDial != nil {
		t.Fatalf("no relays: %v, dialer set %v", err, cfg.ReachDial != nil)
	}
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay.example.org/, https://relay2.example.org:8443/")
	if cfg, _, err = loadRelayConfig(); err != nil || cfg.ReachDial == nil {
		t.Fatalf("relays: %v", err)
	}
	for _, bad := range []string{"http://relay.example.org/", "https://10.0.0.1/", "https://a.org/ https://b.org/ https://c.org/ https://d.org/ https://e.org/"} {
		t.Setenv("P2P_EGRESS_REACH_RELAYS", bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// SECURITY: the private-address switch also decides where a relay's name may lead (CWE-918).
	for _, private := range []bool{false, true} {
		if d, err := buildReachDialer("x", "https://relay.example.org/", "", reachShared{}, private); err != nil || d.PublicOnly == private {
			t.Errorf("private %v: %v", private, err)
		}
	}
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay.example.org/")
	t.Setenv("P2P_EGRESS_REACH_CA", t.TempDir()+"/missing.pem")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("missing CA file accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_CA", "")
	// Phase 3b: a rendezvous beside the relays, or alone with STUN servers.
	t.Setenv("P2P_EGRESS_REACH_RENDEZVOUS", "https://hub.example.org:8443/")
	if cfg, _, err = loadRelayConfig(); err != nil || cfg.ReachDial == nil {
		t.Fatalf("relay plus rendezvous: %v", err)
	}
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("rendezvous only without STUN accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_STUN", "stun.example.org:3478")
	if cfg, _, err = loadRelayConfig(); err != nil || cfg.ReachDial == nil {
		t.Fatalf("rendezvous only: %v", err)
	}
	for k, bad := range map[string]string{"P2P_EGRESS_REACH_STUN": "stun.example.org", "P2P_EGRESS_REACH_RENDEZVOUS": "http://hub.example.org/",
		"P2P_EGRESS_REACH_PUNCH": "0"} {
		prev := os.Getenv(k)
		t.Setenv(k, bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("accepted %s=%q", k, bad)
		}
		t.Setenv(k, prev)
	}
	t.Setenv("P2P_EGRESS_REACH_RENDEZVOUS", "https://10.0.0.1/")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("private rendezvous accepted")
	}
}

// SHP-N2/N4: the device key for a relay in dial allow-list mode. Both settings or neither, relays only, and the dialer
// then refuses every other gateway instead of dialling it anonymously (CWE-636, CWE-441).
func TestGatewayModeDeviceKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	other := strings.Repeat("a", 40) + reach.ReachSuffix + ":8090"
	keyFile := filepath.Join(t.TempDir(), "device-key")
	if _, _, err := reach.LoadOrCreateSeedKey(keyFile); err != nil {
		t.Fatal(err)
	}
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", reach.RelayName(reach.GatewayIDOf(pub))+":8090")
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay.example.org/")
	t.Setenv("P2P_EGRESS_REACH_DIALER_KEY_FILE", keyFile)
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("a device key without the gateway key was accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_GATEWAY_KEY", base64.StdEncoding.EncodeToString(pub))
	cfg, _, err := loadRelayConfig()
	if err != nil || cfg.ReachDial == nil {
		t.Fatalf("device key: %v", err)
	}
	if _, err := cfg.ReachDial(context.Background(), other); err == nil || !strings.Contains(err.Error(), "another gateway") {
		t.Errorf("another gateway: %v", err)
	}
	for k, bad := range map[string]string{"P2P_EGRESS_REACH_GATEWAY_KEY": "x", "P2P_EGRESS_REACH_DIALER_KEY_FILE": keyFile + ".none",
		"P2P_EGRESS_REACH_RELAYS": "", "P2P_EGRESS_REACH_RENDEZVOUS": "https://hub.example.org/"} {
		prev := os.Getenv(k)
		t.Setenv(k, bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("accepted %s=%q", k, bad)
		}
		t.Setenv(k, prev)
	}
}

// ADR-039 follow-up: P2P_EGRESS_REACH_EXTRA gives each extra relayed gateway (a node's extra upstream) its own relays
// and rendezvous. Hostile cases: malformed entries, bad or repeated ids, too many entries, private or plain-http URLs,
// rendezvous without STUN (CWE-20, CWE-918, CWE-770); a relay name with no dialer is refused, never sent through
// another gateway's relays (CWE-441).
func TestGatewayModeReachExtra(t *testing.T) {
	idA, idB := strings.Repeat("a", 40), strings.Repeat("b", 40)
	t.Setenv("P2P_EGRESS_GATEWAY_TARGETS", idA+".reach.p2p-ai.invalid:8090,"+idB+".reach.p2p-ai.invalid:8090")
	t.Setenv("P2P_EGRESS_REACH_EXTRA", idA+"|https://relay.example.org/|;"+idB+"||https://hub.example.org/")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Fatal("a rendezvous-only extra without STUN accepted")
	}
	t.Setenv("P2P_EGRESS_REACH_STUN", "stun.example.org:3478")
	cfg, _, err := loadRelayConfig()
	if err != nil || cfg.ReachDial == nil {
		t.Fatalf("extras only: %v", err)
	}
	// No default dialer: a relay name that is not listed is refused at once, without touching any relay.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := cfg.ReachDial(ctx, strings.Repeat("c", 40)+".reach.p2p-ai.invalid:8090"); err == nil || !strings.Contains(err.Error(), "no relay configured") {
		t.Fatalf("unlisted gateway: %v", err)
	}
	// The default list and extras together.
	t.Setenv("P2P_EGRESS_REACH_RELAYS", "https://relay0.example.org/")
	if _, _, err := loadRelayConfig(); err != nil {
		t.Fatalf("default plus extras: %v", err)
	}
	many := []string{}
	for i := 0; i < 8; i++ {
		many = append(many, fmt.Sprintf("%040x|https://r.example.org/|", i+1))
	}
	for name, bad := range map[string]string{
		"two fields":   idA + "|https://relay.example.org/",
		"bad id":       "ABC|https://relay.example.org/|",
		"name not id":  idA + ".reach.p2p-ai.invalid|https://relay.example.org/|",
		"twice":        idA + "|https://relay.example.org/|;" + idA + "|https://relay2.example.org/|",
		"empty":        idA + "||",
		"http relay":   idA + "|http://relay.example.org/|",
		"private":      idA + "|https://10.0.0.1/|",
		"five relays":  idA + "|https://a.org/,https://b.org/,https://c.org/,https://d.org/,https://e.org/|",
		"eight":        strings.Join(many, ";"),
		"injected sep": idA + "|https://relay.example.org/|https://hub.example.org/|x",
	} {
		t.Setenv("P2P_EGRESS_REACH_EXTRA", bad)
		if _, _, err := loadRelayConfig(); err == nil {
			t.Errorf("%s: accepted %q", name, bad)
		}
	}
	t.Setenv("P2P_EGRESS_REACH_EXTRA", idA+"||https://hub.example.org/")
	t.Setenv("P2P_EGRESS_REACH_PUNCH", "0")
	if _, _, err := loadRelayConfig(); err == nil {
		t.Error("rendezvous with punching off accepted")
	}
}
