package pooltier

import (
	"errors"
	"testing"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestParseConfigDefaultsOff(t *testing.T) {
	cfg, err := ParseConfig(envFrom(map[string]string{}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Enabled {
		t.Fatalf("expected Enabled=false by default")
	}
	if cfg.MaxMembers != DefaultMaxMembers || cfg.MinTokS != DefaultMinTokS || cfg.MinVRAMGB != DefaultMinVRAMGB {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.AllowMixedTrustPrivate {
		t.Fatalf("AllowMixedTrustPrivate must default to false")
	}
}

func TestParseConfigValidEnabled(t *testing.T) {
	cfg, err := ParseConfig(envFrom(map[string]string{
		"GATEWAY_POOLED_TIERS":           "on",
		"GATEWAY_POOL_MIN_TOK_S":         "22.5",
		"GATEWAY_POOL_MIN_VRAM_GB":       "24",
		"GATEWAY_POOL_MAX_MEMBERS":       "6",
		"GATEWAY_POOL_ALLOW_MIXED_TRUST": "false",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.Enabled || cfg.MinTokS != 22.5 || cfg.MinVRAMGB != 24 || cfg.MaxMembers != 6 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseConfigRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"bad bool", map[string]string{"GATEWAY_POOLED_TIERS": "maybe"}},
		{"mixed trust forbidden", map[string]string{"GATEWAY_POOL_ALLOW_MIXED_TRUST": "true"}},
		{"members too small", map[string]string{"GATEWAY_POOL_MAX_MEMBERS": "1"}},
		{"members too large", map[string]string{"GATEWAY_POOL_MAX_MEMBERS": "17"}},
		{"tok_s nan", map[string]string{"GATEWAY_POOL_MIN_TOK_S": "NaN"}},
		{"tok_s neg", map[string]string{"GATEWAY_POOL_MIN_TOK_S": "-5"}},
		{"vram inf", map[string]string{"GATEWAY_POOL_MIN_VRAM_GB": "Inf"}},
		{"vram zero", map[string]string{"GATEWAY_POOL_MIN_VRAM_GB": "0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig(envFrom(tc.env)); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestShouldRoutePrivateAndQualifiesForTier(t *testing.T) {
	cfg := DefaultConfig()
	g := PoolGroup{
		ID:          "p1",
		Healthy:     true,
		Trust:       TrustPrivate,
		MixedTrust:  false,
		SumVRAMGB:   24,
		MeasuredTPS: 8,
		Members:     make([]MemberContribution, 2),
	}
	if ShouldRoutePrivate(g, cfg) {
		t.Fatalf("disabled config must not route private requests")
	}
	cfg.Enabled = true
	if !ShouldRoutePrivate(g, cfg) {
		t.Fatalf("valid private healthy group should be allowed when enabled")
	}
	mixed := g
	mixed.MixedTrust = true
	if ShouldRoutePrivate(mixed, cfg) {
		t.Fatalf("mixed-trust group must never receive private requests")
	}
	apex := TierRule{Name: "apex", MinVRAMGB: 24, MinTPS: 15}
	if QualifiesForTier(g, apex) {
		t.Fatalf("slow pool (8 tok/s < 15 tok/s) must not qualify for apex by VRAM alone")
	}
	g.MeasuredTPS = 18
	if !QualifiesForTier(g, apex) {
		t.Fatalf("fast enough group should qualify for apex")
	}
	g.Healthy = false
	if QualifiesForTier(g, apex) {
		t.Fatalf("unhealthy group must fail closed")
	}
}
