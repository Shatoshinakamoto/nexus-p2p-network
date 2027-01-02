package pooltier

// config.go — Opt-in configuration parser and validator for pooled small-device
// tiers (`NSR-20..26`, docs/features/network-selection-and-9router-plan.md §5).
//
// Security controls:
//   - Deny by default (NIST CM-7): GATEWAY_POOLED_TIERS defaults to false; only
//     "1", "true", "yes", "on" enable it, and unrecognized values fail closed.
//   - Lowest-member trust (`NSR-26`, NIST AC-4, CWE-863): mixed-trust routing is
//     never permitted for private requests.
//   - Resource bounds (CWE-400): pool member counts, speed gates, and minimum
//     VRAM thresholds are strictly bounded.
//
// Dependencies: Go standard library only.

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// DefaultMinTokS is the default speed gate so slow pools never claim apex (`NSR-21`).
	DefaultMinTokS = 10.0
	// DefaultMaxMembers caps peers combined into one pool group (<= MaxPoolMembers).
	DefaultMaxMembers = 4
	// DefaultMinVRAMGB is the default summed VRAM required for a pooled tier.
	DefaultMinVRAMGB = 16.0

	maxAllowedTokS   = 10000.0
	maxAllowedVRAMGB = 4096.0
)

// Config holds operator-supplied pool-tier settings (off by default until NSR-27).
type Config struct {
	Enabled                bool
	MinTokS                float64
	MaxMembers             int
	MinVRAMGB              float64
	AllowMixedTrustPrivate bool
}

// ErrInvalidConfig indicates an unsafe or malformed GATEWAY_POOL* setting.
var ErrInvalidConfig = errors.New("invalid pooltier configuration")

// DefaultConfig returns the safe default-off pooltier configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:                false,
		MinTokS:                DefaultMinTokS,
		MaxMembers:             DefaultMaxMembers,
		MinVRAMGB:              DefaultMinVRAMGB,
		AllowMixedTrustPrivate: false,
	}
}

func parseOptInBool(name, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	default:
		return false, fmt.Errorf("%w: %s must be a boolean (on/off/true/false/1/0)", ErrInvalidConfig, name)
	}
}

func parseBoundedFloat(name, raw string, def, minVal, maxVal float64) (float64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return def, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < minVal || v > maxVal {
		return 0, fmt.Errorf("%w: %s must be finite in [%g, %g]", ErrInvalidConfig, name, minVal, maxVal)
	}
	return v, nil
}

// ParseConfig parses GATEWAY_POOLED_TIERS and related knobs from getenv.
// Empty values select safe defaults (feature off). Any invalid value fails closed.
func ParseConfig(getenv func(string) string) (Config, error) {
	cfg := DefaultConfig()
	if getenv == nil {
		return cfg, nil
	}
	enabled, err := parseOptInBool("GATEWAY_POOLED_TIERS", getenv("GATEWAY_POOLED_TIERS"))
	if err != nil {
		return Config{}, err
	}
	cfg.Enabled = enabled

	minTokS, err := parseBoundedFloat("GATEWAY_POOL_MIN_TOK_S", getenv("GATEWAY_POOL_MIN_TOK_S"), DefaultMinTokS, 0.1, maxAllowedTokS)
	if err != nil {
		return Config{}, err
	}
	cfg.MinTokS = minTokS

	minVRAM, err := parseBoundedFloat("GATEWAY_POOL_MIN_VRAM_GB", getenv("GATEWAY_POOL_MIN_VRAM_GB"), DefaultMinVRAMGB, 1.0, maxAllowedVRAMGB)
	if err != nil {
		return Config{}, err
	}
	cfg.MinVRAMGB = minVRAM

	if rawMax := strings.TrimSpace(getenv("GATEWAY_POOL_MAX_MEMBERS")); rawMax != "" {
		n, err := strconv.Atoi(rawMax)
		if err != nil || n < 2 || n > MaxPoolMembers {
			return Config{}, fmt.Errorf("%w: GATEWAY_POOL_MAX_MEMBERS must be an integer in [2, %d]", ErrInvalidConfig, MaxPoolMembers)
		}
		cfg.MaxMembers = n
	}

	mixed, err := parseOptInBool("GATEWAY_POOL_ALLOW_MIXED_TRUST", getenv("GATEWAY_POOL_ALLOW_MIXED_TRUST"))
	if err != nil {
		return Config{}, err
	}
	cfg.AllowMixedTrustPrivate = mixed

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces all safety invariants on Config.
func (c Config) Validate() error {
	// SECURITY: private requests must never route to mixed-trust groups (NSR-26, CWE-863).
	if c.AllowMixedTrustPrivate {
		return fmt.Errorf("%w: mixed-trust routing for private requests is forbidden", ErrInvalidConfig)
	}
	if math.IsNaN(c.MinTokS) || math.IsInf(c.MinTokS, 0) || c.MinTokS < 0.1 || c.MinTokS > maxAllowedTokS {
		return fmt.Errorf("%w: MinTokS out of range", ErrInvalidConfig)
	}
	if math.IsNaN(c.MinVRAMGB) || math.IsInf(c.MinVRAMGB, 0) || c.MinVRAMGB < 1.0 || c.MinVRAMGB > maxAllowedVRAMGB {
		return fmt.Errorf("%w: MinVRAMGB out of range", ErrInvalidConfig)
	}
	if c.MaxMembers < 2 || c.MaxMembers > MaxPoolMembers {
		return fmt.Errorf("%w: MaxMembers must be in [2, %d]", ErrInvalidConfig, MaxPoolMembers)
	}
	return nil
}

// ShouldRoutePrivate returns true only when pooling is enabled, the group is
// healthy, every member is TrustPrivate, MixedTrust is false, and Config is valid.
func ShouldRoutePrivate(g PoolGroup, c Config) bool {
	if !c.Enabled || c.Validate() != nil {
		return false
	}
	return g.Healthy && !g.MixedTrust && g.Trust == TrustPrivate && len(g.Members) <= c.MaxMembers
}

// QualifiesForTier reports whether a healthy group meets both the VRAM and
// speed gate of rule (`NSR-21`).
func QualifiesForTier(g PoolGroup, rule TierRule) bool {
	if !g.Healthy || rule.Name == "" {
		return false
	}
	if math.IsNaN(g.SumVRAMGB) || math.IsInf(g.SumVRAMGB, 0) || g.SumVRAMGB < rule.MinVRAMGB {
		return false
	}
	if math.IsNaN(g.MeasuredTPS) || math.IsInf(g.MeasuredTPS, 0) || g.MeasuredTPS < rule.MinTPS {
		return false
	}
	return true
}
