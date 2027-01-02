// =============================================================================
// File: P2P-AI-Gateways/Go/internal/opcap/caps.go
// Purpose: Per-operator and per-IP gateway/orchestrator admission caps with
//          explicit on/off switch (NR-17 / CCR-2).
// Security:
//   - CWE-400: enforces MaxPerOperator (default 3), MaxOrchPerOperator (1),
//     and MaxPerIP limits when RateLimitsEnabled is true.
// =============================================================================

package opcap

import (
	"errors"
	"strings"
)

const (
	// DefaultMaxPerOperator matches NR-17 (DIRECTORY_MAX_PER_OPERATOR=3).
	DefaultMaxPerOperator = 3
	// DefaultMaxOrchPerOperator matches NR-17 (DIRECTORY_MAX_ORCH_PER_OPERATOR=1).
	DefaultMaxOrchPerOperator = 1
	// DefaultMaxPerIP bounds entries registered from one source address.
	DefaultMaxPerIP = 4
)

var (
	// ErrInvalidIdentity is returned for blank operator or IP strings.
	ErrInvalidIdentity = errors.New("opcap: operator and IP required")
	// ErrCapExceeded is returned when an operator or IP reaches its ceiling.
	ErrCapExceeded = errors.New("opcap: admission cap exceeded")
)

// Config governs operator and per-IP directory limits.
type Config struct {
	MaxPerOperator     int
	MaxOrchPerOperator int
	MaxPerIP           int
	RateLimitsEnabled  bool
}

// DefaultConfig returns NR-17 defaults with limits enabled.
func DefaultConfig() Config {
	return Config{
		MaxPerOperator:     DefaultMaxPerOperator,
		MaxOrchPerOperator: DefaultMaxOrchPerOperator,
		MaxPerIP:           DefaultMaxPerIP,
		RateLimitsEnabled:  true,
	}
}

// Usage tracks current counts for an admitting operator and source IP.
type Usage struct {
	OperatorTotal int
	OperatorOrch  int
	IPTotal       int
}

// Check evaluates whether one more gateway (or Dev-Orchestrator) registration is allowed.
func Check(cfg Config, operator, ip string, isOrchestrator bool, cur Usage) error {
	if strings.TrimSpace(operator) == "" || strings.TrimSpace(ip) == "" {
		return ErrInvalidIdentity
	}
	if !cfg.RateLimitsEnabled {
		return nil
	}
	if cur.OperatorTotal >= cfg.MaxPerOperator {
		return ErrCapExceeded
	}
	if isOrchestrator && cur.OperatorOrch >= cfg.MaxOrchPerOperator {
		return ErrCapExceeded
	}
	if cur.IPTotal >= cfg.MaxPerIP {
		return ErrCapExceeded
	}
	return nil
}
