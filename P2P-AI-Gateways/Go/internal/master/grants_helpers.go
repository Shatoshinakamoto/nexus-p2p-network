package master

// grants_helpers.go -- pure master-grant public-key parsing and origin classification helpers
// (moved from package gateway master.go and master_grants.go by ADR-051 R-3, PRC-F-28d,
// 2026-12-25; no behaviour change).
//
// Dependencies: standard library only.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// Hex64Re matches a lowercase 64-hex string (SHA-256 digest or Ed25519 public key).
var Hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseGrantKeys parses a comma-separated GATEWAY_MASTER_GRANT_KEYS string into one or two
// distinct Ed25519 public keys.
func ParseGrantKeys(raw string) ([]ed25519.PublicKey, error) {
	out := []ed25519.PublicKey{}
	for _, k := range strings.Split(raw, ",") {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		b, err := hex.DecodeString(k)
		if !Hex64Re.MatchString(k) || err != nil {
			return nil, errors.New("GATEWAY_MASTER_GRANT_KEYS must be one or two 64-hex Ed25519 public keys")
		}
		out = append(out, ed25519.PublicKey(b))
	}
	if len(out) == 0 || len(out) > 2 || (len(out) == 2 && bytes.Equal(out[0], out[1])) {
		return nil, errors.New("GATEWAY_MASTER_GRANT_KEYS must be one or two different 64-hex Ed25519 public keys")
	}
	return out, nil
}

// StrangerOrigin reports whether work of origin came from outside this gateway's own operator
// (the public network or the master).
func StrangerOrigin(origin, publicOrigin, masterOrigin string) bool {
	return origin == publicOrigin || origin == masterOrigin
}
