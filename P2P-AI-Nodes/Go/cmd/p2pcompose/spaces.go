//go:build linux

package main

// spaces.go -- the P2P_COMPOSE_SPACES* settings of the broker (main.go lists them; docs/commands/p2pcompose.md).
//
// Inputs / trust boundary: the environment, written by the provider.
//
// SECURITY: spaces are off unless the provider names a number (NIST CM-7); every value outside its range stops the
// start instead of being lowered or ignored (fail closed, NIST CM-6, CWE-20).
//
// Dependencies: Go standard library only.

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/composebroker"
)

var (
	containerNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,127}$`)
	// localImageRe is an image on this engine: an ID, or a name with an optional tag.
	localImageRe = regexp.MustCompile(`^(sha256:[0-9a-f]{64}|[a-z0-9][a-z0-9._/-]{0,127}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?)$`)
	// dataPairRe is NAME=VOLUME. SECURITY: a volume's name never starts with "/" or ".", so a folder of the host cannot
	// be named here by mistake (CWE-552).
	dataPairRe = regexp.MustCompile(`^([a-z][a-z0-9-]{0,30})=([A-Za-z0-9][A-Za-z0-9_.-]{0,127})$`)
)

// spaceConfig reads every space setting.
func spaceConfig() (composebroker.SpaceConfig, error) {
	n, err := envInt("P2P_COMPOSE_SPACES", 0, 0, 32)
	if err != nil {
		return composebroker.SpaceConfig{}, err
	}
	c := composebroker.DefaultSpaceConfig(int(n))
	for _, s := range []struct {
		name        string
		def, lo, hi int64
		set         func(int64)
	}{
		{"P2P_COMPOSE_SPACES_MEMORY_MB", c.Memory >> 20, 256, 1 << 20, func(v int64) { c.Memory = v << 20 }},
		{"P2P_COMPOSE_SPACES_CPUS", int64(c.CPUs), 1, 256, func(v int64) { c.CPUs = float64(v) }},
		{"P2P_COMPOSE_SPACES_DISK_MB", c.Disk >> 20, 256, 10 << 20, func(v int64) { c.Disk = v << 20 }},
		{"P2P_COMPOSE_SPACES_MAX_TTL_S", int64(c.MaxTTL / time.Second), 300, 30 * 86400, func(v int64) { c.MaxTTL = time.Duration(v) * time.Second }},
		{"P2P_COMPOSE_SPACES_MAX_IDLE_S", int64(c.MaxIdle / time.Second), 60, 86400, func(v int64) { c.MaxIdle = time.Duration(v) * time.Second }},
		{"P2P_COMPOSE_SPACES_SNAPSHOTS", int64(c.MaxSnapshots), 0, 64, func(v int64) { c.MaxSnapshots = int(v) }},
		{"P2P_COMPOSE_SPACES_SNAPSHOT_DAYS", int64(c.SnapshotTTL / (24 * time.Hour)), 1, 90, func(v int64) { c.SnapshotTTL = time.Duration(v) * 24 * time.Hour }},
	} {
		v, err := envInt(s.name, s.def, s.lo, s.hi)
		if err != nil {
			return c, err
		}
		s.set(v)
	}
	switch v := os.Getenv("P2P_COMPOSE_SPACES_ISOLATION"); v {
	case "":
	case "container", "gvisor", "vm":
		c.Isolation = v
	default:
		return c, errors.New("P2P_COMPOSE_SPACES_ISOLATION must be container, gvisor or vm")
	}
	for name, dst := range map[string]*string{"P2P_COMPOSE_SPACES_VM_IMAGE": &c.VMImage, "P2P_COMPOSE_SPACES_RELAY_IMAGE": &c.RelayImage} {
		v := strings.TrimSpace(os.Getenv(name))
		if v != "" && !localImageRe.MatchString(v) {
			return c, errors.New(name + " must be a local image name or sha256:<64 hex>")
		}
		*dst = v
	}
	if v := strings.TrimSpace(os.Getenv("P2P_COMPOSE_SPACES_PACKAGES")); v != "" {
		// SECURITY: a plain container name; the broker also checks its label before it connects it (CWE-20).
		if !containerNameRe.MatchString(v) || strings.HasPrefix(v, "p2psp-") {
			return c, errors.New("P2P_COMPOSE_SPACES_PACKAGES must be the name of the package proxy's container")
		}
		c.Packages = v
	}
	if v := strings.TrimSpace(os.Getenv("P2P_COMPOSE_SPACES_DATA")); v != "" {
		for _, p := range strings.Split(v, ",") {
			m := dataPairRe.FindStringSubmatch(strings.TrimSpace(p))
			if m == nil || c.Data[m[1]] != "" || len(c.Data) >= 8 {
				return c, errors.New("P2P_COMPOSE_SPACES_DATA must be at most 8 NAME=VOLUME pairs (volume names, not folders)")
			}
			c.Data[m[1]] = m[2]
		}
	}
	return c, nil
}
