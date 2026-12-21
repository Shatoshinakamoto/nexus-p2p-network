package benchprov

// advert.go — NBS-16 signed capability adverts for the benchmark provider (gateway side: P2P-AI-Gateways/Go/internal/
// gateway/bench_sched.go). Before it claims, a provider with an advert key signs what it can run right now (free disk
// above the floor, RAM, VRAM, modalities, one slot) with its result-signing Ed25519 key (the same key nexus-bench
// sign-result uses, bench-ed25519.pk8) and posts it. The gateway bounds claims by the advert, binds the lease to the
// key, and accepts only result records signed with it.
//
// Format: a domain prefix and one key=value line per field in a fixed order (BenchAdvertCanonical on the gateway);
// testdata/bench-advert-vector.json is the shared vector both sides check.
//
// Security: the private key is held in memory only and never logged or passed to the runner (CWE-522, CWE-532);
// adverts live one hour and are renewed every 10 minutes (short-lived statements, CWE-613); the key id comes from the
// gateway's answer for the caller's own key and is checked by pattern before it is signed (CWE-20).

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	advertDomain = "NEXUS-BENCH-ADVERT-v1\x00"
	advertTTL    = time.Hour
	advertRenew  = 10 * time.Minute
)

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// Advert is the signed capability statement (field names as on the gateway).
type Advert struct {
	KeyID      string   `json:"key_id"`
	NodePub    string   `json:"node_public_key"`
	DiskMB     int64    `json:"disk_mb"`
	RAMMB      int64    `json:"ram_mb"`
	VRAMMB     int64    `json:"vram_mb"`
	Modalities []string `json:"modalities"`
	Slots      int      `json:"slots"`
	IssuedAt   int64    `json:"issued_at"`
	ExpiresAt  int64    `json:"expires_at"`
}

// AdvertCanonical returns the exact bytes an advert signature covers.
func AdvertCanonical(a Advert) []byte {
	return []byte(fmt.Sprintf("%skey_id=%s\nnode_public_key=%s\ndisk_mb=%d\nram_mb=%d\nvram_mb=%d\nmodalities=%s\n"+
		"slots=%d\nissued_at=%d\nexpires_at=%d\n", advertDomain, a.KeyID, a.NodePub, a.DiskMB, a.RAMMB, a.VRAMMB,
		strings.Join(a.Modalities, ","), a.Slots, a.IssuedAt, a.ExpiresAt))
}

// SignAdvert fills in the node key and returns the hex signature.
func SignAdvert(priv ed25519.PrivateKey, a *Advert) string {
	a.NodePub = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	sort.Strings(a.Modalities)
	return hex.EncodeToString(ed25519.Sign(priv, AdvertCanonical(*a)))
}

// advertise posts a fresh advert when none was posted in the last advertRenew, or when the measured caps grew past
// the last one (a claim is bounded by the advert, so a stale small advert would hide work that now fits).
func (c *Config) advertise(ctx context.Context, disk, ram int64, now time.Time) error {
	if c.AdvertKey == nil {
		return nil
	}
	grew := func(now, then int64) bool { return now > then+max(1024, then/10) } // ignore small drifts
	if !c.advertAt.IsZero() && now.Sub(c.advertAt) < advertRenew && !grew(disk, c.advertDisk) && !grew(ram, c.advertRAM) {
		return nil
	}
	if c.keyID == "" {
		code, body, err := c.do(ctx, http.MethodGet, "/v1/bench/adverts", nil)
		if err != nil {
			return err
		}
		var v struct {
			KeyID string `json:"key_id"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &v) != nil || !keyIDRe.MatchString(v.KeyID) {
			return fmt.Errorf("advert key lookup refused (HTTP %d)", code)
		}
		c.keyID = v.KeyID
	}
	a := Advert{KeyID: c.keyID, DiskMB: disk, RAMMB: ram, VRAMMB: c.VRAMMB,
		Modalities: append([]string(nil), c.Modalities...), Slots: 1, IssuedAt: now.Unix(),
		ExpiresAt: now.Add(advertTTL).Unix()}
	sig := SignAdvert(c.AdvertKey, &a)
	code, _, err := c.do(ctx, http.MethodPost, "/v1/bench/adverts", map[string]any{"advert": a, "signature": sig})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("advert refused (HTTP %d)", code)
	}
	c.advertAt, c.advertDisk, c.advertRAM = now, disk, ram
	return nil
}

// checkAdvertKey validates an advert key (Ed25519, full length).
func checkAdvertKey(k ed25519.PrivateKey) error {
	if k != nil && len(k) != ed25519.PrivateKeySize {
		return errors.New("advert key must be an Ed25519 private key")
	}
	return nil
}
