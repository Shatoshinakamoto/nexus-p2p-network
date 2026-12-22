// lease.go -- CSH-16 lease planning for a Go node: which held packages get a new or renewed provider lease, within
// the operator's caps, and the signing of those leases (nexus-share-lease-v1, the same record lease.rs writes).
//
// Security summary: CWE-345/CWE-347 manifests and current leases verified before use; CWE-770 package and day caps
// chosen by the operator; CWE-613 leases are time-boxed (1-30 days) and renewed only near their end; NIST SC-12 the
// signing key never leaves the caller.
//
// Inputs / trust boundaries: manifest and lease texts (UNTRUSTED until sharepkg verifies them); the node's own block
// store (local); the provider's Ed25519 key (secret, supplied by the caller, never stored or logged here).
// Outputs: a Plan (what to sign, keep or skip, and why) and signed lease texts.
//
// Security controls:
//   - Only packages whose whole DAG is held and re-hashes get a lease, so a node never promises bytes it cannot serve
//     (CWE-345). Pointer-only packages carry no bytes and are skipped.
//   - Operator caps (CWE-770): at most MaxPackages leased packages (lowest manifest CID first, so the choice is
//     stable), Days 1-30 (lease.rs MAX_DAYS), walk size capped per package.
//   - A current lease is reused only when it verifies, names this provider, this manifest and root, and does not end
//     within RenewWithin; otherwise a fresh one is signed (CWE-613).
// Dependencies: sharepkg (verification and signing).

package sharestore

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strconv"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// Caps are the operator's limits for leasing.
type Caps struct {
	// MaxPackages is the most packages this node leases at once (1-100000).
	MaxPackages int
	// Days is the length of a new lease (1-30).
	Days int
	// RenewWithin: a lease ending within this many seconds is renewed (0 = two days, the availability rule).
	RenewWithin int64
	// MaxWalkBlocks caps the completeness walk of one package (0 = 1<<24).
	MaxWalkBlocks int
}

// Plan says what to do with each manifest. Keys are manifest CIDs.
type Plan struct {
	Sign       []*sharepkg.Listing // complete, within caps, no usable lease: sign a new one
	Keep       []string            // complete, within caps, current lease still good
	Incomplete map[string]int      // blocks missing
	OverCap    []string            // complete but beyond MaxPackages
	Skipped    map[string]string   // not leasable: reason (bad_manifest, pointer_only, bad_node, too_many_blocks)
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate checks the caps (fail closed, CWE-20).
func (c Caps) Validate() error {
	if c.MaxPackages < 1 || c.MaxPackages > 100000 {
		return errors.New("max packages must be 1-100000")
	}
	if c.Days < 1 || c.Days > sharepkg.MaxLeaseDays {
		return errors.New("days must be 1-30")
	}
	if c.RenewWithin < 0 || c.MaxWalkBlocks < 0 {
		return errors.New("renew window and walk cap must not be negative")
	}
	return nil
}

// PlanLeases decides, for each manifest, whether this provider should sign a lease now.
//
// manifests are manifest texts; current are lease texts this node already holds (any that do not verify, name
// another provider or another root, or end soon are ignored); provider is the 64-hex Ed25519 public key.
func PlanLeases(s *Store, manifests, current [][]byte, provider string, caps Caps, pol sharepkg.Policy, now int64) (*Plan, error) {
	if err := caps.Validate(); err != nil {
		return nil, err
	}
	if !hex64.MatchString(provider) {
		return nil, errors.New("provider must be a 64-hex Ed25519 key")
	}
	renew := caps.RenewWithin
	if renew == 0 {
		renew = 2 * 86400
	}
	walk := caps.MaxWalkBlocks
	if walk == 0 {
		walk = 1 << 24
	}
	p := &Plan{Sign: []*sharepkg.Listing{}, Keep: []string{}, Incomplete: map[string]int{}, OverCap: []string{}, Skipped: map[string]string{}}
	byCID := map[string]*sharepkg.Listing{}
	for i, m := range manifests {
		l, err := sharepkg.VerifyManifest(m, pol)
		if err != nil {
			p.Skipped["#"+strconv.Itoa(i)] = "bad_manifest"
			continue
		}
		byCID[l.CID] = l
	}
	// Current good leases by manifest CID (this provider only).
	good := map[string]bool{}
	for _, raw := range current {
		ls, err := sharepkg.VerifyLease(raw, pol, now)
		if err != nil || ls.Provider != provider || !ls.Active(now) || ls.Until-now <= renew {
			continue
		}
		if l := byCID[ls.ManifestCID]; l != nil && l.RootCID == ls.RootCID {
			good[ls.ManifestCID] = true
		}
	}
	cids := make([]string, 0, len(byCID))
	for c := range byCID {
		cids = append(cids, c)
	}
	sort.Strings(cids)
	held := 0
	for _, c := range cids {
		l := byCID[c]
		if l.PointerOnly {
			p.Skipped[c] = "pointer_only"
			continue
		}
		root, err := ParseCID(l.RootCID)
		if err != nil {
			p.Skipped[c] = "bad_root"
			continue
		}
		miss, err := Missing(s, root, walk)
		if err != nil {
			p.Skipped[c] = err.Error()
			continue
		}
		if len(miss) > 0 {
			p.Incomplete[c] = len(miss)
			continue
		}
		// SECURITY: operator cap on leased packages (CWE-770).
		if held >= caps.MaxPackages {
			p.OverCap = append(p.OverCap, c)
			continue
		}
		held++
		if good[c] {
			p.Keep = append(p.Keep, c)
		} else {
			p.Sign = append(p.Sign, l)
		}
	}
	return p, nil
}

// SignLease signs a nexus-share-lease-v1 record for l starting now and lasting days (1-30). node, when not empty, is
// the provider's swarm node key (64 hex) for peers to dial.
func SignLease(l *sharepkg.Listing, node string, key ed25519.PrivateKey, days int, now int64) ([]byte, error) {
	if days < 1 || days > sharepkg.MaxLeaseDays {
		return nil, errors.New("days must be 1-30")
	}
	rec := map[string]any{"format": sharepkg.LeaseFormat, "manifest_cid": l.CID, "root_cid": l.RootCID,
		"from": now, "until": now + int64(days)*86400}
	if node != "" {
		if !hex64.MatchString(node) {
			return nil, errors.New("node must be 64 hex")
		}
		rec["node"] = node
	}
	return sharepkg.SignRecord(rec, key, now)
}

// ProviderKey returns the 64-hex public key of key.
func ProviderKey(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}
