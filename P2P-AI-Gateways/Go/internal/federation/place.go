package federation

// place.go -- pure weighted-rendezvous project placement for the Federation Hub (platform roadmap
// slice 7f, moved from package gateway federation_hub_place.go by ADR-051 R-3, PRC-F-28d,
// 2026-12-26; no behaviour change).
//
// Security controls:
//   - CWE-20: HubProjectRe requires exactly 32 lowercase hex characters.
//   - NIST SC-5: placement reorders eligible members and never drops candidates.
//   - CWE-400 / CWE-770: bounds active projects, view work, and placement fan-out.
//
// Dependencies: standard library only.

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"regexp"
	"sort"
	"time"
)

const (
	// PlaceTag is the domain-separation tag of the placement hash (federation-design.md 9.4).
	PlaceTag = "p2p-place-v1"
	// PlaceMinRel is the reliability floor of an eligible member.
	PlaceMinRel = 0.2
	// PlaceKMin and PlaceKMax bound the members placed for one project.
	PlaceKMin, PlaceKMax = 2, 8
	// HubMaxProjects bounds the active-project set (CWE-770).
	HubMaxProjects = 100000
	// HubProjectTTL is how long a project counts as active after its last request.
	HubProjectTTL = 30 * 24 * time.Hour
	// PlaceViewBudget caps the score evaluations of one placement view (CWE-400).
	PlaceViewBudget = 2000000
	// PlaceViewCacheWork is the work above which a view is cached for PlaceViewCacheFor.
	PlaceViewCacheWork = 50000
	PlaceViewCacheFor  = 30 * time.Second
)

// HubProjectRe is a project pseudonym as the site makes it: 32 lowercase hex characters.
var HubProjectRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// PlaceMember is one member as placement sees it.
type PlaceMember struct {
	ID       string
	Slots    int     // reported max_concurrent, 0-64
	Rel      float64 // measured reliability, 0-1
	Online   bool
	Approved bool
	Cluster  string
	Gateways int // leaf gateways behind the member
}

// PlaceScored is an eligible member with its power and score for one project.
type PlaceScored struct {
	m     PlaceMember
	power float64
	score float64
}

// Member returns the scored member record.
func (s PlaceScored) Member() PlaceMember { return s.m }

// Power returns the effective placement weight (Slots * Rel).
func (s PlaceScored) Power() float64 { return s.power }

// Score returns the weighted rendezvous score (-ln(u) / power).
func (s PlaceScored) Score() float64 { return s.score }

// PlaceU is the member's uniform draw for a project: (first 8 bytes of SHA-256(tag 0 project 0
// member), big-endian, + 0.5) / 2^64, always strictly between 0 and 1.
func PlaceU(project, member string) float64 {
	h := sha256.New()
	h.Write([]byte(PlaceTag))
	h.Write([]byte{0})
	h.Write([]byte(project))
	h.Write([]byte{0})
	h.Write([]byte(member))
	v := binary.BigEndian.Uint64(h.Sum(nil)[:8])
	return (float64(v) + 0.5) / math.Exp2(64)
}

// PlaceEligible returns the members placement may use: online, approved, reliability at least
// PlaceMinRel, at least one slot and, when pin is set, in that cluster.
func PlaceEligible(members []PlaceMember, pin string) []PlaceMember {
	out := make([]PlaceMember, 0, len(members))
	for _, m := range members {
		if m.Online && m.Approved && m.Rel >= PlaceMinRel && m.Slots >= 1 && (pin == "" || m.Cluster == pin) {
			out = append(out, m)
		}
	}
	return out
}

// PlaceOrder orders eligible members for a project by score = -ln(u) / power, smallest first,
// ties by member id (weighted rendezvous hashing).
func PlaceOrder(project string, eligible []PlaceMember) []PlaceScored {
	out := make([]PlaceScored, 0, len(eligible))
	for _, m := range eligible {
		p := float64(m.Slots) * m.Rel
		out = append(out, PlaceScored{m: m, power: p, score: -math.Log(PlaceU(project, m.ID)) / p})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score < out[j].score
		}
		return out[i].m.ID < out[j].m.ID
	})
	return out
}

// PlaceTake takes members from an ordered list until there are at least k_min and their power
// reaches share, or there are k_max.
func PlaceTake(order []PlaceScored, share float64) []PlaceScored {
	kmin, kmax := min(PlaceKMin, len(order)), min(PlaceKMax, len(order))
	got, power := 0, 0.0
	for got < kmax && (got < kmin || power < share) {
		power += order[got].power
		got++
	}
	return order[:got]
}

// Place returns the ids of a project's placed members in preference order, or nil if none qualify.
func Place(project, pin string, members []PlaceMember, n int) []string {
	e := PlaceEligible(members, pin)
	if len(e) == 0 {
		return nil
	}
	total := 0.0
	for _, m := range e {
		total += float64(m.Slots) * m.Rel
	}
	taken := PlaceTake(PlaceOrder(project, e), total/float64(max(1, n)))
	out := make([]string, len(taken))
	for i, s := range taken {
		out[i] = s.m.ID
	}
	return out
}
