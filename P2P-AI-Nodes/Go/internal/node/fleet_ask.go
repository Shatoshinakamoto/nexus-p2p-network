package node

// fleet_ask.go -- the asking half of "where should this run?" (SHP-N6, docs/features/fleet-dispatch.md): a device of the
// fleet signs a question with its identity key and reads the gateway's ranking of the person's machines.
//
// Purpose: `p2pnode --fleet-op dispatch` prints the ranking, and `p2pnode --ci-op run --ci-to best` takes the first machine
// from it that fits. The question is fleet.Ask, the same file the gateway checks it with.
//
// Inputs / trust boundaries: what the person asks for (allow-listed before it is signed); the gateway's answer, which is
// untrusted: it can only name devices that this machine's own verified fleet log holds, in words from fixed lists.
// Outputs: one signed ask per call; a checked DispatchAnswer.
//
// Security controls: CWE-345 / CWE-347 (own signature domain, a random nonce per ask), CWE-319 / CWE-295 (FleetCarrier:
// verified https or loopback), CWE-20 / CWE-150 / CWE-117 (every field of the answer is checked, no text of the gateway
// reaches the terminal), CWE-770 (size cap, at most one row per member), CWE-863 (a machine that is not in the own log is
// never offered to the person), NIST AC-4, SC-8, SI-10.
//
// Dependencies: Go standard library, internal/fleet and this package's fleet carrier (fleet_sign.go).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

const (
	fleetDispatchRoute = "/v1/fleet/dispatch"
	maxDispatchAnswer  = 1 << 20 // bytes; a full fleet's answer is far below
)

// DispatchWanted is what the job needs. Empty fields mean "any".
type DispatchWanted struct {
	Model     string
	Label     string
	MinVRAMGB int
}

// DispatchRow is one machine that can take a job, as the gateway ranked it.
type DispatchRow struct {
	Rank      int      `json:"rank"`
	DeviceID  string   `json:"device_id"`
	Device    string   `json:"device"` // its key, from this machine's own fleet log
	Label     string   `json:"label"`  // from this machine's own fleet log
	Node      string   `json:"node"`
	FreeSlots *int     `json:"free_slots"` // nil: the machine reported no limit
	Inflight  int      `json:"inflight"`
	VRAMGB    float64  `json:"vram_gb"`
	RAMGB     float64  `json:"ram_gb"`
	CPUCores  int      `json:"cpu_cores"`
	HasModel  bool     `json:"has_model"`
	DecodeTPS float64  `json:"decode_tps"`
	FitSource string   `json:"fit_source"`
	Path      string   `json:"path"`
	Why       []string `json:"why"`
}

// DispatchOut is one machine that cannot take the job now.
type DispatchOut struct {
	DeviceID string `json:"device_id"`
	Label    string `json:"label"`
	Reason   string `json:"reason"`
}

// DispatchAnswer is the checked answer.
type DispatchAnswer struct {
	FleetID     string        `json:"fleet_id"`
	Ranked      []DispatchRow `json:"ranked"`
	Unavailable []DispatchOut `json:"unavailable"`
}

// Words and names the answer may hold. A newer gateway's new word becomes "other", which says so without repeating it.
var (
	dispatchWord     = regexp.MustCompile(`^[a-z_]{1,40}$`)
	dispatchNodeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$`)
)

func dispatchClean(s string, re *regexp.Regexp, other string) string {
	if s == "" || re.MatchString(s) {
		return s
	}
	return other
}

// Dispatch signs one question with id and returns the gateway's ranking of the machines in l, this machine's own verified
// fleet log.
//
// Errors: this device is not a live member of l, a field outside its rules, the gateway's refusal (*ContributorError), or
// an answer that does not fit l.
// Security: the answer is believed only as far as l goes: a device that l does not hold as a live member makes the whole
// answer invalid (CWE-345), and key and label come from l, never from the gateway.
func (c *FleetCarrier) Dispatch(ctx context.Context, id *Identity, l *fleet.Log, w DispatchWanted, now time.Time) (*DispatchAnswer, error) {
	st := l.State()
	me := hex.EncodeToString(id.Pub)
	byID := make(map[string]fleet.Member, len(st.Members))
	live := false
	for _, m := range st.Members {
		byID[m.ID] = m
		live = live || m.Device == me
	}
	if !live || st.Locked {
		return nil, errors.New("this device is not a live member of the fleet in its own fleet log")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.New("the random source failed") // SECURITY: fail closed (CWE-338)
	}
	ask := fleet.SignAsk(fleet.Ask{V: fleet.Version, What: fleet.AskDispatch, Fleet: st.FleetID, Model: w.Model, Label: w.Label,
		MinVRAMGB: w.MinVRAMGB, IssuedAt: now.Unix(), Nonce: hex.EncodeToString(nonce)}, id.Priv)
	if err := ask.Check(now); err != nil { // the check the gateway makes, before anything is sent
		return nil, err
	}
	b, err := c.callRoute(ctx, "POST", fleetDispatchRoute, map[string]any{"ask": ask})
	if err != nil {
		return nil, err
	}
	bad := errors.New("the gateway's answer is not a ranking of this fleet")
	var a DispatchAnswer
	if len(b) > maxDispatchAnswer || json.Unmarshal(b, &a) != nil || a.FleetID != st.FleetID || len(a.Ranked)+len(a.Unavailable) > len(st.Members) {
		return nil, bad
	}
	seen := map[string]bool{}
	mine := func(id string) (fleet.Member, bool) {
		m, ok := byID[id]
		ok = ok && !seen[id] && (w.Label == "" || m.Label == w.Label)
		seen[id] = true
		return m, ok
	}
	amount := func(f float64) bool { return !math.IsNaN(f) && f >= 0 && f < 1e9 }
	for i := range a.Ranked {
		r := &a.Ranked[i]
		m, ok := mine(r.DeviceID)
		if !ok || r.Rank != i+1 || r.Inflight < 0 || (r.FreeSlots != nil && *r.FreeSlots < 0) || r.CPUCores < 0 ||
			!amount(r.VRAMGB) || !amount(r.RAMGB) || !amount(r.DecodeTPS) || len(r.Why) > 16 {
			return nil, bad
		}
		r.Device, r.Label = m.Device, m.Label
		r.Node = dispatchClean(r.Node, dispatchNodeName, "(a name with other characters)")
		r.FitSource, r.Path = dispatchClean(r.FitSource, dispatchWord, "other"), dispatchClean(r.Path, dispatchWord, "other")
		for j := range r.Why {
			r.Why[j] = dispatchClean(r.Why[j], dispatchWord, "other")
		}
	}
	for i := range a.Unavailable {
		o := &a.Unavailable[i]
		m, ok := mine(o.DeviceID)
		if !ok {
			return nil, bad
		}
		o.Label, o.Reason = m.Label, dispatchClean(o.Reason, dispatchWord, "other")
	}
	if a.Ranked == nil {
		a.Ranked = []DispatchRow{}
	}
	if a.Unavailable == nil {
		a.Unavailable = []DispatchOut{}
	}
	return &a, nil
}
