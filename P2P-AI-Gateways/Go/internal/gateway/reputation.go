package gateway

// reputation.go -- reputation, slow start and quarantine of public nodes (rank 9a of the roadmap; design in
// docs/public-network.md section 4, feature page docs/features/node-reputation.md).
//
// Purpose: on a public network strangers' nodes do the work. Trust levels (trust.go) keep sensitive prompts away
// from them, but a public node can still be flaky or answer badly. Reputation orders public nodes by their record:
// a new node starts low and gets little traffic until it builds one (slow start), and a node whose record falls
// below a threshold is quarantined until an admin clears it.
//
//	GATEWAY_REPUTATION=on (off by default)
//	  completed request            good += 1
//	  failure (fault)              bad  += 3
//	  Strike (canary or duplicate  bad  += weight; immediate = quarantine at once (digest mismatch, protocol
//	  mismatch, 9b)                     violation)
//	score = (good + 1) / (good + bad + 5)      prior: a new node scores 0.2
//	good and bad halve every GATEWAY_REPUTATION_HALF_LIFE_DAYS (default 7), so old behaviour counts less
//	score < GATEWAY_REPUTATION_QUARANTINE (default 0.25) with good + bad >= 10 --> quarantined (admin override,
//	  shared through Redis like an admin's own quarantine); POST /v1/admin/nodes/state {state: ready} clears it and
//	  starts the node's record again from the prior
//
// Only public-level nodes are scored: reputation never raises a level, and a trusted or private node (an admin's
// choice) is not ordered or quarantined by it (design 4: "Reputation only orders public nodes").
//
// Inputs / trust boundaries: the events come from the gateway's own view of a request (Release, faultLocked) or
// from the gateway's own checks (Strike); nothing a node sends is read here. The state file
// (GATEWAY_REPUTATION_FILE, optional) is operator-controlled local state.
//
// Security controls:
//   - NIST SI-4, SI-17 (fail-safe): a node with a bad record gets no work until an admin looks at it; a quarantine
//     uses the same admin override as POST /v1/admin/nodes/state, so it reaches every replica (shared_sched.go).
//   - Sybil cost (design 5): a fresh node starts at the prior and with little traffic, so new identities win little;
//     the record is kept by node name, so a node that re-registers under the same name keeps it.
//   - CWE-400 / CWE-770: at most maxRepEntries records; when full, the oldest record that is not quarantined gives way.
//     The state file is read up to maxRepFileBytes.
//   - CWE-636: an unreadable or invalid state file stops start-up rather than starting with empty records and then
//     overwriting the file; it is written atomically and owner-only (writeFileAtomic, CWE-367, CWE-732).
//   - CWE-359: scores are shown only to admins (/v1/status needs the admin key).
//   - CWE-532 / CWE-117: log lines carry the node name (validated at registration), a number and a fixed reason.
//   - CWE-20: a Strike weight outside (0, maxStrikeWeight] is refused; the reason must be a fixed short word.
//
// Limits: each replica keeps its own record (the quarantine is shared, the tallies are not). A contributor's
// combined score across bound nodes is in contributor_accounts.go (contribScore, PRC-B-33).
//
// Dependencies: Go standard library only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"regexp"
	"time"
)

const (
	// repPriorGood and repPriorBad are the record every node starts from: score 1/5 = 0.2 (slow start).
	repPriorGood = 1.0
	repPriorBad  = 4.0
	// repFault is the weight of one failed request; a completed request weighs 1.
	repFault = 3.0
	// repMinEvidence is how much record (good + bad, after decay) a node needs before it can be quarantined, so a
	// new node is not quarantined for its first failure.
	repMinEvidence = 10.0
	// maxRepEntries bounds the records (CWE-770); several times maxAttachedPeers.
	maxRepEntries = 4096
	// maxRepFileBytes bounds the state file read at start (CWE-400).
	maxRepFileBytes = 4 << 20
	// maxStrikeWeight bounds one Strike (CWE-20).
	maxStrikeWeight = 100.0
	// wReputation is the weight of the reputation component in scoreLocked (public nodes, reputation on).
	wReputation = 30.0
)

// repWhyRe is the allow-list for a Strike reason: a short fixed word from the gateway's own code (CWE-117).
var repWhyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// ReputationConfig holds the reputation knobs (GATEWAY_REPUTATION*, config.go).
type ReputationConfig struct {
	On          bool    // GATEWAY_REPUTATION: score, slow-start and quarantine public nodes
	HalfLifeSec float64 // GATEWAY_REPUTATION_HALF_LIFE_DAYS in seconds: good and bad halve this often
	Threshold   float64 // GATEWAY_REPUTATION_QUARANTINE: quarantine below this score (with enough record)
	File        string  // GATEWAY_REPUTATION_FILE: where records are kept across restarts; empty = memory only
}

// repEntry is one node's record. Good and Bad are decayed to At (registry clock).
type repEntry struct {
	Good, Bad float64
	At        float64
	Strikes   int    // strikes from the gateway's checks (canary, duplicate, digest), never decayed
	LastWhy   string // reason of the newest strike or quarantine
	// QuarantinedAt is when reputation quarantined the node (registry clock); 0 = not by reputation.
	QuarantinedAt float64
	dirty         bool
}

// score is the record's score in (0, 1).
func (e *repEntry) score() float64 {
	return (e.Good + repPriorGood) / (e.Good + e.Bad + repPriorGood + repPriorBad)
}

// decay brings Good and Bad to now with the half-life hl.
func (e *repEntry) decay(now, hl float64) {
	if hl > 0 && now > e.At {
		f := math.Exp2(-(now - e.At) / hl)
		e.Good, e.Bad = e.Good*f, e.Bad*f
	}
	e.At = now
}

// repLocked returns name's record, adding one when there is none (evicting the oldest record that is not
// quarantined when full). nil only when every record is a quarantine. Caller holds r.mu.
func (r *Registry) repLocked(name string, now float64) *repEntry {
	if r.rep == nil {
		r.rep = map[string]*repEntry{}
	}
	if e := r.rep[name]; e != nil {
		e.decay(now, r.repCfg.HalfLifeSec)
		return e
	}
	if len(r.rep) >= maxRepEntries {
		old, oldAt := "", math.Inf(1)
		for k, e := range r.rep {
			if e.QuarantinedAt == 0 && e.At < oldAt {
				old, oldAt = k, e.At
			}
		}
		if old == "" {
			return nil
		}
		delete(r.rep, old)
	}
	e := &repEntry{At: now}
	r.rep[name] = e
	return e
}

// repApplies reports whether reputation applies to n: reputation is on and n is public-level.
func (r *Registry) repApplies(n *Node) bool { return r.repCfg.On && n.Trust() == TrustPublic }

// repScoreLocked is n's reputation score: 1 when reputation does not apply, else its record's score (0.2 for a
// node with no record yet). Read only: a node with no record gets none here. Caller holds r.mu.
func (r *Registry) repScoreLocked(n *Node, now float64) float64 {
	if !r.repApplies(n) {
		return 1
	}
	e := r.rep[n.Name]
	if e == nil {
		return repPriorGood / (repPriorGood + repPriorBad)
	}
	c := *e
	c.decay(now, r.repCfg.HalfLifeSec)
	return c.score()
}

// repEventLocked adds good and bad weight to n's record and quarantines n when the record falls below the
// threshold, or at once when immediate is set. why is a fixed reason (repWhyRe). Caller holds r.mu.
func (r *Registry) repEventLocked(n *Node, good, bad float64, why string, immediate bool, now float64) {
	if !r.repApplies(n) {
		return
	}
	e := r.repLocked(n.Name, now)
	if e == nil {
		return
	}
	e.Good += good
	e.Bad += bad
	e.dirty = true
	if why != "" {
		e.LastWhy = why
	}
	if e.QuarantinedAt > 0 || r.admin[n.Name] == StateQuarantined {
		return // already out of service
	}
	low := e.Good+e.Bad >= repMinEvidence && e.score() < r.repCfg.Threshold
	if !immediate && !low {
		return
	}
	reason := "low_score"
	if immediate {
		reason = why
	}
	e.QuarantinedAt, e.LastWhy = now, reason
	r.repQuarantines++
	if r.onStrike != nil {
		r.onStrike(n.Name) // SECURITY: a quarantined node's pending credits are voided (credits.go, design 5)
	}
	// NIST AU-2: an automatic quarantine is a security-relevant event. The name passed registration's checks; the
	// reason is a fixed word.
	log.Printf("gateway: reputation quarantined node %s (score %.2f, reason %s); clear with POST /v1/admin/nodes/state",
		n.Name, e.score(), reason)
	// SECURITY: the same override an admin sets (NIST SI-17). Single replica: applied here under the lock. Shared:
	// written to Redis first (network I/O, so not under the lock), and every replica applies it on its refresh.
	if r.shared == nil {
		r.setAdminLocked(n.Name, StateQuarantined, 0)
		return
	}
	// This replica's own flag (repQuarantinedLocked) holds the node out even if Redis is down (fail safe).
	name := n.Name
	go func() {
		if _, err := r.SetAdminState(name, StateQuarantined); err != nil {
			log.Printf("gateway: reputation quarantine of node %s reached only this replica (%s)", name, sanitizeRedisErr(err))
		}
	}()
}

// repQuarantinedLocked reports whether reputation quarantined n on this replica (kept in the state file). An
// admin's clear lifts it (repClearLocked, called wherever a clear is applied). Caller holds r.mu.
func (r *Registry) repQuarantinedLocked(n *Node) bool {
	if !r.repApplies(n) {
		return false
	}
	e := r.rep[n.Name]
	return e != nil && e.QuarantinedAt > 0
}

// Strike records a failed check of node name's output (a canary or duplicate mismatch, rank 9b) with weight
// (0, maxStrikeWeight], or quarantines it at once when immediate (a model digest mismatch, a protocol violation).
// why is a fixed short reason (repWhyRe). It reports whether a public node with that name was found and reputation
// is on.
//
// SECURITY: refuses weights and reasons outside the allow-lists (CWE-20, CWE-117).
func (r *Registry) Strike(name string, weight float64, why string, immediate bool) bool {
	if !repWhyRe.MatchString(why) || math.IsNaN(weight) || weight <= 0 || weight > maxStrikeWeight {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	for _, n := range r.Nodes {
		if n.Name == name && r.repApplies(n) {
			if e := r.repLocked(name, now); e != nil {
				e.Strikes++
			}
			r.repEventLocked(n, 0, weight, why, immediate, now)
			if r.onStrike != nil {
				r.onStrike(name) // SECURITY: a failed check voids the node's pending credits (credits.go, design 5)
			}
			return true
		}
	}
	return false
}

// repClearLocked starts name's record again from the prior (an admin cleared the node, on this replica or, in
// shared mode, on another one). Caller holds r.mu.
func (r *Registry) repClearLocked(name string) {
	if e := r.rep[name]; e != nil {
		*e = repEntry{At: r.clock(), dirty: true}
	}
}

// repStatusLocked is the reputation part of n's /v1/status entry (admins only), or nil when it does not apply.
// Caller holds r.mu.
func (r *Registry) repStatusLocked(n *Node, now float64) Map {
	if !r.repApplies(n) {
		return nil
	}
	out := Map{"score": round2(r.repScoreLocked(n, now)), "good": 0.0, "bad": 0.0, "strikes": 0, "new": true}
	if e := r.rep[n.Name]; e != nil {
		c := *e
		c.decay(now, r.repCfg.HalfLifeSec)
		out["good"], out["bad"], out["strikes"], out["new"] = round2(c.Good), round2(c.Bad), c.Strikes, c.Good+c.Bad < repMinEvidence
		if c.LastWhy != "" {
			out["last_reason"] = c.LastWhy
		}
		if c.QuarantinedAt > 0 {
			out["quarantined"] = true
		}
	}
	return out
}

// repFileRecord is one record in GATEWAY_REPUTATION_FILE. Good and Bad are decayed to SavedUnix (wall clock),
// because the registry clock is monotonic and does not survive a restart.
type repFileRecord struct {
	Good        float64 `json:"good"`
	Bad         float64 `json:"bad"`
	Strikes     int     `json:"strikes"`
	LastWhy     string  `json:"last_reason,omitempty"`
	Quarantined bool    `json:"quarantined,omitempty"`
}

type repFile struct {
	Version   int                      `json:"version"`
	SavedUnix int64                    `json:"saved_unix"`
	Nodes     map[string]repFileRecord `json:"nodes"`
}

// LoadReputation reads GATEWAY_REPUTATION_FILE (when set). A missing file is an empty record; anything else that
// cannot be read is an error, so start-up stops (CWE-636).
func (r *Registry) LoadReputation() error {
	path := r.repCfg.File
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot open the reputation file: %w", err)
	}
	defer f.Close()
	// SECURITY: size-capped read (CWE-400).
	b, err := io.ReadAll(io.LimitReader(f, maxRepFileBytes+1))
	if err != nil {
		return fmt.Errorf("cannot read the reputation file: %w", err)
	}
	if len(b) > maxRepFileBytes {
		return errors.New("the reputation file is larger than 4 MiB")
	}
	var rf repFile
	if err := json.Unmarshal(b, &rf); err != nil || rf.Version != 1 || len(rf.Nodes) > maxRepEntries {
		return errors.New("the reputation file is not a valid version 1 record of at most 4096 nodes")
	}
	// Decay the saved records by the wall time since they were saved (never by a negative time).
	f2 := 1.0
	if dt := float64(time.Now().Unix() - rf.SavedUnix); dt > 0 && r.repCfg.HalfLifeSec > 0 {
		f2 = math.Exp2(-dt / r.repCfg.HalfLifeSec)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	r.rep = map[string]*repEntry{}
	for name, x := range rf.Nodes {
		// SECURITY: names and numbers are checked as on the live path (CWE-20); a bad record stops start-up.
		ok := nameRe.MatchString(name) && x.Good >= 0 && x.Bad >= 0 && !math.IsInf(x.Good, 0) && !math.IsInf(x.Bad, 0) &&
			x.Strikes >= 0 && (x.LastWhy == "" || repWhyRe.MatchString(x.LastWhy))
		if !ok {
			return errors.New("the reputation file holds an invalid record")
		}
		e := &repEntry{Good: x.Good * f2, Bad: x.Bad * f2, At: now, Strikes: x.Strikes, LastWhy: x.LastWhy}
		if x.Quarantined {
			e.QuarantinedAt = now
		}
		r.rep[name] = e
	}
	return nil
}

// SaveReputation writes the records to GATEWAY_REPUTATION_FILE when any changed since the last save (the
// maintenance loop calls it). Errors are logged, not returned: routing goes on with the records in memory.
func (r *Registry) SaveReputation() {
	if r.repCfg.File == "" {
		return
	}
	r.mu.Lock()
	changed := false
	now := r.clock()
	rf := repFile{Version: 1, SavedUnix: time.Now().Unix(), Nodes: make(map[string]repFileRecord, len(r.rep))}
	for name, e := range r.rep {
		changed = changed || e.dirty
		c := *e
		c.decay(now, r.repCfg.HalfLifeSec)
		rf.Nodes[name] = repFileRecord{Good: c.Good, Bad: c.Bad, Strikes: c.Strikes, LastWhy: c.LastWhy, Quarantined: c.QuarantinedAt > 0}
	}
	if !changed {
		r.mu.Unlock()
		return
	}
	for _, e := range r.rep {
		e.dirty = false
	}
	r.mu.Unlock()
	b, err := json.Marshal(rf)
	if err == nil {
		// SECURITY: atomic, owner-only write (CWE-367, CWE-732).
		err = writeFileAtomic(r.repCfg.File, b)
	}
	if err != nil {
		log.Printf("gateway: cannot save the reputation file: %v", err)
	}
}
