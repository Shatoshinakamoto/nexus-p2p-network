package gateway

// coord_queues_file.go — CWF-16 (nexus-engine docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md): keeps the coordinator
// queues (coord_queues.go) across gateway restarts. Opt-in: GATEWAY_COORD_QUEUES_FILE=/abs/path (default empty =
// in memory only, as before).
//
// What is kept: every resource (name, capacity, lease, order, fair-order held time per key) and every LIVE ticket
// (waiting or held, with its key id, units, note, join/grant/expiry times). Ended tickets are not kept. Foreman grants
// tied to tickets are not kept either: grants live in memory (foreman.go), so after a restart a node asks again.
// A held lease keeps its wall-clock expiry: if the gateway was down past it, the first request ends it and grants
// the next waiter, exactly as a missed renew would.
//
// Trust boundaries and controls:
//   - The file is written by this gateway only: owner-only temporary file, fsync, rename (writeFileAtomic;
//     CWE-377, CWE-732). It holds key IDS, never key secrets (CWE-312).
//   - Reading is fail closed (CWE-636): a file that is a link or not a regular file, larger than coordMaxFileBytes,
//     not valid JSON, of another format, or with ANY field outside the limits the HTTP routes enforce makes every
//     coordinator route answer 503 and nothing is written over it, so the operator can still inspect it. Each value
//     is re-checked like request input (CWE-20, CWE-502): id patterns, printable bounded names/notes, ranges,
//     states, units within capacity, the same count caps (CWE-770).
//   - Tickets whose key no longer exists are dropped on load, so a deleted key cannot hold or block a turn.
//   - Saves happen after each changing request (deferred in handleCoord); a crash in the instant between the answer
//     and the save can lose that one change (accepted; the client sees the state on its next wait or view).
//
// Dependencies: standard library only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	coordFileFormat   = 1
	coordMaxFileBytes = 4 << 20 // 1024 tickets x ~300 B + 64 resources, with ample headroom
)

// coordFileResource is one resource as saved. HeldS is the fair-order total held time per key id, in seconds.
type coordFileResource struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Order    string           `json:"order"`
	Capacity int              `json:"capacity"`
	Lease    int              `json:"lease_s"`
	Created  int64            `json:"created"`
	HeldS    map[string]int64 `json:"held_s,omitempty"`
	Shared   bool             `json:"shared,omitempty"` // CWF-17: open to trusted federation members
	// SHP-N5 person-first leases (coord_priority.go).
	HumanKeys []string `json:"human_keys,omitempty"`
	Takeover  bool     `json:"takeover,omitempty"`
	Paused    bool     `json:"paused,omitempty"`
}

// coordFileTicket is one live ticket as saved (times in Unix seconds).
type coordFileTicket struct {
	ID       string `json:"id"`
	OwnerKey string `json:"key_id"`
	Resource string `json:"resource"`
	Note     string `json:"note,omitempty"`
	Units    int    `json:"units"`
	State    string `json:"state"`
	Joined   int64  `json:"joined"`
	Granted  int64  `json:"granted,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
	Class    string `json:"class,omitempty"` // SHP-N5: human | agent | automation ("" = agent)
	Preempts int    `json:"preempted,omitempty"`
}

type coordFileDoc struct {
	Format    int                 `json:"format"`
	Resources []coordFileResource `json:"resources"`
	Tickets   []coordFileTicket   `json:"tickets"`
}

// newCoordBook makes this gateway's book and, with GATEWAY_COORD_QUEUES_FILE, loads it. A load problem is kept in
// loadErr (routes answer 503) rather than starting empty.
func (g *Gateway) newCoordBook() *coordBook {
	b := &coordBook{resources: map[string]*coordResource{}, tickets: map[string]*coordTicket{},
		file: g.Cfg.Fabric.CoordQueuesFile}
	if b.file == "" {
		return b
	}
	keyExists := func(id string) bool { return g.Keys != nil && g.Keys.lookup(id) != nil }
	if err := b.loadFile(keyExists, time.Now()); err != nil {
		b.loadErr = err
		b.resources, b.tickets = map[string]*coordResource{}, map[string]*coordTicket{}
		log.Printf("coord: GATEWAY_COORD_QUEUES_FILE not loaded (%v); coordinator routes answer 503 until it is fixed", err)
	}
	return b
}

// loadFile reads b.file into b. A missing file is a fresh start.
func (b *coordBook) loadFile(keyExists func(string) bool, now time.Time) error {
	fi, err := os.Lstat(b.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("cannot read the file")
	}
	if !fi.Mode().IsRegular() { // SECURITY: no links or devices (CWE-59)
		return errors.New("not a regular file")
	}
	f, err := os.Open(b.file)
	if err != nil {
		return errors.New("cannot read the file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, coordMaxFileBytes+1)) // SECURITY: bounded read (CWE-400)
	if err != nil {
		return errors.New("cannot read the file")
	}
	if len(raw) > coordMaxFileBytes {
		return errors.New("file too large")
	}
	var doc coordFileDoc
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields() // SECURITY: strict shape (CWE-20)
	if dec.Decode(&doc) != nil || doc.Format != coordFileFormat {
		return errors.New("not a coordinator queue file of format 1")
	}
	if len(doc.Resources) > coordMaxResources || len(doc.Tickets) > coordMaxTickets {
		return errors.New("too many entries")
	}
	for i, fr := range doc.Resources {
		name, okN := coordText(fr.Name, coordMaxName, true)
		if !coordResourceRe.MatchString(fr.ID) || !okN || name != fr.Name || fr.Capacity < 1 ||
			fr.Capacity > coordMaxCapacity || fr.Lease < coordMinLease || fr.Lease > coordMaxLease ||
			(fr.Order != "fifo" && fr.Order != "fair") || b.resources[fr.ID] != nil || len(fr.HeldS) > coordMaxTickets {
			return fmt.Errorf("resource %d is invalid", i)
		}
		humans := make([]any, 0, len(fr.HumanKeys))
		for _, h := range fr.HumanKeys {
			humans = append(humans, h)
		}
		if _, okH := coordHumanKeys(humans); !okH { // SECURITY: same allow-list as the admin route (CWE-20)
			return fmt.Errorf("resource %d has invalid human_keys", i)
		}
		cr := &coordResource{ID: fr.ID, Name: fr.Name, Order: fr.Order, Capacity: fr.Capacity, Lease: fr.Lease,
			Created: time.Unix(fr.Created, 0), Shared: fr.Shared, held: map[string]time.Duration{},
			HumanKeys: fr.HumanKeys, Takeover: fr.Takeover, Paused: fr.Paused}
		for k, s := range fr.HeldS {
			if k == "" || len(k) > 160 || s < 0 || s > 100*365*86400 {
				return fmt.Errorf("resource %d has an invalid held time", i)
			}
			cr.held[k] = time.Duration(s) * time.Second
		}
		b.resources[fr.ID] = cr
	}
	perKey := map[string]int{}
	sort.SliceStable(doc.Tickets, func(i, j int) bool { return doc.Tickets[i].Joined < doc.Tickets[j].Joined })
	dropped := 0
	for i, ft := range doc.Tickets {
		cr := b.resources[ft.Resource]
		note, okN := coordText(ft.Note, coordMaxNote, false)
		if !coordTicketRe.MatchString(ft.ID) || cr == nil || !okN || note != ft.Note || ft.Units < 1 ||
			ft.Units > cr.Capacity || ft.OwnerKey == "" || len(ft.OwnerKey) > 160 || b.tickets[ft.ID] != nil ||
			(ft.State != "waiting" && ft.State != "held") || (ft.State == "held" && (ft.Granted == 0 || ft.Expires == 0)) ||
			coordClassRank(ft.Class) < 0 || ft.Preempts < 0 || ft.Preempts > 1<<20 {
			return fmt.Errorf("ticket %d is invalid", i)
		}
		// Member tickets ("fm:" owners, CWF-17) are not local keys; they end on their own when the member stops asking.
		if !coordRemoteOwner(ft.OwnerKey) && !keyExists(ft.OwnerKey) {
			dropped++ // SECURITY: a deleted key neither holds nor blocks a turn
			continue
		}
		if perKey[ft.OwnerKey]++; perKey[ft.OwnerKey] > coordMaxPerKey {
			return fmt.Errorf("ticket %d exceeds the per-key cap", i)
		}
		t := &coordTicket{ID: ft.ID, OwnerKey: ft.OwnerKey, Resource: ft.Resource, Note: ft.Note, Units: ft.Units,
			State: ft.State, Joined: time.Unix(ft.Joined, 0), LastSeen: now, changed: make(chan struct{}),
			Class: ft.Class, Preempted: ft.Preempts}
		if ft.State == "held" {
			t.Granted, t.Expires = time.Unix(ft.Granted, 0), time.Unix(ft.Expires, 0)
			cr.holders = append(cr.holders, t)
		} else {
			cr.queue = append(cr.queue, t)
		}
		b.tickets[t.ID] = t
	}
	for _, cr := range b.resources {
		if cr.used() > cr.Capacity {
			return fmt.Errorf("resource %s holds more than its capacity", cr.ID)
		}
	}
	// Expired leases end and free units go to waiters now, as on any request.
	b.mu.Lock()
	b.sweepLocked(now)
	for _, cr := range b.resources {
		b.grantLocked(cr, now)
	}
	b.dirty = dropped > 0
	b.mu.Unlock()
	log.Printf("coord: loaded %d resource(s) and %d ticket(s) from GATEWAY_COORD_QUEUES_FILE (%d of deleted keys dropped)",
		len(b.resources), len(b.tickets), dropped)
	return nil
}

// saveLocked writes the book when it changed. Caller holds b.mu.
func (b *coordBook) saveLocked() error {
	if b.file == "" || b.loadErr != nil || !b.dirty {
		return nil
	}
	doc := coordFileDoc{Format: coordFileFormat, Resources: []coordFileResource{}, Tickets: []coordFileTicket{}}
	for _, cr := range b.resources {
		fr := coordFileResource{ID: cr.ID, Name: cr.Name, Order: cr.Order, Capacity: cr.Capacity, Lease: cr.Lease,
			Created: cr.Created.Unix(), Shared: cr.Shared, HumanKeys: cr.HumanKeys, Takeover: cr.Takeover, Paused: cr.Paused}
		if len(cr.held) > 0 {
			fr.HeldS = map[string]int64{}
			for k, d := range cr.held {
				fr.HeldS[k] = int64(d / time.Second)
			}
		}
		doc.Resources = append(doc.Resources, fr)
	}
	for _, t := range b.tickets {
		if !t.Ended.IsZero() {
			continue
		}
		ft := coordFileTicket{ID: t.ID, OwnerKey: t.OwnerKey, Resource: t.Resource, Note: t.Note, Units: t.Units,
			State: t.State, Joined: t.Joined.Unix(), Class: t.Class, Preempts: t.Preempted}
		if t.State == "held" {
			ft.Granted, ft.Expires = t.Granted.Unix(), t.Expires.Unix()
		}
		doc.Tickets = append(doc.Tickets, ft)
	}
	sort.Slice(doc.Resources, func(i, j int) bool { return doc.Resources[i].ID < doc.Resources[j].ID })
	sort.Slice(doc.Tickets, func(i, j int) bool { return doc.Tickets[i].ID < doc.Tickets[j].ID })
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(b.file, raw); err != nil { // SECURITY: 0600 temp file, fsync, rename (CWE-377, CWE-732)
		return err
	}
	b.dirty = false
	return nil
}

// coordSave persists the book after a request; a failure is logged once and retried on the next change.
func (g *Gateway) coordSave(b *coordBook) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.saveLocked(); err != nil {
		if !b.saveFailing {
			log.Printf("coord: saving GATEWAY_COORD_QUEUES_FILE failed (%v); queues are kept in memory and the save is retried", err)
		}
		b.saveFailing = true
		return
	}
	if b.saveFailing && !b.dirty {
		log.Printf("coord: saving GATEWAY_COORD_QUEUES_FILE recovered")
		b.saveFailing = false
	}
}
