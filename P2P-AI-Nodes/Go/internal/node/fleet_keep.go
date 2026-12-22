package node

// fleet_keep.go -- this node keeps its owner's fleet log and syncs it with a carrier (SHP-N1 "every machine keeps the
// log", docs/features/fleet-membership-log.md sections 2.3 and 2.4; docs/commands/p2pnode-fleet.md).
//
// Purpose: FleetSync is one round between this device's own copy (fleet.Keeper, a file) and one carrier: the
// gateway (GET/POST /v1/fleet/log), or another of the person's machines that serves the same two calls on loopback
// (fleet_peer.go). A device that was offline catches up; the carrier gets what only this device had.
//
// One round, in this order (rule 4 of internal/fleet: removals travel first):
//
//  1. fetch the carrier's removals with the ops they stand on (?removes=1), verify, store;
//  2. fetch the carrier's whole log, verify, store (all or nothing, removals excepted: fleet.Keeper.Take);
//  3. send the carrier this device's removals (with the ops they stand on) that it lacks;
//  4. send the rest it lacks.
//
// Inputs / trust boundaries: the carrier is untrusted. Its bytes are bounded, decoded strictly and verified op by op
// by the same rules file the gateway runs; its head, state and fleet id claims are never read. What it can do is
// withhold ops (a delay): the report then says how many ops it lacked. What it cannot do is make this device store
// an op nobody signed, drop an op this device holds, or change which fleet the file holds.
// Outputs: the keeper file; audit lines of fixed words, a fleet id prefix, device ids and counts (NIST AU-2, AU-3;
// never the carrier's text, labels or keys, CWE-117, CWE-532).
//
// Security controls: CWE-345 / CWE-347 (verify before store), CWE-294 (no rollback: add-only), CWE-636 (a refused
// carrier answer stores nothing but verified removals, and gets nothing but removals), CWE-400 (bounded answers and
// batches), NIST AC-2(3) (a removal is applied before anything else is looked at).
//
// Dependencies: Go standard library and internal/fleet.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// Fixed audit words of FleetSync (the whole vocabulary; a refusal adds one fleet.Refused* word).
const (
	FleetAuditRefused = "carrier_refused" // the carrier's answer was refused: word=<fleet.Refused*>
	FleetAuditRemoved = "device_removed"  // a removal was stored: device=<device id>
	FleetAuditBehind  = "carrier_behind"  // the carrier lacked ops this device holds: ops=<n> (a delay, not a forgery)
	FleetAuditSynced  = "synced"          // the round ended: pulled=<n> pushed=<n>
	FleetAuditPush    = "push_rejected"   // the carrier rejected ops this device verified: ops=<n>
)

// FleetLogCarrier is what FleetSync needs from a carrier.
type FleetLogCarrier interface {
	// FetchOps returns the carrier's ops, NOT verified. removalsOnly asks for the removals and the ops they stand on.
	// A *FleetAnswerError says the answer was refused before any op was read.
	FetchOps(ctx context.Context, removalsOnly bool) ([]fleet.Op, error)
	Push(ctx context.Context, ops []fleet.Op) (FleetPushResult, error)
}

// FleetAnswerError is a carrier answer refused for its form; Word is fleet.RefusedOversized or fleet.RefusedMalformed.
type FleetAnswerError struct{ Word string }

func (e *FleetAnswerError) Error() string { return "the carrier's answer was refused: " + e.Word }

// FetchOps implements FleetLogCarrier for a gateway (or a peer that speaks the same route).
//
// Security: bounded read (call), strict decoding (fleet.DecodeOps); nothing is trusted yet.
func (c *FleetCarrier) FetchOps(ctx context.Context, removalsOnly bool) ([]fleet.Op, error) {
	route := fleetRoute
	if removalsOnly {
		route += "?" + url.Values{"removes": {"1"}}.Encode()
	}
	b, err := c.callRoute(ctx, "GET", route, nil)
	if err != nil {
		return nil, err
	}
	ops, word := fleet.DecodeOps(b)
	if word != "" {
		return nil, &FleetAnswerError{Word: word}
	}
	return ops, nil
}

// FleetSyncReport is the result of one round.
type FleetSyncReport struct {
	FleetID      string      // this device's fleet after the round ("" when it holds none)
	Pulled       int         // ops stored from the carrier
	Pushed       int         // ops the carrier accepted from this device
	PushRejected int         // ops the carrier rejected
	Behind       int         // ops this device held that the carrier's answer lacked
	Skipped      int         // carrier ops left out because this log is at a bound
	Removed      []string    // device ids removed by ops stored in this round
	Refused      string      // "" or the fleet.Refused* word for the carrier's answer
	State        fleet.State // the fleet as this device now sees it
}

// fleetShortID is a fleet id prefix for audit lines (an id, never a secret).
func fleetShortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	if id == "" {
		return "none"
	}
	return id
}

// FleetSync runs one round between k and c (see the file header). audit, when not nil, gets one line per event,
// built here from fixed words, ids and counts only.
//
// Errors: the file, its lock, or a carrier that did not answer. A refused answer is not an error: the report's
// Refused word says why, verified removals of that answer are kept, and only removals are sent to that carrier.
func FleetSync(ctx context.Context, k *fleet.Keeper, c FleetLogCarrier, now time.Time, audit func(string)) (FleetSyncReport, error) {
	var rep FleetSyncReport
	say := func(l *fleet.Log, format string, a ...any) {
		if audit != nil {
			audit("fleet audit: fleet=" + fleetShortID(l.ID()) + " " + fmt.Sprintf(format, a...))
		}
	}
	there := map[string]bool{} // hashes the carrier showed (unverified: only used to decide what to send)
	var l *fleet.Log
	pull := func(removalsOnly bool) error {
		ops, err := c.FetchOps(ctx, removalsOnly)
		var bad *FleetAnswerError
		if errors.As(err, &bad) {
			ops, err = nil, nil
			rep.Refused = bad.Word
		} else if err != nil {
			return err
		}
		t, got, err := k.Take(ops, now)
		if err != nil {
			return err
		}
		l = got
		rep.Pulled += t.Added
		rep.Skipped = t.Skipped
		rep.Removed = append(rep.Removed, t.Removed...)
		if t.Refused != "" {
			rep.Refused = t.Refused
		}
		for _, d := range t.Removed {
			say(l, "%s device=%s", FleetAuditRemoved, d) // SECURITY: NIST AU-2; a removal is always on record
		}
		if rep.Refused == "" && !removalsOnly {
			for _, o := range ops {
				there[o.Hash()] = true
			}
		}
		return nil
	}
	// 1 and 2: removals first, then everything. A refused first answer ends the pull (fail closed).
	if err := pull(true); err != nil {
		return rep, err
	}
	if rep.Refused == "" {
		if err := pull(false); err != nil {
			return rep, err
		}
	}
	rep.FleetID, rep.State = l.ID(), l.State()
	if rep.Refused != "" {
		say(l, "%s word=%s", FleetAuditRefused, rep.Refused)
	}
	// SECURITY: a carrier that holds another fleet, or that this device has no fleet for, is sent nothing.
	if rep.Refused == fleet.RefusedOtherFleet || rep.Refused == fleet.RefusedNotPinned || l.Len() == 0 {
		return rep, nil
	}
	// 3 and 4: removals (with the ops they stand on) first; after a refused answer, removals only.
	first := l.RemovalOps()
	sent := map[string]bool{}
	var send []fleet.Op
	for _, o := range first {
		if h := o.Hash(); !there[h] {
			send, sent[h] = append(send, o), true
		}
	}
	if rep.Refused == "" {
		for _, o := range l.Ops() {
			if h := o.Hash(); !there[h] && !sent[h] {
				send = append(send, o)
			}
		}
		rep.Behind = len(send)
		if rep.Behind > 0 {
			say(l, "%s ops=%d", FleetAuditBehind, rep.Behind)
		}
	}
	if len(send) > 0 {
		res, err := c.Push(ctx, send)
		rep.Pushed, rep.PushRejected = res.Accepted, res.Rejected
		if res.Rejected > 0 {
			say(l, "%s ops=%d", FleetAuditPush, res.Rejected)
		}
		if err != nil {
			return rep, err
		}
	}
	say(l, "%s pulled=%d pushed=%d", FleetAuditSynced, rep.Pulled, rep.Pushed)
	return rep, nil
}
