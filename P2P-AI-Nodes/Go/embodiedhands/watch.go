// watch.go -- what keeps a running task correct between two of its steps (fix for the PC check ENW-PC-5 of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-hands.md, "Long tasks and long pauses").
//
// Before this file the provider talked to the gateway only at a step: the gate read the task, renewed the lease from
// the requester's newest heartbeat and checked the step. Between two steps nothing was read. Two things went wrong on
// a real machine (Windows PC pass, 2026-12-22):
//
//   - A provider does not poll while it runs a task, and the gateway drops a provider that was silent for 90 s. A task
//     that took 171 s ended as stopped / provider_gone although every step had been done.
//   - The lease was renewed only at a step, from the newest heartbeat. After a gap longer than the lease (a pause for
//     the person, or one slow step) the newest heartbeat was already past the old lease end, so the renewal was
//     refused and the task ended as lease_lapsed although the requester had sent a heartbeat every 2 s.
//
// Now every task has a watch: a goroutine that reads the task from the gateway every WatchEvery (a third of the
// lease, at most 30 s) from the moment the task is admitted until its executor returns. Each read
//
//  1. is the provider's sign of life while it cannot poll (the gateway counts the owner's read of a running task),
//  2. renews the lease from the requester's newest heartbeat, so the lease lapses only when the heartbeats stop,
//  3. ends the task when the gateway says it is over (cancelled, expired, provider dropped), when the lease has
//     lapsed, when the scope has ended or when the master revoked it. A gate that is paused for the person wakes at
//     once; an executor in the middle of a step learns of it at its next gate call, as before. A step in flight is
//     never interrupted from here.
//
// Inputs and trust boundaries: the task status and heartbeat time come from the gateway (untrusted). They can only
// stop a task or keep a lease alive that the requester's signed scope allows; no answer of the gateway can admit a
// step, widen a scope or move its end (not_after).
//
// Security controls:
//   - One lock (run.mu) guards the session, the stop word and the step count, because the executor's gate and the
//     watch now both touch them and embodiedscope.Session is not safe for concurrent use (CWE-362).
//   - Fail closed (CWE-636): a watch read that gets no answer changes nothing, so the lease is not renewed and lapses
//     by itself; the gate still reads the task before every step and refuses the step without an answer.
//   - The dead-man switch keeps its meaning (ENW-6, CWE-613): the lease follows the requester's heartbeats and
//     nothing else. A pause holds a lease only while heartbeats arrive, for at most Provider.YieldWait in total
//     (MaxYieldWait, 10 minutes) and never past the scope's end.
//   - Bounded work (CWE-400): one read per interval per running task, the interval never below watchMin, and
//     each read waits for its answer for a bounded time, so a silent gateway cannot put off the lease check.
//   - Nothing is done on the machine by the watch: it reads status only. People first (ENW-20) is unchanged.
//
// Dependencies: Go standard library and the sibling embodiedscope package.
package embodiedhands

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

const (
	// watchMax is the longest time between two watch reads. The gateway drops a provider after 90 s without a sign
	// of life, so three reads fit into that window and two may be lost.
	watchMax = 30 * time.Second
	// watchMin is the shortest time between two watch reads, whatever Provider.WatchEvery says (CWE-400).
	watchMin = 100 * time.Millisecond
	// watchReadMin and watchReadMax bound how long one watch read may wait for its answer (see watchReadWait).
	watchReadMin = 2 * time.Second
	watchReadMax = 10 * time.Second
)

// watchEvery returns how often a task with the given lease is read between its steps: a third of the lease, at most
// watchMax, or the owner's shorter value set. A longer value set is ignored: the read is what keeps the lease and
// the registration alive, so it must never be rarer than the default.
func watchEvery(lease, set time.Duration) time.Duration {
	d := min(lease/3, watchMax)
	if set > 0 && set < d {
		d = set
	}
	return max(d, watchMin)
}

// watchReadWait returns how long one watch read waits for the gateway's answer: as long as the time between two
// reads, at least watchReadMin and at most watchReadMax.
//
// Security: without this bound a gateway that accepts the request and then says nothing held the watch for the
// HTTP client's whole timeout (40 s by default, sized for the long poll). The reads after it did not happen, so a
// lease that had lapsed meanwhile was noticed that much later and a paused task held the body that much longer
// (CWE-613, CWE-400). A read that runs into the bound counts as "no answer": nothing is renewed (CWE-636).
func watchReadWait(every time.Duration) time.Duration {
	return min(max(every, watchReadMin), watchReadMax)
}

// run is the live state of one task: the admitted session and everything the executor's gate and the watch share.
type run struct {
	p  *Provider
	id string // task id (ht_ + 16 hex, checked by PollOnce)

	// mu guards every field below.
	// SECURITY: the gate runs on the executor's goroutine and the watch on its own; without the lock two renewals
	// or a renewal and a step check could interleave inside the session (CWE-362).
	mu       sync.Mutex
	sess     *embodiedscope.Session
	lastBeat int64 // newest requester heartbeat the lease was renewed from (gateway time, ms)
	steps    int   // steps admitted so far
	stopErr  error // why the task must stop; set once, never cleared
	// told is true once the gate has answered the executor with stopErr. A stop that only the watch saw, after
	// the executor's last step, does not turn a finished task into a stopped one (see Provider.handle).
	told bool
	// stopped is closed when stopErr is set. It wakes a gate that waits for the person to leave.
	stopped chan struct{}
}

// stopLocked records why the task stops. The first reason wins, so a cancel seen by the watch is not overwritten
// by the "owner_present" of a pause that ends because of it. The caller holds r.mu.
func (r *run) stopLocked(err error) {
	if r.stopErr == nil {
		r.stopErr = err
		close(r.stopped)
	}
}

// tellLocked returns the stop word to hand to the executor and notes that the executor was told. The caller holds
// r.mu and has checked that r.stopErr is set.
func (r *run) tellLocked() error {
	r.told = true
	return r.stopErr
}

// read asks the gateway for the task. code is the HTTP status (0 when there was no answer at all).
func (r *run) read(ctx context.Context) (cur wireTask, code int, err error) {
	code, err = r.p.call(ctx, http.MethodGet, "/v1/embodied/hands/tasks/"+r.id, nil, &cur)
	return cur, code, err
}

// applyLocked brings the session up to date with one answer of the gateway: the task must still be running, the
// lease is renewed from a newer heartbeat, and the newest revocation list and the owner's list of requesters
// (requesters.go) are applied. It sets the stop word when the task is over. The caller holds r.mu.
//
// Security: cur is untrusted. A wrong status can only stop the task. A heartbeat time can only renew a lease that
// has not lapsed, by the lease length the requester signed, and never past the scope's end (Session.Renew).
func (r *run) applyLocked(cur wireTask) {
	if cur.Status != "running" {
		r.stopLocked(ErrStopped) // cancelled, expired, or the gateway dropped the provider
		return
	}
	// Dead-man (ENW-6): the lease runs from the requester's newest heartbeat; without one it lapses.
	if cur.Beat > r.lastBeat {
		r.lastBeat = cur.Beat
		// SECURITY: a heartbeat that comes after the lease has lapsed does not revive it. The word is the
		// lease's own, also when a revocation list is configured (it used to be reported as "revoked").
		if r.sess.Renew(time.UnixMilli(cur.Beat)) != nil {
			r.stopLocked(embodiedscope.ErrLease)
			return
		}
	}
	// A newer revocation list stops a live session at once (EMB-47).
	if r.p.Revocations != nil {
		if r.sess.Revoke(r.p.Revocations()); r.sess.Stopped() {
			r.stopLocked(embodiedscope.ErrRevoked)
			return
		}
	}
	// ENW-37: a requester that was taken off the owner's list meanwhile is stopped the same way.
	if err := r.p.requesterAllowed(r.sess.Scope().Requester); err != nil {
		r.stopLocked(err)
	}
}

// watch reads the task every `every` until ctx ends (the executor returned) or the gateway no longer has the task
// as running.
//
// After the provider has stopped the task for a reason of its own (lapsed lease, revocation, the person stayed)
// the reads go on while the executor finishes the step it is in: the gateway still shows the task as running until
// the report arrives, and the read is the provider's sign of life meanwhile. Such a read changes nothing here.
//
// Security: see the file comment. The watch never admits a step and never touches the machine; all it can do is
// renew a live lease from a heartbeat and set the stop word.
func (r *run) watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	wait := watchReadWait(every)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// SECURITY: a bounded read, so a gateway that does not answer cannot put off the lease check below.
		rctx, cancel := context.WithTimeout(ctx, wait)
		cur, code, err := r.read(rctx)
		cancel()
		if ctx.Err() != nil {
			return // the executor returned while the read was on its way; its answer no longer matters
		}
		// over: the gateway ended the task (cancelled, expired) or no longer knows it for this key (it dropped
		// the provider or was restarted). Nothing done from here on could be reported and no read counts as a
		// sign of life any more, so the watch has nothing left to do.
		over := (err == nil && cur.Status != "running") || (err != nil && code == http.StatusNotFound)
		r.mu.Lock()
		switch {
		case over:
			r.stopLocked(ErrStopped)
		case err == nil && r.stopErr == nil:
			r.applyLocked(cur)
		}
		// SECURITY: a read without an answer changes nothing (fail closed, CWE-636): the lease is not renewed and
		// the check below ends the task when it has lapsed. This is also what ends a pause whose requester went
		// away, so a paused task never holds the body longer than its lease allows.
		if r.stopErr == nil {
			if e := r.sess.Alive(r.p.now()); e != nil {
				r.stopLocked(e)
			}
		}
		r.mu.Unlock()
		if over {
			return
		}
	}
}

// gate returns the step gate of this task (see Gate). yieldLeft is the task's pause budget (ENW-31); it is only
// used on the executor's goroutine.
//
// Security: the order of the checks is the order of who wins. First a stop that is already known, then the person
// at the machine (local, no network needed), then the gateway's word on the task (no answer = no step), then the
// lease, the revocation list and the scope's own limits (embodiedscope.Session.Check).
func (r *run) gate(ctx context.Context, yieldLeft *time.Duration) Gate {
	p := r.p
	return func(st embodiedscope.Step) error {
		r.mu.Lock()
		if r.stopErr != nil {
			defer r.mu.Unlock()
			return r.tellLocked()
		}
		r.mu.Unlock()
		// SECURITY: people first (ENW-20): checked before every step and before any network call, so the
		// person taking the machine back stops remote hands within one step, gateway reachable or not.
		if p.Presence != nil && p.Presence() {
			// ENW-31: with YieldWait the task pauses here instead of stopping. The step is not admitted either
			// way: after a pause the executor has to look at the screen again and come back.
			if !p.waitForPerson(ctx, yieldLeft, r.stopped) {
				r.mu.Lock()
				defer r.mu.Unlock()
				r.stopLocked(ErrOwnerPresent) // keeps the watch's reason when that is what ended the pause
				return r.tellLocked()
			}
			return ErrResync
		}
		// SECURITY: read the task before every step; no answer = no step (fail closed, CWE-636).
		cur, _, err := r.read(ctx)
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.stopErr != nil {
			return r.tellLocked() // the watch ended the task while the read was on its way
		}
		if err != nil {
			r.stopLocked(ErrGateway)
			return r.tellLocked()
		}
		if r.applyLocked(cur); r.stopErr != nil {
			return r.tellLocked()
		}
		if err := r.sess.Check(st, p.now()); err != nil {
			if r.sess.Stopped() {
				r.stopLocked(err)
				return r.tellLocked()
			}
			return err // this step is refused (intent, app, budget ...); the session itself is still live
		}
		r.steps++
		return nil
	}
}
