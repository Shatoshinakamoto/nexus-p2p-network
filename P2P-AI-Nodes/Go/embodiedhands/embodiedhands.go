// Package embodiedhands is the provider side of remote hands on the embodied P2P-AI network (rows EMB-43 and ENW-6
// of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-hands.md).
//
// A provider runs on the body owner's machine. It dials OUT to a gateway with GATEWAY_EMBODIED_HANDS=on, advertises
// what the body offers, long-polls for tasks, and for each task:
//
//  1. verifies the signed scope again itself (embodiedscope.Parse; the gateway is not trusted to have done it);
//  2. asks the owner's local Policy and the master's revocation list (embodiedscope.Admit), and reports "refused"
//     with a fixed error word when either says no;
//  3. hands the executor a step gate: before every step the gate reads the task from the gateway, stops at once on
//     cancel or expiry, renews the lease from the requester's last heartbeat (dead-man, ENW-6), then checks the
//     step (embodiedscope.Session.Check: intent, app, reversibility, budget, handles);
//  4. reads the task between the steps as well (watch.go): a provider cannot poll while it works, so this read is
//     its sign of life at the gateway, it keeps the lease following the heartbeats through a long step or a pause,
//     and it ends a paused task that was cancelled;
//  5. reports done/failed/stopped/refused with the receipt digest and the number of steps taken.
//
// The executor (a NEXUS desktop UI Automation executor, a test fake, ...) is the only part that touches the screen
// or a device; it must call the gate before every effect and stop when the gate returns an error.
//
// Trust boundaries: tasks and task status come from the gateway (untrusted); the scope is the requester's signed
// claim (verified here); Policy and revocation keys are the owner's local configuration (trusted).
//
// Security controls: deny by default (NIST AC-3, AC-6, OWASP LLM06); re-verification of every scope (CWE-347);
// fail closed when the gateway cannot be reached for the per-step status read (CWE-636): no status = no step;
// fixed error words in reports, never error text (CWE-117, CWE-209); bounded responses (1 MiB, CWE-400); only
// https gateways unless AllowHTTP is set for local tests (SC-8); the API key travels only in the Authorization
// header and is never logged (CWE-532).
//
// Physical tasks (robot.move) run a simulator rehearsal first through the owner's Rehearser (ENW-15) and are refused
// without a passing one; witness checks for other nodes' results live in witness.go (ENW-5).
//
// Dependencies: Go standard library and the sibling embodiedscope and embodiedwitness packages.
package embodiedhands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
)

const maxResponse = 1 << 20

var (
	providerIDRe = regexp.MustCompile(`^hp_[0-9a-f]{16}$`)
	taskIDRe     = regexp.MustCompile(`^ht_[0-9a-f]{16}$`)
	hex64Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	packRe       = regexp.MustCompile(`^pk_[0-9a-f]{32}$`)
	skillRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
)

// ErrStopped is returned by the gate when the requester cancelled, the scope expired or the provider is gone.
var ErrStopped = errors.New("stopped")

// ErrNoRehearsal and ErrRehearsalFailed are the report words for physical tasks without a passing rehearsal.
var (
	ErrNoRehearsal     = errors.New("no_rehearsal")
	ErrRehearsalFailed = errors.New("rehearsal_failed")
)

// Rehearser runs a task in a simulator twin before the real device moves (ENW-15) and returns the run record.
type Rehearser interface {
	Rehearse(ctx context.Context, t Task) (embodiedwitness.Rehearsal, error)
}

// ErrOwnerPresent stops or refuses a task because the machine's own person is using it (ENW-20, people first).
var ErrOwnerPresent = errors.New("owner_present")

// ErrResync is the one gate answer after which an executor may go on (ENW-31, yield and resume). It means: the
// person used the machine, the task was paused, the person has left again, and the step was NOT admitted. The
// executor must re-read the screen (the person may have changed anything) and then ask the gate again, for the
// same step or for another one. It is only ever returned when Provider.YieldWait is set. An executor that treats
// it like any other error simply stops, which is safe.
var ErrResync = errors.New("resync")

// MaxYieldWait bounds Provider.YieldWait: a paused task still holds the requester's lease and the body.
const MaxYieldWait = 10 * time.Minute

// yieldPoll is how often a paused gate looks whether the person has left.
const yieldPoll = 250 * time.Millisecond

// ErrGateway is returned by the gate when the task status cannot be read: no status, no step (fail closed).
var ErrGateway = errors.New("gateway_unreachable")

// ErrGone is returned by PollOnce when the gateway no longer knows this provider: it was silent for too long (the
// machine slept, the network was down), the time it was offered for ran out, or the gateway was restarted. Serve
// then registers again inside the time the body was offered for; a caller of PollOnce may call Register.
var ErrGone = errors.New("provider_gone")

// ErrOfferEnded is returned by Serve when the time the body was offered for is over (Advert.TTLSeconds, 2 hours
// when not set). Offering the body again is a new decision of its owner: start Serve again after Register.
var ErrOfferEnded = errors.New("offer_ended")

// defaultOffer is how long a body is offered when the advert names no ttl; it is the gateway's own default.
// minOffer is the shortest registration a gateway accepts.
const (
	defaultOffer = 2 * time.Hour
	minOffer     = time.Minute
)

// goneBackoff and errBackoff are Serve's pauses before it registers again and after any other failed poll.
// Variables only so that tests need not wait for them.
var (
	goneBackoff = time.Second
	errBackoff  = 5 * time.Second
)

// ErrReceiptReused is the word a task is closed with when the gateway refuses its done report because the receipt
// digest already counts for another task (one receipt, one task; see reportR).
var ErrReceiptReused = errors.New("receipt_reused")

// Advert is what the body offers. Every value must come from the embodiedscope menus or the gateway's grammars.
type Advert struct {
	NodeKey      string   `json:"node_key"`
	OS           string   `json:"os"`
	Capabilities []string `json:"capabilities"`
	Apps         []string `json:"apps"`
	Sandboxes    []string `json:"sandboxes"`
	Devices      []string `json:"devices"`
	TTLSeconds   int      `json:"ttl_s,omitempty"`
	// Witness offers checks of other nodes' results (ENW-5); set it only together with Provider.Witness.
	Witness bool `json:"witness,omitempty"`
	// ExecutorScore shows the benchmarked model the executor falls back to (ENW-22, executor.go); nil = none.
	ExecutorScore *ExecutorScore `json:"executor_score,omitempty"`
}

// Task is one admitted task handed to the executor. Pack and Skill name the commons skill to run (empty when the
// requester gave none); the executor must look the skill up in packs its owner already trusts and refuse otherwise.
type Task struct {
	ID    string
	Scope embodiedscope.Scope
	Pack  string
	Skill string
}

// TaskRef is the optional task of a submit: a commons pack id and a skill name.
type TaskRef struct {
	Pack  string `json:"pack"`
	Skill string `json:"skill"`
}

// Gate admits one step. The executor must call it before every effect and stop on any error.
type Gate func(embodiedscope.Step) error

// Executor runs one admitted task. It returns the digest (64 hex) of the receipt it wrote, or "".
type Executor interface {
	Run(ctx context.Context, t Task, gate Gate) (receiptDigest string, err error)
}

// Provider connects one body to one gateway.
type Provider struct {
	// Gateway is the gateway base URL, e.g. https://gw.example.org. http is refused unless AllowHTTP is set.
	Gateway string
	// Key is the gateway API key of the body owner. It is sent only as a bearer token.
	Key string
	// AllowHTTP permits a plain-http gateway. SECURITY-WARNING: for local tests only.
	AllowHTTP bool
	Advert    Advert
	Policy    embodiedscope.Policy
	// Revocations returns the newest verified revocation list, or nil. Called for every task, before every step
	// and at every watch read (watch.go), never by two goroutines at once.
	Revocations func() *embodiedscope.Revocations
	// Requesters, when set, returns the requester keys that may send tasks right now, for an owner whose list can
	// change while the provider runs (ENW-37, requesters.go). It is asked like Revocations. A key that is not in the
	// answer is refused, or stopped before the next step; an error or an empty answer allows nobody.
	// Policy.Requesters counts as well when both are set.
	Requesters func() ([]string, error)
	Executor   Executor
	// HTTP is the client to use; nil = a client with a 40 s timeout.
	HTTP *http.Client
	// Now is the clock; nil = time.Now. While a task runs it is called from two goroutines (the executor's gate
	// and the task's watch), so a replacement must be safe for that.
	Now func() time.Time
	// Rehearser runs a physical task (embodiedwitness.IsPhysical) in a simulator twin first (ENW-15). Nil = physical
	// tasks are refused with "no_rehearsal": no device ever moves without a rehearsal.
	Rehearser Rehearser
	// Witness, when set, lets this provider answer witness checks (ENW-5, see witness.go).
	Witness *Witness
	// Body, when set, joins this node to its owner's body for signals (ENW-9, see body.go).
	Body *Body
	// Presence, when set, reports whether the machine's own person is using it right now (ENW-20). While it
	// returns true the provider tells the gateway so (new tasks get 409 there), refuses tasks it is handed and
	// stops a running task before its next step, all with the word "owner_present".
	// SECURITY: the person at the machine always wins over remote hands (safety, NIST AC-3); the check runs
	// before every step and needs no network, so it also works when the gateway is unreachable.
	Presence func() bool
	// YieldWait, when above zero, turns the mid-task stop of Presence into a pause (ENW-31): the gate waits up
	// to this long, in total per task, for the person to leave, then answers ErrResync so the executor re-reads
	// the screen before its next step. Zero (the default) keeps the plain stop. Values above MaxYieldWait count
	// as MaxYieldWait. A task that has not started is still refused while the person is there.
	// SECURITY: nothing is done while paused, and after the pause every check of the gate runs again (task
	// status, dead-man lease, revocations, scope), so a pause can never extend what the requester was allowed.
	YieldWait time.Duration
	// WatchEvery is how often a task is read from the gateway between its steps (watch.go): that read keeps the
	// lease and the gateway registration alive through a long step or a pause and ends a task that was cancelled
	// meanwhile. Zero (the default) means a third of the scope's lease, at most 30 s. A shorter value makes a
	// cancel during a pause take effect sooner (never below 100 ms); a longer one is ignored.
	WatchEvery time.Duration
	// OnRegister, when set, is called by Serve with the new provider id each time it had to register again
	// (ErrGone). The id of the first registration is ID() after Register.
	OnRegister func(id string)

	// regMu guards id and offerEnd: Serve may register again while another goroutine of the caller reads the id
	// (ID, witness checks, body signals).
	regMu sync.RWMutex
	// id is the provider id of the current registration.
	id string
	// offerEnd is when the offer of the last Register call ends. Serve never registers past it.
	offerEnd time.Time
}

// ID returns the provider id the gateway gave at the last registration ("" before Register). It changes when Serve
// had to register again (see OnRegister).
func (p *Provider) ID() string {
	p.regMu.RLock()
	defer p.regMu.RUnlock()
	return p.id
}

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// call does one JSON request to the provider's gateway; see gateway.call.
func (p *Provider) call(ctx context.Context, method, path string, body, out any) (int, error) {
	return gateway{p.Gateway, p.Key, p.AllowHTTP, p.HTTP}.call(ctx, method, path, body, out)
}

// gateway is where a Provider or Signals sends its requests, with the caller's settings.
type gateway struct {
	base, key string
	allowHTTP bool
	http      *http.Client // nil = a client with a 40 s timeout
}

// call does one JSON request and decodes a JSON answer into out (may be nil). Non-2xx answers return an error that
// carries only the status code (CWE-209).
func (g gateway) call(ctx context.Context, method, path string, body, out any) (int, error) {
	u, err := url.Parse(g.base)
	// SECURITY: TLS to the gateway unless the owner explicitly allows http for a local test (NIST SC-8).
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && g.allowHTTP)) {
		return 0, errors.New("gateway must be an https URL")
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.base, "/")+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+g.key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := g.http
	if client == nil {
		client = &http.Client{Timeout: 40 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// SECURITY: bounded read (CWE-400).
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return resp.StatusCode, errors.New("bad gateway answer")
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("gateway answered %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, errors.New("bad gateway answer")
		}
	}
	return resp.StatusCode, nil
}

// Register advertises the body. It must be called before Poll. The body is offered from now for
// Advert.TTLSeconds (2 hours when zero); calling Register again starts a new offer.
func (p *Provider) Register(ctx context.Context) error {
	if p.Advert.NodeKey != p.Policy.Node {
		return errors.New("advert node_key must equal the policy's node key")
	}
	if err := p.checkWitnessSetup(); err != nil {
		return err
	}
	offer := defaultOffer
	if p.Advert.TTLSeconds > 0 {
		offer = time.Duration(p.Advert.TTLSeconds) * time.Second
	}
	return p.register(ctx, offer, p.now().Add(offer))
}

// register sends the advert with ttl as its lifetime and stores the new provider id and the end of the offer.
func (p *Provider) register(ctx context.Context, ttl time.Duration, offerEnd time.Time) error {
	a := p.Advert
	a.TTLSeconds = int(ttl / time.Second) // always said out loud, so provider and gateway count the same time
	var out struct {
		ID string `json:"id"`
	}
	if _, err := p.call(ctx, http.MethodPost, "/v1/embodied/hands", a, &out); err != nil {
		return err
	}
	if !providerIDRe.MatchString(out.ID) {
		return errors.New("bad provider id from gateway")
	}
	p.regMu.Lock()
	p.id, p.offerEnd = out.ID, offerEnd
	p.regMu.Unlock()
	return nil
}

// registerAgain registers once more after the gateway dropped the provider (ErrGone), for the rest of the time the
// body was offered for. It returns ErrOfferEnded when less than a minute of that time is left.
//
// Security: the owner agreed to offer the body until offerEnd, not longer. The new registration asks for exactly
// the time that is left, so coming back after a sleep or an outage never extends the offer (consent with an end,
// CWE-613, NIST AC-12). Policy, advert and keys are the ones the owner started with.
func (p *Provider) registerAgain(ctx context.Context) error {
	p.regMu.RLock()
	end := p.offerEnd
	p.regMu.RUnlock()
	left := end.Sub(p.now())
	if left < minOffer {
		return ErrOfferEnded
	}
	return p.register(ctx, left, end)
}

// offerOver reports whether the time the body was offered for has passed by the provider's own clock. It is false
// before the first Register.
func (p *Provider) offerOver() bool {
	p.regMu.RLock()
	end := p.offerEnd
	p.regMu.RUnlock()
	return !end.IsZero() && !p.now().Before(end)
}

// Stop removes the registration.
func (p *Provider) Stop(ctx context.Context) error {
	id := p.ID()
	if id == "" {
		return nil
	}
	_, err := p.call(ctx, http.MethodDelete, "/v1/embodied/hands/"+id, nil, nil)
	return err
}

type wireTask struct {
	ID     string          `json:"id"`
	Status string          `json:"status"`
	Scope  json.RawMessage `json:"scope"`
	Beat   int64           `json:"last_beat_ms"`
	Steps  int             `json:"steps"`
	Task   *TaskRef        `json:"task"`
}

// presentPollS is the longest long-poll wait of a provider with a presence check (ENW-20): the gateway's
// person_present flag is at most this many seconds old.
const presentPollS = 5

// PollOnce waits up to waitS seconds for tasks and handles each one in turn. It returns how many tasks it handled,
// and ErrGone when the gateway no longer knows this provider.
func (p *Provider) PollOnce(ctx context.Context, waitS int) (int, error) {
	id := p.ID()
	if id == "" {
		return 0, errors.New("not registered")
	}
	var out struct {
		Data []wireTask `json:"data"`
	}
	path := fmt.Sprintf("/v1/embodied/hands/%s/tasks?wait_s=%d", id, waitS)
	if p.Presence != nil {
		// ENW-20: tell the gateway whether the person is here, so it can turn new tasks away early. With a
		// presence check the poll is always short: the gateway only learns of a change on the next poll, and
		// the PC check ENW-PC-4 measured up to 24 s of stale "nobody here" with the 25 s poll. (A task handed
		// over in that window is refused by handle() before any step, so this is about a prompt answer to the
		// requester, not about safety.)
		if waitS > presentPollS {
			waitS = presentPollS
		}
		present := 0
		if p.Presence() {
			present = 1
		}
		path = fmt.Sprintf("/v1/embodied/hands/%s/tasks?wait_s=%d&present=%d", id, waitS, present)
	}
	if code, err := p.call(ctx, http.MethodGet, path, nil, &out); err != nil {
		if code == http.StatusNotFound {
			return 0, ErrGone
		}
		return 0, err
	}
	n := 0
	for _, t := range out.Data {
		if !taskIDRe.MatchString(t.ID) {
			continue
		}
		p.handle(ctx, t)
		n++
	}
	return n, nil
}

// Serve polls until ctx ends or the offer is over, then stops the registration. It returns ctx's error, or
// ErrOfferEnded when the time the body was offered for has passed.
//
// A gateway drops a provider that shows no sign of life for 90 s (a machine that slept, a network outage) and
// forgets every provider when it restarts. Serve then registers again for the rest of the offer, under a new
// provider id (OnRegister). Before, it went on polling the dropped id for ever and never got a task again.
//
// Security: see registerAgain: the offer's end is never moved. Serve also ends by the provider's own clock when
// the offer is over, between two polls and never in the middle of a task, so a gateway that cannot be reached, or
// one that counts time differently, cannot keep the body offered past the time the owner chose (CWE-613, NIST
// AC-12). Nothing is done faster than once per goneBackoff, so a gateway that keeps answering "gone" cannot make
// the provider spin (CWE-400).
func (p *Provider) Serve(ctx context.Context) error {
	defer func() { _ = p.Stop(context.Background()) }()
	pause := func(d time.Duration) {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
	for ctx.Err() == nil {
		// SECURITY: the owner's end of the offer holds without the gateway's help (CWE-613).
		if p.offerOver() {
			return ErrOfferEnded
		}
		_, err := p.PollOnce(ctx, 25)
		switch {
		case err == nil || ctx.Err() != nil:
		case errors.Is(err, ErrGone):
			pause(goneBackoff)
			if ctx.Err() != nil {
				break
			}
			switch rerr := p.registerAgain(ctx); {
			case rerr == nil:
				if p.OnRegister != nil {
					p.OnRegister(p.ID())
				}
			case errors.Is(rerr, ErrOfferEnded):
				return ErrOfferEnded
			default:
				pause(errBackoff) // the gateway cannot be reached right now; the next poll says "gone" again
			}
		default:
			pause(errBackoff)
		}
	}
	return ctx.Err()
}

func (p *Provider) report(ctx context.Context, tid, status, word, digest string, steps int) {
	p.reportR(ctx, tid, status, word, digest, steps, nil)
}

// reportR is report with an optional rehearsal record (ENW-15).
func (p *Provider) reportR(ctx context.Context, tid, status, word, digest string, steps int, reh *embodiedwitness.Rehearsal) {
	body := map[string]any{"status": status, "steps": steps}
	if reh != nil {
		body["rehearsal"] = reh
	}
	if word != "" {
		body["error"] = word
	}
	if hex64Re.MatchString(digest) {
		body["receipt_digest"] = digest
	}
	id := p.ID()
	code, _ := p.call(ctx, http.MethodPost, "/v1/embodied/hands/"+id+"/tasks/"+tid, body, nil)
	// ENW-27: a gateway refuses a done report whose receipt digest already counts for another task (409
	// receipt_reused). A receipt is the record of one run, so an executor that hands back the same digest twice
	// cannot claim the second task with it.
	// SECURITY: the task is then closed as stopped with a fixed word and WITHOUT the digest (CWE-294: the reused
	// receipt is never attached to a second task), so the requester is not left waiting until the lease lapses. A
	// stop does not count for or against the body's reputation. The only other 409 on this route is not_running
	// (the task was cancelled or expired meanwhile); this second report is then refused too and changes nothing.
	if code == http.StatusConflict && status == "done" && body["receipt_digest"] != nil {
		_, _ = p.call(ctx, http.MethodPost, "/v1/embodied/hands/"+id+"/tasks/"+tid,
			map[string]any{"status": "stopped", "error": ErrReceiptReused.Error(), "steps": steps}, nil)
	}
}

// word maps an error to a fixed report word: embodiedscope errors are already fixed words; anything else is
// "executor_error" so executor text never leaves the machine (CWE-209).
func word(err error) string {
	for _, e := range []error{embodiedscope.ErrBad, embodiedscope.ErrSignature, embodiedscope.ErrNotForThisNode,
		embodiedscope.ErrNotOffered, embodiedscope.ErrAppNotAllowed, embodiedscope.ErrSandbox, embodiedscope.ErrRequester,
		embodiedscope.ErrNotYet, embodiedscope.ErrExpired, embodiedscope.ErrRevoked, embodiedscope.ErrRevocations,
		embodiedscope.ErrLease, embodiedscope.ErrIntent, embodiedscope.ErrIrreversible, embodiedscope.ErrReversibility,
		embodiedscope.ErrBudget, embodiedscope.ErrHandle, ErrStopped, ErrGateway, ErrOwnerPresent} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "executor_error"
}

// waitForPerson pauses a task while the person uses the machine (ENW-31). left is the task's remaining pause
// budget and is reduced by the time waited. stop is closed when the task has to end for another reason (the watch
// saw a cancel, the end of the scope or a lapsed lease, see watch.go). It returns true when the person left within
// the budget, false when the budget ran out, was zero (YieldWait off), the task was stopped or ctx ended; the
// caller then stops the task.
// SECURITY: only the clock and Presence are read here and no step happens (people first, ENW-20). The task's watch
// goes on reading the task status meanwhile, which is how a cancelled or expired task ends during a pause instead
// of holding the body until the person leaves. The wait is bounded by MaxYieldWait (CWE-400).
func (p *Provider) waitForPerson(ctx context.Context, left *time.Duration, stop <-chan struct{}) bool {
	for *left > 0 {
		d := min(yieldPoll, *left)
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-stop:
			t.Stop()
			return false
		case <-t.C:
		}
		*left -= d
		if !p.Presence() {
			return true
		}
	}
	return false
}

// handle admits and runs one task.
func (p *Provider) handle(ctx context.Context, wt wireTask) {
	// SECURITY: verify the requester's signature here; the gateway's check is not trusted (CWE-347).
	s, err := embodiedscope.Parse(wt.Scope)
	if err != nil {
		p.report(ctx, wt.ID, "refused", word(err), "", 0)
		return
	}
	var rev *embodiedscope.Revocations
	if p.Revocations != nil {
		rev = p.Revocations()
	}
	sess, err := embodiedscope.Admit(s, p.Policy, rev, p.now())
	if err != nil || p.Executor == nil {
		if err == nil {
			err = embodiedscope.ErrNotOffered
		}
		p.report(ctx, wt.ID, "refused", word(err), "", 0)
		return
	}
	// SECURITY: the owner's own list decides last, on the key whose signature was checked above (ENW-37, NIST AC-3).
	if err := p.requesterAllowed(s.Requester); err != nil {
		p.report(ctx, wt.ID, "refused", word(err), "", 0)
		return
	}
	// ENW-20: the person is using the machine: no remote task starts (not counted against the provider).
	if p.Presence != nil && p.Presence() {
		p.report(ctx, wt.ID, "refused", ErrOwnerPresent.Error(), "", 0)
		return
	}
	// The live state of the task, shared by the executor's gate and the watch (watch.go).
	live := &run{p: p, id: wt.ID, sess: sess, lastBeat: wt.Beat, stopped: make(chan struct{})}
	yieldLeft := min(max(p.YieldWait, 0), MaxYieldWait) // pause budget of this task (ENW-31)
	gate := live.gate(ctx, &yieldLeft)
	// ENW-PC-5: from here until the executor returns the watch reads the task between its steps. That keeps the
	// gateway registration and the lease alive through a long step, a rehearsal or a pause, and ends a paused
	// task that was cancelled or whose scope ended. SECURITY: the watch can stop a task and renew a live lease
	// from the requester's heartbeat; it cannot admit a step (see watch.go).
	wctx, stopWatch := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		live.watch(wctx, watchEvery(time.Duration(sess.Scope().LeaseS)*time.Second, p.WatchEvery))
	}()
	// endWatch stops the watch and waits for it, then hands back what the report needs: the steps admitted, why
	// the task had to stop (nil = it did not) and whether the executor was told so by the gate. After it returns
	// nothing else touches the run, so the values are final.
	endWatch := func() (steps int, stopErr error, told bool) {
		stopWatch()
		<-watched
		live.mu.Lock()
		defer live.mu.Unlock()
		return live.steps, live.stopErr, live.told
	}
	task := Task{ID: wt.ID, Scope: sess.Scope()}
	if wt.Task != nil && packRe.MatchString(wt.Task.Pack) && skillRe.MatchString(wt.Task.Skill) {
		task.Pack, task.Skill = wt.Task.Pack, wt.Task.Skill
	}
	// ENW-15: a physical task is rehearsed in the simulator twin first; no passing rehearsal, no move.
	var reh *embodiedwitness.Rehearsal
	if embodiedwitness.IsPhysical(task.Scope.Capability) {
		if p.Rehearser == nil {
			_, _, _ = endWatch() // refused before any step: the run has nothing to report
			p.report(ctx, wt.ID, "refused", ErrNoRehearsal.Error(), "", 0)
			return
		}
		r, err := p.Rehearser.Rehearse(ctx, task)
		// SECURITY: a malformed record counts as a failed rehearsal (fail closed, CWE-636).
		if err != nil || r.Check() != nil {
			_, _, _ = endWatch()
			p.report(ctx, wt.ID, "refused", ErrRehearsalFailed.Error(), "", 0)
			return
		}
		if r.Result != "pass" {
			_, _, _ = endWatch()
			p.reportR(ctx, wt.ID, "refused", ErrRehearsalFailed.Error(), "", 0, &r)
			return
		}
		reh = &r
	}
	digest, err := p.Executor.Run(ctx, task, gate)
	steps, stopErr, told := endWatch()
	switch {
	// The task had to stop and the executor either was told so by the gate or ended with an error of its own.
	// SECURITY: an executor that was refused a step is never reported as done, whatever it returns (CWE-636).
	case stopErr != nil && (told || err != nil):
		p.reportR(ctx, wt.ID, "stopped", word(stopErr), digest, steps, reh)
	case errors.Is(err, ErrResync):
		// The executor does not resume after a pause and ended instead: that is the person taking the machine
		// back, not a failure of the provider (not counted against it, like any owner_present stop).
		p.reportR(ctx, wt.ID, "stopped", ErrOwnerPresent.Error(), digest, steps, reh)
	case err != nil:
		p.reportR(ctx, wt.ID, "failed", word(err), digest, steps, reh)
	default:
		// Also when the watch saw a stop only after the last step was admitted (the requester cancelled or went
		// away while the executor wrote its receipt): every step was admitted under a live lease, so the work is
		// reported as done. The gateway refuses the report anyway when it has already ended the task.
		p.reportR(ctx, wt.ID, "done", "", digest, steps, reh)
	}
}
