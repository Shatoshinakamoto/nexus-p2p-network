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
//  4. reports done/failed/stopped/refused with the receipt digest and the number of steps taken.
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
	// Revocations returns the newest verified revocation list, or nil. Called for every task.
	Revocations func() *embodiedscope.Revocations
	Executor    Executor
	// HTTP is the client to use; nil = a client with a 40 s timeout.
	HTTP *http.Client
	// Now is the clock; nil = time.Now.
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

	id string
}

// ID returns the provider id the gateway gave at registration ("" before Register).
func (p *Provider) ID() string { return p.id }

func (p *Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Provider) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return &http.Client{Timeout: 40 * time.Second}
}

// call does one JSON request and decodes a JSON answer into out (may be nil). Non-2xx answers return an error that
// carries only the status code (CWE-209).
func (p *Provider) call(ctx context.Context, method, path string, body, out any) (int, error) {
	u, err := url.Parse(p.Gateway)
	// SECURITY: TLS to the gateway unless the owner explicitly allows http for a local test (NIST SC-8).
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && p.AllowHTTP)) {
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
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.Gateway, "/")+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client().Do(req)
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

// Register advertises the body. It must be called before Poll.
func (p *Provider) Register(ctx context.Context) error {
	if p.Advert.NodeKey != p.Policy.Node {
		return errors.New("advert node_key must equal the policy's node key")
	}
	if err := p.checkWitnessSetup(); err != nil {
		return err
	}
	var out struct {
		ID string `json:"id"`
	}
	if _, err := p.call(ctx, http.MethodPost, "/v1/embodied/hands", p.Advert, &out); err != nil {
		return err
	}
	if !providerIDRe.MatchString(out.ID) {
		return errors.New("bad provider id from gateway")
	}
	p.id = out.ID
	return nil
}

// Stop removes the registration.
func (p *Provider) Stop(ctx context.Context) error {
	if p.id == "" {
		return nil
	}
	_, err := p.call(ctx, http.MethodDelete, "/v1/embodied/hands/"+p.id, nil, nil)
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

// PollOnce waits up to waitS seconds for tasks and handles each one in turn. It returns how many tasks it handled.
func (p *Provider) PollOnce(ctx context.Context, waitS int) (int, error) {
	if p.id == "" {
		return 0, errors.New("not registered")
	}
	var out struct {
		Data []wireTask `json:"data"`
	}
	path := fmt.Sprintf("/v1/embodied/hands/%s/tasks?wait_s=%d", p.id, waitS)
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
		path = fmt.Sprintf("/v1/embodied/hands/%s/tasks?wait_s=%d&present=%d", p.id, waitS, present)
	}
	if _, err := p.call(ctx, http.MethodGet, path, nil, &out); err != nil {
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

// Serve polls until ctx ends, then stops the registration.
func (p *Provider) Serve(ctx context.Context) error {
	defer func() { _ = p.Stop(context.Background()) }()
	for ctx.Err() == nil {
		if _, err := p.PollOnce(ctx, 25); err != nil && ctx.Err() == nil {
			// Back off briefly; the gateway drops a provider after 90 s without a poll.
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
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
	code, _ := p.call(ctx, http.MethodPost, "/v1/embodied/hands/"+p.id+"/tasks/"+tid, body, nil)
	// ENW-27: a gateway refuses a done report whose receipt digest already counts for another task (409
	// receipt_reused). A receipt is the record of one run, so an executor that hands back the same digest twice
	// cannot claim the second task with it.
	// SECURITY: the task is then closed as stopped with a fixed word and WITHOUT the digest (CWE-294: the reused
	// receipt is never attached to a second task), so the requester is not left waiting until the lease lapses. A
	// stop does not count for or against the body's reputation. The only other 409 on this route is not_running
	// (the task was cancelled or expired meanwhile); this second report is then refused too and changes nothing.
	if code == http.StatusConflict && status == "done" && body["receipt_digest"] != nil {
		_, _ = p.call(ctx, http.MethodPost, "/v1/embodied/hands/"+p.id+"/tasks/"+tid,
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
// budget and is reduced by the time waited. It returns true when the person left within the budget, false when
// the budget ran out, was zero (YieldWait off) or ctx ended; the caller then stops the task.
// SECURITY: only the clock and Presence are read while waiting; no step and no network call happens (people
// first, ENW-20). The wait is bounded by MaxYieldWait (CWE-400).
func (p *Provider) waitForPerson(ctx context.Context, left *time.Duration) bool {
	for *left > 0 {
		d := min(yieldPoll, *left)
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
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
	// ENW-20: the person is using the machine: no remote task starts (not counted against the provider).
	if p.Presence != nil && p.Presence() {
		p.report(ctx, wt.ID, "refused", ErrOwnerPresent.Error(), "", 0)
		return
	}
	steps, lastBeat := 0, wt.Beat
	yieldLeft := min(max(p.YieldWait, 0), MaxYieldWait) // pause budget of this task (ENW-31)
	var stopErr error
	gate := func(st embodiedscope.Step) error {
		if stopErr != nil {
			return stopErr
		}
		// SECURITY: people first (ENW-20): checked before every step and before any network call, so the
		// person taking the machine back stops remote hands within one step, gateway reachable or not.
		if p.Presence != nil && p.Presence() {
			// ENW-31: with YieldWait the task pauses here instead of stopping. The step is not admitted either
			// way: after a pause the executor has to look at the screen again and come back.
			if !p.waitForPerson(ctx, &yieldLeft) {
				stopErr = ErrOwnerPresent
				return stopErr
			}
			return ErrResync
		}
		// SECURITY: read the task before every step; no answer = no step (fail closed, CWE-636).
		var cur wireTask
		if _, err := p.call(ctx, http.MethodGet, "/v1/embodied/hands/tasks/"+wt.ID, nil, &cur); err != nil {
			stopErr = ErrGateway
			return stopErr
		}
		if cur.Status != "running" {
			stopErr = ErrStopped
			return stopErr
		}
		// Dead-man (ENW-6): the lease runs from the requester's newest heartbeat; without one it lapses.
		if cur.Beat > lastBeat {
			lastBeat = cur.Beat
			_ = sess.Renew(time.UnixMilli(cur.Beat))
		}
		// A newer revocation list stops a live session at once (EMB-47).
		if p.Revocations != nil {
			if sess.Revoke(p.Revocations()); sess.Stopped() {
				stopErr = embodiedscope.ErrRevoked
				return stopErr
			}
		}
		if err := sess.Check(st, p.now()); err != nil {
			if sess.Stopped() {
				stopErr = err
			}
			return err
		}
		steps++
		return nil
	}
	task := Task{ID: wt.ID, Scope: sess.Scope()}
	if wt.Task != nil && packRe.MatchString(wt.Task.Pack) && skillRe.MatchString(wt.Task.Skill) {
		task.Pack, task.Skill = wt.Task.Pack, wt.Task.Skill
	}
	// ENW-15: a physical task is rehearsed in the simulator twin first; no passing rehearsal, no move.
	var reh *embodiedwitness.Rehearsal
	if embodiedwitness.IsPhysical(task.Scope.Capability) {
		if p.Rehearser == nil {
			p.report(ctx, wt.ID, "refused", ErrNoRehearsal.Error(), "", 0)
			return
		}
		r, err := p.Rehearser.Rehearse(ctx, task)
		// SECURITY: a malformed record counts as a failed rehearsal (fail closed, CWE-636).
		if err != nil || r.Check() != nil {
			p.report(ctx, wt.ID, "refused", ErrRehearsalFailed.Error(), "", 0)
			return
		}
		if r.Result != "pass" {
			p.reportR(ctx, wt.ID, "refused", ErrRehearsalFailed.Error(), "", 0, &r)
			return
		}
		reh = &r
	}
	digest, err := p.Executor.Run(ctx, task, gate)
	switch {
	case stopErr != nil:
		p.reportR(ctx, wt.ID, "stopped", word(stopErr), digest, steps, reh)
	case errors.Is(err, ErrResync):
		// The executor does not resume after a pause and ended instead: that is the person taking the machine
		// back, not a failure of the provider (not counted against it, like any owner_present stop).
		p.reportR(ctx, wt.ID, "stopped", ErrOwnerPresent.Error(), digest, steps, reh)
	case err != nil:
		p.reportR(ctx, wt.ID, "failed", word(err), digest, steps, reh)
	default:
		p.reportR(ctx, wt.ID, "done", "", digest, steps, reh)
	}
}
