package node

// fleet_usage.go -- what this node did, for its owner's index of sessions and token use (SHP-N11,
// docs/features/fleet-views.md). Opt-in: config fleet_usage_file.
//
// Purpose: the executor reports every admitted model job when it ends, the agent loop (foreman.go) reports its start and
// its end. The recorder adds them up in memory and writes them to the index file every few seconds, so a busy node does
// not write a file for every job.
//
// Inputs / trust boundaries: model names come from the gateway and pass fleetview.CleanModel; token numbers come from the
// model server or the gateway and are range-checked. Outputs: the index file (internal/fleetview/usage.go).
//
// Security controls: CWE-532 / CWE-200 (names of models and numbers only; no job id, account, prompt, answer or goal),
// CWE-770 (a bounded number of entries waits in memory), CWE-636 (a file that cannot be written never stops a job), NIST
// AU-3, AU-5.
//
// Dependencies: Go standard library; internal/fleetview.

import (
	"log"
	"math"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleetview"
)

const (
	useFlushEvery = 3 * time.Second
	useMaxWaiting = 256 // entries in memory; more models or loops than that are left out until the next write
)

type useKey struct{ day, model string }

// useRecorder collects between two writes. A nil recorder does nothing.
type useRecorder struct {
	store *fleetview.UsageStore

	writing  sync.Mutex // one write at a time, so that entries reach the file in order
	mu       sync.Mutex
	use      map[useKey]*fleetview.Use
	sessions map[string]fleetview.Session
	timer    *time.Timer
	failed   bool // the last write failed; said once in the log
}

func newUseRecorder(path string) *useRecorder {
	if path == "" {
		return nil
	}
	s, err := fleetview.NewUsageStore(path)
	if err != nil {
		log.Print("fleet usage: off, the file name cannot be used")
		return nil
	}
	return &useRecorder{store: s, use: map[useKey]*fleetview.Use{}, sessions: map[string]fleetview.Session{}}
}

// tokenCount takes a whole number in [0, 1e9] from an event or an answer; anything else counts as 0 (CWE-20).
func tokenCount(v any) int64 {
	switch n := v.(type) {
	case int:
		return tokenCount(int64(n))
	case float64:
		if n == math.Trunc(n) && n >= 0 && n <= maxPromptEvalCount {
			return int64(n)
		}
	case int64:
		if n >= 0 && n <= maxPromptEvalCount {
			return n
		}
	}
	return 0
}

// job counts one admitted model job. done is its completed event, nil when there was no answer.
func (r *useRecorder) job(model string, done map[string]any) {
	if r == nil {
		return
	}
	k := useKey{time.Now().UTC().Format("2006-01-02"), fleetview.CleanModel(model)}
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.use[k]
	if u == nil {
		if len(r.use) >= useMaxWaiting {
			return
		}
		u = &fleetview.Use{Day: k.day, Model: k.model}
		r.use[k] = u
	}
	u.Calls++
	if done == nil {
		u.Failed++
	} else {
		u.TokensIn += tokenCount(done["prompt_eval_count"])
		u.TokensOut += tokenCount(done["tokens"])
	}
	r.soon()
}

// session notes the present state of an agent loop.
func (r *useRecorder) session(s fleetview.Session) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sessions[s.Key]; ok || len(r.sessions) < useMaxWaiting {
		r.sessions[s.Key] = s
		r.soon()
	}
}

// soon plans the next write. Caller holds mu.
func (r *useRecorder) soon() {
	if r.timer == nil {
		r.timer = time.AfterFunc(useFlushEvery, r.flush)
	}
}

// flush writes what is waiting. When that fails, everything is kept for the next write.
func (r *useRecorder) flush() {
	if r == nil {
		return
	}
	r.writing.Lock()
	defer r.writing.Unlock()
	r.mu.Lock()
	use, sessions := r.use, r.sessions
	r.use, r.sessions, r.timer = map[useKey]*fleetview.Use{}, map[string]fleetview.Session{}, nil
	r.mu.Unlock()
	us := make([]fleetview.Use, 0, len(use))
	for _, u := range use {
		us = append(us, *u)
	}
	ss := make([]fleetview.Session, 0, len(sessions))
	for _, s := range sessions {
		ss = append(ss, s)
	}
	err := r.store.Add(us, ss)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.failed = false
		return
	}
	if !r.failed {
		log.Printf("fleet usage: not written, will be tried again: %s", fleetview.Word(err))
	}
	r.failed = true
	for k, u := range use { // SECURITY: NIST AU-5; joined with what came in meanwhile, still bounded
		if have := r.use[k]; have != nil {
			have.Calls += u.Calls
			have.Failed += u.Failed
			have.TokensIn += u.TokensIn
			have.TokensOut += u.TokensOut
		} else if len(r.use) < useMaxWaiting {
			r.use[k] = u
		}
	}
	for k, s := range sessions {
		if _, ok := r.sessions[k]; !ok && len(r.sessions) < useMaxWaiting {
			r.sessions[k] = s // an entry that came in meanwhile is newer
		}
	}
	if r.timer == nil {
		r.timer = time.AfterFunc(10*useFlushEvery, r.flush)
	}
}

// FlushUse writes what the recorder still holds. The program calls it before it ends.
func (e *Executor) FlushUse() {
	if e.use != nil {
		e.use.flush()
	}
}

// countTokens adds the use the gateway reports with one answer.
func (g *foremanGrant) countTokens(res map[string]any) {
	u, _ := res["usage"].(map[string]any)
	g.tokensIn += tokenCount(u["prompt_tokens"])
	g.tokensOut += tokenCount(u["completion_tokens"])
}

// foremanUse notes the start of an agent loop and returns the function that notes its end.
//
// Security: the goal and the summary stay out; the grant id is stored as a keyed hash only.
func (n *Node) foremanUse(g *foremanGrant) (ended func(status string, steps int)) {
	if n.Exec == nil || n.Exec.use == nil {
		return func(string, int) {}
	}
	s := fleetview.Session{Key: g.ID, Model: g.Model, State: fleetview.StateRunning, Started: time.Now().Unix()}
	n.Exec.use.session(s)
	return func(status string, steps int) {
		s.State, s.Ended = status, max(s.Started, time.Now().Unix())
		s.Calls, s.TokensIn, s.TokensOut = int64(steps), g.tokensIn, g.tokensOut
		n.Exec.use.session(s)
	}
}
