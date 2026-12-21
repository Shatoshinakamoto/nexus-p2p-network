package node

// Job executor: validation, decompression, rate limiting, streaming from Ollama (NODE-SPEC 3.2, 3.3, 6, 7).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/zcodec"
)

type RateLimiter struct {
	mu     sync.Mutex
	perMin float64
	tokens float64
	last   float64
	clock  func() float64
}

func NewRateLimiter(perMin int, clock func() float64) *RateLimiter {
	if clock == nil {
		start := time.Now()
		clock = func() float64 { return time.Since(start).Seconds() }
	}
	return &RateLimiter{perMin: float64(perMin), tokens: float64(perMin), last: clock(), clock: clock}
}

func (r *RateLimiter) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	r.tokens = min(r.perMin, r.tokens+(now-r.last)*(r.perMin/60))
	r.last = now
	if r.tokens >= 1 {
		r.tokens--
		return true
	}
	return false
}

// PreparePrompt decompresses prompt and files (hash-verified, size-capped) into one prompt string.
func PreparePrompt(body map[string]any, maxDecompressed, maxPrompt int) (string, error) {
	return PreparePromptZ(body, maxDecompressed, maxPrompt, false)
}

// PreparePromptZ is PreparePrompt that also reads prompt_zstd_b64 and files[].zstd_b64 when zstdOn (PRC-G-12).
// SECURITY: zstd input is refused unless the operator turned compress_zstd on (default off); the same cap and
// hash checks apply (CWE-409, CWE-345).
func PreparePromptZ(body map[string]any, maxDecompressed, maxPrompt int, zstdOn bool) (string, error) {
	prompt := str(body, "prompt")
	if z := str(body, "prompt_zstd_b64"); z != "" && zstdOn {
		b, err := decodeB64Z(zcodec.Zstd, z, maxDecompressed)
		if err != nil || !utf8.Valid(b) {
			return "", errors.New("bad compressed prompt")
		}
		prompt = string(b)
	} else if z := str(body, "prompt_gzip_b64"); z != "" {
		b, err := DecompressB64(z, maxDecompressed)
		if err != nil || !utf8.Valid(b) {
			return "", errors.New("bad compressed prompt")
		}
		prompt = string(b)
	}
	var sb strings.Builder
	sb.WriteString(prompt)
	contextBytes := 0
	for _, field := range []string{"messages", "tools"} {
		raw, exists := body[field]
		if !exists {
			continue
		}
		items, ok := raw.([]any)
		if !ok || (field == "tools" && len(items) > 128) {
			return "", errors.New("invalid " + field)
		}
		encoded, err := json.Marshal(items)
		if err != nil {
			return "", errors.New("invalid " + field)
		}
		contextBytes += len(encoded)
	}
	var files []any
	if rawFiles, exists := body["files"]; exists {
		var ok bool
		files, ok = rawFiles.([]any)
		if !ok {
			return "", errors.New("invalid files")
		}
	}
	for _, f := range files {
		fm, _ := f.(map[string]any)
		var data []byte
		var err error
		if zz := str(fm, "zstd_b64"); zz != "" && zstdOn {
			data, err = decodeB64Z(zcodec.Zstd, zz, maxDecompressed)
		} else {
			data, err = DecompressB64(str(fm, "gzip_b64"), maxDecompressed)
		}
		if err != nil {
			return "", errors.New("bad compressed file")
		}
		if h := str(fm, "sha256"); h != "" && SHA256Hex(data) != h {
			return "", errors.New("file hash mismatch")
		}
		name := str(fm, "name")
		if len(name) > 128 {
			name = name[:128]
		}
		fmt.Fprintf(&sb, "\n\n[file: %s]\n%s", name, strings.ToValidUTF8(string(data), "\ufffd"))
	}
	out := sb.String()
	if len(out)+contextBytes > maxPrompt {
		return "", errors.New("prompt too large")
	}
	if msgs, _ := body["messages"].([]any); len(msgs) == 0 && strings.TrimSpace(out) == "" {
		return "", errors.New("empty prompt")
	}
	return out, nil
}

// appendPromptToMessages preserves the conversation and attaches the additional prompt/files
// to the last user turn. Ollama's chat endpoint ignores the standalone prompt field.
func appendPromptToMessages(body map[string]any, prompt string) error {
	raw, exists := body["messages"]
	if !exists {
		body["prompt"] = prompt
		return nil
	}
	messages, ok := raw.([]any)
	if !ok {
		return errors.New("invalid messages")
	}
	context := strings.TrimSpace(prompt)
	if context == "" {
		body["prompt"] = ""
		return nil
	}
	for i := len(messages) - 1; i >= 0; i-- {
		message, ok := messages[i].(map[string]any)
		if !ok {
			return errors.New("invalid message")
		}
		if str(message, "role") != "user" {
			continue
		}
		switch content := message["content"].(type) {
		case string:
			if content == "" {
				message["content"] = context
			} else {
				message["content"] = content + "\n\n" + context
			}
		case []any:
			message["content"] = append(content, map[string]any{"type": "text", "text": context})
		case nil:
			message["content"] = context
		default:
			return errors.New("invalid user message content")
		}
		body["messages"] = messages
		body["prompt"] = ""
		return nil
	}
	body["messages"] = append(messages, map[string]any{"role": "user", "content": context})
	body["prompt"] = ""
	return nil
}

type Emit func(jobID string, ev map[string]any)

// job is the cancellation state of one admitted job: cancelled stops it, code says why ("cancelled" for cancel_job,
// "unavailable" for shutdown; NODE-SPEC 11). up is the upstream that sent it (its slot is returned there).
type job struct {
	cancelled bool
	code      string
	up        string
	// stop ends the job's backend request (ADR-048 A9): set by Run, called by Cancel and Shutdown, so a stop reaches
	// a backend that is still evaluating a long prompt instead of waiting for its first chunk.
	stop context.CancelFunc
}

// stopLocked marks job j stopped with code and ends its backend request. Caller holds e.mu.
func (j *job) stopLocked(code string) {
	j.cancelled, j.code = true, code
	if j.stop != nil {
		j.stop()
	}
}

// stopMessages are the fixed messages for the two ways a running job is stopped (no internals, ASVS V7.4).
var stopMessages = map[string]string{"cancelled": "job cancelled", "unavailable": "node shutting down"}

// MainUpstream is the scheduler id of the node's main gateway session. Extra upstreams (ADR-039 M1b, upstreams.go)
// use their configured names, and their job keys are "<name>\x1f<job id>" (execKey).
const MainUpstream = "main"

// Executor runs admitted jobs. Slots are owned by Sched (scheduler.go): one cap, max_concurrent_jobs, for every
// upstream together (ADR-039 M1, CWE-770).
type Executor struct {
	cfg  Config
	ol   *Ollama
	emit Emit
	// emits routes events of an extra upstream's jobs to that upstream's session (RegisterEmit; ADR-039 M1b).
	// SECURITY: routing uses the upstream name in the job key, so one upstream's tokens never reach another
	// (NIST AC-4, CWE-200). Read without the lock: filled before any session runs.
	emits   map[string]Emit
	Limiter *RateLimiter
	Sched   *Scheduler
	mu      sync.Mutex
	active  map[string]*job
	// queued maps a job id waiting in the scheduler to its upstream (for duplicate checks and cancel_job).
	queued   map[string]string
	closing  bool // set by Shutdown: every new job is refused
	Counters map[string]int
	// Attest is the node identity that signs paid jobs' completed events (job_attest.go, NSR-33b); nil = no signing.
	// Set once by the node before any session runs.
	Attest *Identity
}

// NewExecutor builds the executor for the node's upstreams: the given names, or (none given) main plus every entry of
// cfg.upstreams with its weight. emit receives the main upstream's events; RegisterEmit adds the others.
func NewExecutor(cfg Config, ol *Ollama, emit Emit, upstreams ...string) *Executor {
	var weights map[string]int
	if len(upstreams) == 0 {
		upstreams, weights = upstreamNames(cfg)
	}
	return &Executor{cfg: cfg, ol: ol, emit: emit, emits: map[string]Emit{}, Limiter: NewRateLimiter(cfg.RateLimitPerMin, nil),
		Sched: NewScheduler(schedPolicy(cfg), upstreams, weights), active: map[string]*job{}, queued: map[string]string{},
		Counters: map[string]int{"jobs_ok": 0, "jobs_failed": 0, "jobs_rejected": 0}}
}

// RegisterEmit sets where events of extra upstream up's jobs go (its session's postEvent). Call before any job runs.
func (e *Executor) RegisterEmit(up string, emit Emit) { e.emits[up] = emit }

// send delivers an event of the job with executor key key to the session of the upstream that sent it, with the
// gateway's own job id. SECURITY: an event of an extra upstream with no registered session is dropped rather than
// sent to the main gateway (fail closed, CWE-200).
func (e *Executor) send(key string, ev map[string]any) {
	up, id := splitExecKey(key)
	if up == MainUpstream {
		e.emit(id, ev)
		return
	}
	if fn := e.emits[up]; fn != nil {
		fn(id, ev)
	}
}

func (e *Executor) count(k string) { e.mu.Lock(); e.Counters[k]++; e.mu.Unlock() }

// Admit admits a job from the main upstream only if a slot is free now. It returns "" or an error code
// ("resource_exhausted", or "unavailable" after Shutdown).
func (e *Executor) Admit(id string) string { return e.AdmitFrom(MainUpstream, id) }

// precheck refuses a job before the scheduler is asked: shutdown, a duplicate id (running or queued) or the rate
// limit. Caller holds e.mu. SECURITY: a duplicate job id is refused so one id can never hold two slots (CWE-770).
func (e *Executor) precheck(id string) string {
	if e.closing {
		return "unavailable"
	}
	_, dup := e.active[id]
	_, dupQ := e.queued[id]
	if dup || dupQ || !e.Limiter.Allow() {
		return "resource_exhausted"
	}
	return ""
}

// AdmitFrom admits a job from upstream up only if a slot is free now (never queues). Returns "" or an error code.
func (e *Executor) AdmitFrom(up, id string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	code := e.precheck(id)
	if code == "" {
		if r := e.Sched.TryStart(up); r != "run" {
			code = r
		}
	}
	if code != "" {
		e.Counters["jobs_rejected"]++
		return code
	}
	e.active[id] = &job{code: "cancelled", up: up}
	return ""
}

// Submit admits a job from upstream up, queueing it when the scheduler allows (two or more upstreams). It returns
// "" (admitted now: the caller runs it with Run), "queued" (start runs it later, from another goroutine, once a slot
// is free; or expire is called with "resource_exhausted" after queue_wait_s, or "unavailable" at shutdown, or
// "cancelled" for cancel_job), or a refusal code.
func (e *Executor) Submit(up, id string, start func(), expire func(code string)) string {
	e.mu.Lock()
	code := e.precheck(id)
	if code != "" {
		e.Counters["jobs_rejected"]++
		e.mu.Unlock()
		return code
	}
	// The slot taken by a queued job's start is recorded before start runs, so Run's release is always matched.
	onStart := func() {
		e.mu.Lock()
		delete(e.queued, id)
		e.active[id] = &job{code: "cancelled", up: up}
		e.mu.Unlock()
		start()
	}
	onExpire := func() {
		e.mu.Lock()
		delete(e.queued, id)
		e.Counters["jobs_rejected"]++
		closing := e.closing
		e.mu.Unlock()
		if closing {
			expire("unavailable")
		} else {
			expire("resource_exhausted")
		}
	}
	// Recorded before Submit so a fast start/expire from the scheduler always finds it.
	e.queued[id] = up
	r := e.Sched.Submit(up, id, onStart, onExpire)
	switch r {
	case "run":
		delete(e.queued, id)
		e.active[id] = &job{code: "cancelled", up: up}
		e.mu.Unlock()
		return ""
	case "queued":
		e.mu.Unlock()
		return "queued"
	default:
		delete(e.queued, id)
		e.Counters["jobs_rejected"]++
		e.mu.Unlock()
		return r
	}
}

// Release ends an admitted job and returns its slot to the scheduler (an embed request, embed.go; Run calls it too).
func (e *Executor) Release(id string) {
	e.mu.Lock()
	j := e.active[id]
	delete(e.active, id)
	e.mu.Unlock()
	if j != nil {
		e.Sched.Done(j.up)
	}
}

// Cancel stops a running job, or takes a queued one out of the queue (it then ends with "cancelled"). It reports
// whether the job was queued.
func (e *Executor) Cancel(id string) bool {
	e.mu.Lock()
	if j := e.active[id]; j != nil {
		j.stopLocked("cancelled")
		e.mu.Unlock()
		return false
	}
	up, q := e.queued[id]
	e.mu.Unlock()
	if q && e.Sched.Cancel(up, id) {
		e.mu.Lock()
		delete(e.queued, id)
		e.mu.Unlock()
		e.fail(id, "cancelled", stopMessages["cancelled"])
		return true
	}
	return false
}

// Shutdown refuses new jobs, ends every queued one with "unavailable" and stops every admitted one with
// "unavailable" (NODE-SPEC 11, shutdown step 2).
func (e *Executor) Shutdown() {
	e.mu.Lock()
	e.closing = true
	for _, j := range e.active {
		j.stopLocked("unavailable")
	}
	e.mu.Unlock()
	e.Sched.Close()
}

// SetStop attaches stop to admitted job id, so cancel_job and shutdown end its backend request (ADR-062 MJ1: media
// jobs do not go through Run). It reports false, after calling stop, when the job was already stopped or is unknown.
func (e *Executor) SetStop(id string, stop context.CancelFunc) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	j := e.active[id]
	if j == nil || j.cancelled {
		stop()
		return false
	}
	j.stop = stop
	return true
}

// WaitIdle waits until no job is active, at most d. It reports whether the executor is idle.
func (e *Executor) WaitIdle(d time.Duration) bool {
	end := time.Now().Add(d)
	for e.ActiveJobs() > 0 {
		if time.Now().After(end) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}

func (e *Executor) ActiveJobs() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.active) }

// stopCode returns "" while the job may run, else why it was stopped ("cancelled" or "unavailable").
func (e *Executor) stopCode(id string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if j := e.active[id]; j != nil && j.cancelled {
		return j.code
	}
	return ""
}

func (e *Executor) fail(id, code, msg string) {
	e.count("jobs_failed")
	e.send(id, map[string]any{"type": "error", "error": map[string]any{"code": code, "message": msg}})
}

// backendTimingFields are the backend timings a completed event may carry (NODE-SPEC 3.3): Ollama's
// model load, prompt evaluation and generation times, in nanoseconds.
var backendTimingFields = [...]string{"load_duration", "prompt_eval_duration", "eval_duration"}

// maxTimingNs is 2^53-1, the largest whole number every node and gateway language holds exactly.
const maxTimingNs = 1<<53 - 1

// maxPromptEvalCount caps the reported prompt token count forwarded from the backend (CWE-20).
const maxPromptEvalCount = 1e9

// addBackendTimings copies the backend timings (and prompt_eval_count, ADR-038 E2) from Ollama's
// final (done) chunk into the completed event ev, as integers. final may be nil (the stream ended
// without a final chunk): nothing is added.
//
// SECURITY: the backend's answer is input, so each field is copied only when it is a whole number
// in its valid range ([0, 2^53-1] for timings, [0, 1e9] for prompt_eval_count); anything else
// (negative, fractional, too large, a string, a boolean) is left out rather than clamped or
// guessed (CWE-20). The gateway range-checks the values again.
func addBackendTimings(ev, final map[string]any) {
	for _, f := range backendTimingFields {
		v, ok := final[f].(float64)
		if ok && v >= 0 && v <= maxTimingNs && v == math.Trunc(v) {
			ev[f] = int64(v)
		}
	}
	if v, ok := final["prompt_eval_count"].(float64); ok && v >= 0 && v <= maxPromptEvalCount && v == math.Trunc(v) {
		ev["prompt_eval_count"] = int64(v)
	}
	// ADR-054 C2: the NEXUS Engine token ledger, set only by the node's Nexus path (nexus_backend.go, which removes
	// the key from every backend chunk first) and already range-checked there; checked again here (CWE-20).
	if t, ok := final[nexusTokensKey].(map[string]any); ok {
		o, ok1 := t["original"].(int64)
		p, ok2 := t["packed"].(int64)
		sv, ok3 := t["saved"].(int64)
		if ok1 && ok2 && ok3 && o >= 0 && p >= 0 && sv >= 0 && o <= maxNexusTokenCount && p <= maxNexusTokenCount && sv <= o {
			ev[nexusTokensKey] = map[string]any{"original": o, "packed": p, "saved": sv}
		}
	}
	// ADR-061 NI1: the NEXUS answer receipt, set only by the node's Nexus paths and checked again here (CWE-20).
	if r, ok := final[nexusReceiptKey].(map[string]any); ok {
		if c := checkNexusReceipt(r); c != nil {
			ev[nexusReceiptKey] = c
		}
	}
}

// Run executes an admitted job; it always releases the slot.
func (e *Executor) Run(id, model string, body map[string]any) {
	defer e.Release(id)
	// Cancelled or shutting down before it started: never call Ollama (NODE-SPEC 11).
	if c := e.stopCode(id); c != "" {
		e.fail(id, c, stopMessages[c])
		return
	}
	e.send(id, map[string]any{"type": "scheduled"})
	// LIC-10 / LIC-10b (fail closed): a gateway asks for a licence pool (some optional model units left out) only
	// from a node that lists licence_pool_v1, which this node does only while its forced NEXUS proxy lists it too
	// (licence_pool.go). A job that carries one otherwise, or a malformed one, is refused rather than run with the
	// units (CWE-863, CWE-20).
	if err := checkLicencePool(body, e.ol.LicencePoolReady()); err != nil {
		e.fail(id, "invalid_argument", err.Error())
		return
	}
	prompt, err := PreparePromptZ(body, e.cfg.MaxDecompressedBytes, e.cfg.MaxPromptBytes, e.cfg.CompressZstd)
	if err != nil {
		e.fail(id, "invalid_argument", err.Error())
		return
	}
	if err := appendPromptToMessages(body, prompt); err != nil {
		e.fail(id, "invalid_argument", "invalid chat messages")
		return
	}
	// SECURITY: checked before Ollama is called; the result is always sent as num_predict (CWE-770).
	limit, err := OutputTokenLimit(body["options"], e.cfg.MaxOutputTokens)
	if err != nil {
		e.fail(id, "invalid_argument", err.Error())
		return
	}
	// ADR-048 A9: the backend request ends as soon as the job is cancelled or the node shuts down, even during prefill.
	ctx, stopBackend := context.WithCancel(context.Background())
	defer stopBackend()
	e.mu.Lock()
	if j := e.active[id]; j != nil {
		j.stop = stopBackend
		if j.cancelled {
			stopBackend() // stopped between the check above and now
		}
	}
	e.mu.Unlock()
	var text strings.Builder
	tokens := 0
	// ADR-048 A1: token events go out from one sender per job (executor_sender.go), so the stream callback never
	// waits for the gateway round trip. Every path below ends the sender (finish or abort) before the terminal event.
	snd := newJobSender(func(ev map[string]any) { e.send(id, ev) })
	stopped := ""
	var final map[string]any // Ollama's done chunk, for the backend timings (NODE-SPEC 3.3)
	// ADR-039 M9: an injectable stream's first proxy line opens its relay session (nexus_inject.go).
	inject := wantsInject(body) && e.ol.Engine() == "nexus-proxy" && !IsNativeModel(model) // NR-8: proxy only
	if inject {
		defer injects.drop(id)
	}
	// ADR-048 D32 (opt-in ctx_buckets): round num_ctx up to a bucket, or keep the loaded runner's context, so
	// near-equal values do not make the backend reload the model (runtime_hints.go).
	if e.cfg.CtxBuckets && !IsNativeModel(model) {
		applyCtxBucket(body, model, e.ol, e.cfg.MaxContextTokens)
	}
	err = e.ol.StreamCtx(ctx, model, body, limit, func(ch map[string]any) bool {
		if c := e.stopCode(id); c != "" {
			stopped = c
			return false
		}
		if inject {
			if mode := noteInjectSession(id, ch); mode != "" {
				// Only the mode goes to the gateway; the proxy's session id stays on this node (a capability).
				e.send(id, map[string]any{"type": "inject_ready", "mode": mode})
			}
		}
		msg := sub(ch, "message")
		tok := str(ch, "response")
		if tok == "" {
			tok = str(msg, "content")
		}
		if tc, ok := msg["tool_calls"].([]any); ok && len(tc) > 0 {
			snd.toolCalls(tc)
		}
		// PRV-23b Think: the backend's "thinking" text goes out as reasoning, never into the answer or its hash. It is
		// bounded like the answer: it counts toward the token cap below (CWE-770).
		if th := str(msg, "thinking"); th != "" {
			snd.reasoningText(th)
			tokens++
		}
		if tok != "" {
			text.WriteString(tok)
			snd.token(tok)
			tokens++
		}
		done, _ := ch["done"].(bool)
		if done {
			if n := num(ch, "eval_count"); n > 0 {
				tokens = int(n)
			}
			final = ch
			return false
		}
		// SECURITY: the backend ignored num_predict; stop reading (Stream closes the body) so the cap holds (CWE-770).
		return tokens < limit
	})
	if stopped == "" && err != nil {
		stopped = e.stopCode(id) // the stop ended the backend request before any chunk arrived (A9)
	}
	if stopped != "" {
		snd.abort()
		e.fail(id, stopped, stopMessages[stopped])
		return
	}
	if err != nil {
		snd.abort()
		e.fail(id, "internal", "inference backend error") // SECURITY: no internals leaked
		return
	}
	// token_events in the completed event (NODE-SPEC 3.3): every token event sent, tool-call events included.
	sent := snd.finish()
	raw := []byte(text.String())
	// SECURITY: result_sha256 and token_events let the gateway prove the answer it received is the
	// whole answer; a token event lost on the way then fails the job instead of cutting the text
	// (CWE-354, NIST SI-7).
	ev := map[string]any{"type": "completed", "tokens": tokens, "result_sha256": SHA256Hex(raw), "token_events": sent}
	addBackendTimings(ev, final)
	// ADR-048 A6: with result_copy "on_request" the copy goes only to a gateway that asked for it (non-streamed jobs);
	// a streamed answer is already out, so its copy was wasted upload.
	if e.cfg.CompressResults && len(raw) >= e.cfg.CompressMinBytes && wantsResultCopy(e.cfg.ResultCopy, body) {
		if zcodec.Has(body["accept_compression"], zcodec.Zstd) && e.cfg.CompressZstd {
			// PRC-G-12: zstd only when this node opted in AND the gateway's signed command listed it (per-peer negotiation).
			if z, err := zcodec.Compress(zcodec.Zstd, raw); err == nil {
				ev["result_zstd_b64"] = base64.StdEncoding.EncodeToString(z)
			}
		}
		if _, done := ev["result_zstd_b64"]; !done {
			ev["result_gzip_b64"] = CompressB64(raw)
		}
	}
	// NSR-33b: a paid job's command carries attest_nonce; the node co-signs what it produced (job_attest.go).
	addJobAttestation(ev, e.Attest, body)
	e.send(id, ev)
	e.count("jobs_ok")
}
