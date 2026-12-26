package gateway

// head_driver.go -- PRC-B-21 / PRC-C-07: the gateway starts and supervises the C++ head driver (p2p_stage_head
// --mode serve) for the distributed tier, and routes a chat whose model has an approved signed plan to it.
//
// Purpose: plan_sign.go signs execution plans and the C++ head (REQUIREMENTS R-007) runs the first stage of a split
// model, but nothing started the head from the gateway or sent it a request chosen by routing. With
// GATEWAY_HEAD_DRIVER=on the gateway
//   - launches the head as a child process with a fixed argv (no shell, CWE-78) from an allow-listed binary path;
//   - speaks the head's serve protocol (P2PHEAD1, docs/commands/p2p-stage-head.md) over its stdin/stdout;
//   - restarts it after a crash, at most GATEWAY_HEAD_DRIVER_MAX_RESTARTS times in a row, then refuses until a
//     cool-down passed (fail closed, CWE-400);
//   - keeps a small pool of APPROVED plans per model name (POST /v1/admin/head-driver/plans) and, in Gateway.infer,
//     sends a chat whose model has plans to the head with one fresh plan per request (plans are single use).
//
// Inputs / trust boundaries: operator configuration (binary, argv; owner-controlled); admin-supplied plan_b64
// (untrusted bytes until decoded and verified); chat requests from API keys (prompt text is untrusted); the child's
// stdout (untrusted: every length is bounded and parsed strictly).
//
// Security controls:
//   - CWE-78 / NIST CM-7, CM-11: exec without a shell; argv is operator-fixed, never contains request data; the
//     binary must be an absolute path that equals an entry of GATEWAY_HEAD_DRIVER_ALLOW, a regular file (no symlink)
//     that is not group/world writable; the child gets an empty environment (no secrets leak, CWE-526).
//   - CWE-347 / NIST SC-13: a plan is decoded canonically, its Ed25519 signature checked against THIS gateway's plan
//     key and its gateway id, and its window checked, both when approved and again right before use. Unsigned,
//     tampered, expired, foreign-gateway or non-two-stage plans are refused (fail closed).
//   - CWE-294: a plan id is used once; the head and tail also enforce single use.
//   - NIST AC-4, CWE-284: a plan carries the trust level its stages were chosen at (the plan journal's record wins
//     over the admin's claim; default public). A request needing a higher level than the plan's is refused, never
//     served on a lower-level plan.
//   - NIST AC-3, AC-6: admin key only for approval; the chat route still applies key entitlement, trust, slots.
//   - CWE-400: one request at a time, per-request deadline (the child is killed when it passes), bounded prompt,
//     plan, answer and line sizes, bounded pool.
//   - CWE-117 / CWE-532: head error text is reduced to printable ASCII and only logged, never returned or stored with
//     prompts; prompts and answers are never logged.
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	headProto          = "P2PHEAD1"
	headMaxPlanB64     = 32768   // head's plan bound
	headMaxPrompt      = 1 << 20 // head's prompt bound
	headMaxAnswer      = 1 << 20 // CWE-400: bound on text read from the child
	headMaxLine        = 128     // head's line bound
	headMaxTokens      = 4096    // head's max_new_tokens bound
	headMaxModels      = 16      // pool bound: models
	headMaxPlansPerMdl = 64      // pool bound: plans per model
	headReadyTimeout   = 120 * time.Second
	headSkew           = 30 * time.Second // the head's own clock-skew allowance; a plan must outlive the request start
	headMaxArgs        = 32
	headMaxArgLen      = 1024
)

// HeadDriverConfig is the opt-in head-driver setting (default off). Read from GATEWAY_HEAD_DRIVER*.
type HeadDriverConfig struct {
	Mode        string   // GATEWAY_HEAD_DRIVER: "off" (default) or "on"
	Bin         string   // GATEWAY_HEAD_DRIVER_BIN: absolute path of the head binary
	Allow       []string // GATEWAY_HEAD_DRIVER_ALLOW: comma list of absolute paths the binary may be
	Args        []string // GATEWAY_HEAD_DRIVER_ARGS: JSON array of fixed arguments (must include --mode serve)
	MaxRestarts int      // GATEWAY_HEAD_DRIVER_MAX_RESTARTS: consecutive crashes before refusing (default 3, 0-10)
	CooldownS   int      // GATEWAY_HEAD_DRIVER_COOLDOWN_S: seconds refused after the cap (default 60, 1-3600)
	TimeoutS    int      // GATEWAY_HEAD_DRIVER_TIMEOUT_S: per-request deadline (default 300, 5-1800)
}

func (c HeadDriverConfig) on() bool { return c.Mode == "on" }

// loadHeadDriverConfig reads the settings; g is Config's GATEWAY_-prefixed getter. Parse errors are returned so a
// typo stops the start rather than silently turning the feature on or off (fail closed).
func loadHeadDriverConfig(g func(k, d string) string) (HeadDriverConfig, error) {
	c := HeadDriverConfig{Mode: strings.ToLower(strings.TrimSpace(g("HEAD_DRIVER", "off"))),
		Bin: strings.TrimSpace(g("HEAD_DRIVER_BIN", "")), Allow: splitList(g("HEAD_DRIVER_ALLOW", "")),
		MaxRestarts: 3, CooldownS: 60, TimeoutS: 300}
	for _, n := range []struct {
		key string
		dst *int
	}{{"HEAD_DRIVER_MAX_RESTARTS", &c.MaxRestarts}, {"HEAD_DRIVER_COOLDOWN_S", &c.CooldownS}, {"HEAD_DRIVER_TIMEOUT_S", &c.TimeoutS}} {
		if v := strings.TrimSpace(g(n.key, "")); v != "" {
			i, err := strconv.Atoi(v)
			if err != nil {
				return c, fmt.Errorf("GATEWAY_%s must be a whole number", n.key)
			}
			*n.dst = i
		}
	}
	if v := strings.TrimSpace(g("HEAD_DRIVER_ARGS", "")); v != "" {
		dec := json.NewDecoder(strings.NewReader(v))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c.Args); err != nil {
			return c, errors.New("GATEWAY_HEAD_DRIVER_ARGS must be a JSON array of strings")
		}
	}
	return c, nil
}

// validate checks the settings when the driver is on. Needs the plan key, because plans are verified against it.
func (c HeadDriverConfig) validate(planKeyFile string) error {
	switch c.Mode {
	case "", "off": // "" = a Config built without the env loader (tests); off
		return nil
	case "on":
	default:
		return errors.New("GATEWAY_HEAD_DRIVER must be off or on")
	}
	if planKeyFile == "" {
		return errors.New("GATEWAY_HEAD_DRIVER=on needs GATEWAY_PLAN_KEY_FILE")
	}
	if c.MaxRestarts < 0 || c.MaxRestarts > 10 || c.CooldownS < 1 || c.CooldownS > 3600 || c.TimeoutS < 5 || c.TimeoutS > 1800 {
		return errors.New("head driver limits out of range (max restarts 0-10, cool-down 1-3600 s, timeout 5-1800 s)")
	}
	if len(c.Args) > headMaxArgs {
		return errors.New("GATEWAY_HEAD_DRIVER_ARGS has too many arguments")
	}
	for _, a := range c.Args {
		// SECURITY: no NUL or oversized argument (CWE-78 hygiene); argv is fixed, never built from requests.
		if len(a) > headMaxArgLen || strings.ContainsRune(a, 0) {
			return errors.New("GATEWAY_HEAD_DRIVER_ARGS holds an invalid argument")
		}
	}
	return checkHeadBinary(c.Bin, c.Allow)
}

// checkHeadBinary: absolute, exactly in the allow-list, a regular non-symlink file, not group/world writable.
func checkHeadBinary(bin string, allow []string) error {
	if bin == "" || !filepath.IsAbs(bin) || filepath.Clean(bin) != bin || strings.ContainsRune(bin, 0) {
		return errors.New("GATEWAY_HEAD_DRIVER_BIN must be a clean absolute path")
	}
	listed := false
	for _, a := range allow {
		if a == bin { // exact match only: no globs, no prefixes (CWE-426)
			listed = true
		}
	}
	if !listed {
		return errors.New("GATEWAY_HEAD_DRIVER_BIN is not in GATEWAY_HEAD_DRIVER_ALLOW")
	}
	st, err := os.Lstat(bin)
	if err != nil || !st.Mode().IsRegular() { // Lstat: a symlink is not a regular file (CWE-59)
		return errors.New("the head driver binary must be an existing regular file (not a symlink)")
	}
	// SECURITY: a binary others can rewrite would let them replace the head driver (CWE-732). Windows has no
	// Unix mode bits (Go reports 0666 for every file); there the folder ACL protects it, as in licence_facts.go.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		return errors.New("the head driver binary must not be group or world writable")
	}
	return nil
}

// decodePlan parses the P2PGPU-PLAN-V1 wire form (the inverse of ExecutionPlan.encode) with bounds on every length.
// It accepts only the canonical encoding: after parsing, the bytes must re-encode identically (CWE-347).
func decodePlan(b []byte) (*ExecutionPlan, error) {
	if len(b) == 0 || len(b) > planMaxBytes {
		return nil, errors.New("plan size")
	}
	r := bytes.NewReader(b)
	var bad error
	u := func(v any) {
		if bad == nil {
			bad = binary.Read(r, binary.BigEndian, v)
		}
	}
	str := func() string {
		var n uint32
		u(&n)
		if bad != nil || n > planMaxNameLen || int(n) > r.Len() {
			bad = errors.New("plan string")
			return ""
		}
		s := make([]byte, n)
		_, _ = io.ReadFull(r, s)
		return string(s)
	}
	p := &ExecutionPlan{}
	if str() != planTag {
		return nil, errors.New("plan tag")
	}
	var issued, expires uint64
	var lc, nst uint32
	u(&p.PlanID)
	u(&p.SessionID)
	p.Model.Name = str()
	p.Model.Digest = str()
	u(&lc)
	p.GatewayID = str()
	u(&issued)
	u(&expires)
	u(&p.Nonce)
	u(&nst)
	if bad != nil || nst > planMaxStages || issued > 1<<62 || expires > 1<<62 {
		return nil, errors.New("plan structure")
	}
	p.Model.LayerCount, p.IssuedAt, p.ExpiresAt = lc, int64(issued), int64(expires)
	for i := uint32(0); i < nst && bad == nil; i++ {
		var s PlanStage
		u(&s.Index)
		s.PeerID = str()
		u(&s.DeviceIndex)
		u(&s.LayerBegin)
		u(&s.LayerEnd)
		p.Stages = append(p.Stages, s)
	}
	var sl uint32
	u(&sl)
	if bad != nil || sl != planSigLen || r.Len() != planSigLen {
		return nil, errors.New("plan signature")
	}
	p.Signature = make([]byte, planSigLen)
	_, _ = io.ReadFull(r, p.Signature)
	if !bytes.Equal(p.encode(), b) { // canonical-only
		return nil, errors.New("plan is not canonical")
	}
	return p, nil
}

// headPlan is one approved plan in the pool.
type headPlan struct {
	raw   []byte // wire bytes; re-verified before every use
	id    uint64
	trust Trust
	exp   int64
}

// headDriver is the supervisor and plan pool. All process state is guarded by run (a 1-slot semaphore, so a waiting
// request can give up with its context); pool state by mu.
type headDriver struct {
	cfg     HeadDriverConfig
	pub     ed25519.PublicKey
	gwID    string
	journal *PlanJournal // optional: trust of a plan the gateway itself signed
	log     interface{ Info(string, ...any) }
	now     func() time.Time

	run chan struct{} // 1 slot: one request at a time per head process

	mu   sync.Mutex
	pool map[string][]*headPlan
	used map[uint64]bool

	// process state (only touched while holding run)
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	out       *bufio.Reader
	crashes   int
	lastCrash time.Time
}

// newHeadDriver builds the supervisor; the process starts lazily on the first routed request.
func newHeadDriver(cfg HeadDriverConfig, ps *planSigner, logger interface{ Info(string, ...any) }) *headDriver {
	h := &headDriver{cfg: cfg, pub: ps.pub, gwID: ps.gatewayID, journal: ps.journal, log: logger, now: time.Now,
		run: make(chan struct{}, 1), pool: map[string][]*headPlan{}, used: map[uint64]bool{}}
	h.run <- struct{}{}
	return h
}

// verifyPlan decodes and fully authorizes raw at time now: signature by this gateway's plan key, this gateway's id,
// structure, window, exactly two stages. Fail closed.
func (h *headDriver) verifyPlan(raw []byte, now time.Time) (*ExecutionPlan, *apiErr) {
	p, err := decodePlan(raw)
	if err != nil {
		return nil, newErr(400, "plan is malformed", "plan_invalid")
	}
	// SECURITY: unsigned or tampered plans fail here (CWE-347); the check covers every field via canonicalBytes.
	if !ed25519.Verify(h.pub, p.canonicalBytes(), p.Signature) {
		return nil, newErr(403, "plan signature is not valid for this gateway", "plan_unsigned")
	}
	if p.GatewayID != h.gwID || p.validate() != nil || len(p.Stages) != 2 {
		return nil, newErr(400, "plan is not a two-stage plan of this gateway", "plan_invalid")
	}
	if n := now.Unix(); p.ExpiresAt <= n || p.IssuedAt-int64(headSkew/time.Second) > n {
		return nil, newErr(403, "plan is expired or not yet valid", "plan_expired")
	}
	return p, nil
}

// Approve verifies planB64 and adds it to the pool for its model name. trustName is the admin's claim of the level
// the stages were chosen at ("" = public); the journal record of a plan this gateway signed overrides it.
func (h *headDriver) Approve(planB64, trustName string) (*ExecutionPlan, *apiErr) {
	if len(planB64) == 0 || len(planB64) > headMaxPlanB64 {
		return nil, newErr(400, "plan_b64 size", "plan_invalid")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(planB64)
	if err != nil {
		return nil, newErr(400, "plan_b64 must be standard base64", "plan_invalid")
	}
	p, e := h.verifyPlan(raw, h.now())
	if e != nil {
		return nil, e
	}
	trust := TrustPublic // least privilege: serves only public requests unless a higher level is known
	if trustName != "" {
		t, ok := ParseTrust(trustName)
		if !ok {
			return nil, newErr(400, "trust must be public, trusted or private", "invalid_request")
		}
		trust = t
	}
	if h.journal != nil {
		h.journal.mu.Lock()
		for _, l := range h.journal.lines {
			if l.PlanID == p.PlanID && l.Trust != "" {
				if t, ok := ParseTrust(l.Trust); ok {
					trust = t // SECURITY: what the gateway recorded beats what a caller claims (NIST AC-4)
				}
			}
		}
		h.journal.mu.Unlock()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now().Unix()
	if _, has := h.pool[p.Model.Name]; !has && len(h.pool) >= headMaxModels {
		return nil, newErr(409, "too many models with plans", "plan_pool_full")
	}
	kept := h.pool[p.Model.Name][:0:0]
	for _, q := range h.pool[p.Model.Name] {
		if q.id == p.PlanID {
			return nil, newErr(409, "plan already approved", "plan_duplicate")
		}
		if q.exp > now-planMaxTTL { // old expired entries are dropped; recent ones stay to explain refusals
			kept = append(kept, q)
		}
	}
	if len(kept) >= headMaxPlansPerMdl {
		return nil, newErr(409, "too many plans for this model", "plan_pool_full")
	}
	h.pool[p.Model.Name] = append(kept, &headPlan{raw: raw, id: p.PlanID, trust: trust, exp: p.ExpiresAt})
	return p, nil
}

// handles reports whether model has any approved plan (even an expired one: then the request is refused, not
// routed around the distributed tier).
func (h *headDriver) handles(model string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pool[model]) > 0
}

// take picks and consumes a plan for (model, need): re-verified, unused, level at least need.
func (h *headDriver) take(model string, need Trust) (*headPlan, *apiErr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	var expired, mismatch bool
	for _, q := range h.pool[model] {
		if h.used[q.id] {
			continue
		}
		p, e := h.verifyPlan(q.raw, now.Add(headSkew)) // must outlive the request start by the skew
		if e != nil {
			if e.code == "plan_expired" {
				expired = true
			}
			continue // a pool entry that no longer verifies is never used
		}
		_ = p
		if !q.trust.Meets(need) {
			mismatch = true // SECURITY: never serve a request on a plan chosen at a lower level (NIST AC-4)
			continue
		}
		h.used[q.id] = true
		return q, nil
	}
	switch {
	case mismatch:
		return nil, newErr(403, "no approved plan for this model meets the request's trust level", "plan_trust_mismatch")
	case expired:
		return nil, newErr(503, "the approved plans for this model are expired", "plan_expired")
	}
	return nil, newErr(503, "no usable approved plan for this model", "plan_unavailable")
}

// headRequest is one routed chat.
type headRequest struct {
	Model     string
	Need      Trust
	Prompt    []byte // chatml lines: ROLE<TAB>BASE64(content)
	MaxTokens int
}

// headAnswer is the head's OK answer.
type headAnswer struct {
	Text         string
	Tokens       int
	PromptTokens int
	HitEOS       bool
}

// serve runs one request through the head process. The plan is taken (and consumed) first.
func (h *headDriver) serve(ctx context.Context, rq headRequest) (*headAnswer, *apiErr) {
	if rq.MaxTokens < 1 || rq.MaxTokens > headMaxTokens || len(rq.Prompt) == 0 || len(rq.Prompt) > headMaxPrompt {
		return nil, newErr(400, "prompt or token limit out of range for the distributed head", "invalid_request")
	}
	select {
	case <-h.run:
		defer func() { h.run <- struct{}{} }()
	case <-ctx.Done():
		return nil, newErr(503, "head driver busy", "head_driver_busy")
	}
	q, e := h.take(rq.Model, rq.Need)
	if e != nil {
		return nil, e
	}
	if e := h.ensureStarted(); e != nil {
		return nil, e
	}
	// SECURITY: a per-request deadline kills the child so a hung head cannot hold the slot (CWE-400).
	deadline := time.Duration(h.cfg.TimeoutS) * time.Second
	proc := h.cmd.Process // captured: the timer must not race with h.cmd being reset
	killProc := func() { _ = proc.Kill() }
	timer := time.AfterFunc(deadline, killProc)
	stop := context.AfterFunc(ctx, killProc) // the client left: the stream would be out of step, so restart the head
	defer func() { timer.Stop(); stop() }()

	plan := []byte(base64.StdEncoding.EncodeToString(q.raw))
	hdr := fmt.Sprintf("%s RUN %d %d %d\n", headProto, len(plan), len(rq.Prompt), rq.MaxTokens)
	var buf bytes.Buffer
	buf.WriteString(hdr)
	buf.Write(plan)
	buf.Write(rq.Prompt)
	if _, err := h.stdin.Write(buf.Bytes()); err != nil {
		return nil, h.crashed("write")
	}
	ans, perr := h.readAnswer()
	if perr != nil {
		if perr.code == "head_driver_error" || perr.code == "context_length_exceeded" { // protocol-level ERR: the head lives on and keeps its layers
			return nil, perr
		}
		return nil, h.crashed("read")
	}
	h.crashes = 0
	return ans, nil
}

// readAnswer parses one OK or ERR reply. A parse failure returns code "head_protocol" (the process is then killed).
func (h *headDriver) readAnswer() (*headAnswer, *apiErr) {
	proto := newErr(502, "the distributed head answered out of protocol", "head_protocol")
	line, err := h.out.ReadSlice('\n') // bounded by the reader's buffer size (headMaxLine+2)
	if err != nil {
		return nil, proto
	}
	f := strings.Fields(string(line))
	if len(f) < 3 || f[0] != headProto {
		return nil, proto
	}
	atoi := func(s string, max int) (int, bool) {
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 0 && n <= max && strconv.Itoa(n) == s
	}
	switch f[1] {
	case "OK":
		if len(f) != 6 {
			return nil, proto
		}
		n, ok1 := atoi(f[2], headMaxAnswer)
		tok, ok2 := atoi(f[3], 1<<20)
		pt, ok3 := atoi(f[5], 1<<20)
		if !ok1 || !ok2 || !ok3 || (f[4] != "0" && f[4] != "1") {
			return nil, proto
		}
		txt := make([]byte, n)
		if _, err := io.ReadFull(h.out, txt); err != nil {
			return nil, proto
		}
		return &headAnswer{Text: string(txt), Tokens: tok, PromptTokens: pt, HitEOS: f[4] == "1"}, nil
	case "ERR":
		if len(f) != 4 {
			return nil, proto
		}
		n, ok := atoi(f[3], 300)
		if !ok || (f[2] != "1" && f[2] != "2") {
			return nil, proto
		}
		d := make([]byte, n)
		if _, err := io.ReadFull(h.out, d); err != nil {
			return nil, proto
		}
		// SECURITY: the detail is logged as printable ASCII only and never returned to the client (CWE-117, CWE-209).
		detail := headASCII(string(d))
		h.log.Info("head driver refused a request", "class", f[2], "detail", detail)
		if headContextFull(detail) {
			// A request larger than the split model's context is the client's to fix, so it gets a 400 that names
			// the limit (PC run 2026-12-12: a plain 502 hid it). The number is the operator's own --n-ctx setting;
			// nothing from the head's detail text reaches the client (CWE-209).
			return nil, newErr(400, "prompt plus max_tokens is larger than the distributed model's context window ("+
				strconv.Itoa(headNCtx(h.cfg.Args))+" tokens); shorten the prompt or lower max_tokens", "context_length_exceeded")
		}
		return nil, newErr(502, "the distributed head could not serve this request", "head_driver_error")
	}
	return nil, proto
}

// headDefaultNCtx is the head binary's --n-ctx default (P2P-AI-Distributed/CPP stage_head.hpp StageHeadConfig).
const headDefaultNCtx = 512

// headContextFull reports whether a head ERR detail is the C++ runtime's context-size refusal
// ("session failed [ResourceExhausted]: context", "... exceeds the context size", "context full").
// Only the code tag and a fixed word are matched; the detail itself is never echoed (CWE-209).
func headContextFull(detail string) bool {
	return strings.Contains(detail, "[ResourceExhausted]") && strings.Contains(detail, "context")
}

// headNCtx is the --n-ctx value in the operator's fixed head arguments (GATEWAY_HEAD_DRIVER_ARGS), or the head's
// default. Only a whole number 16-32768 (the head's own range) is used, so the message never carries odd text.
func headNCtx(args []string) int {
	for i, a := range args {
		v := ""
		if a == "--n-ctx" && i+1 < len(args) {
			v = args[i+1]
		} else if strings.HasPrefix(a, "--n-ctx=") {
			v = strings.TrimPrefix(a, "--n-ctx=")
		}
		if v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 16 && n <= 32768 {
				return n
			}
		}
	}
	return headDefaultNCtx
}

func headASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ensureStarted starts the child when none runs, honouring the restart cap.
func (h *headDriver) ensureStarted() *apiErr {
	if h.cmd != nil {
		return nil
	}
	if h.crashes > h.cfg.MaxRestarts {
		if h.now().Sub(h.lastCrash) < time.Duration(h.cfg.CooldownS)*time.Second {
			// SECURITY: bounded restarts; a crash loop does not burn CPU or re-load a model forever (CWE-400).
			return newErr(503, "the distributed head keeps crashing; try again later", "head_driver_unavailable")
		}
		h.crashes = 0
	}
	// SECURITY: fixed argv from the operator, no shell, empty environment (CWE-78, CWE-526). The binary is
	// re-checked at every start (TOCTOU window narrowed, CWE-367).
	if err := checkHeadBinary(h.cfg.Bin, h.cfg.Allow); err != nil {
		return h.crashed("binary check")
	}
	cmd := exec.Command(h.cfg.Bin, h.cfg.Args...)
	cmd.Env = []string{}
	cmd.Stderr = io.Discard
	in, err := cmd.StdinPipe()
	if err != nil {
		return h.crashed("pipe")
	}
	outp, err := cmd.StdoutPipe()
	if err != nil {
		return h.crashed("pipe")
	}
	if err := cmd.Start(); err != nil {
		return h.crashed("start")
	}
	h.cmd, h.stdin, h.out = cmd, in, bufio.NewReaderSize(outp, headMaxLine+2)
	ready := make(chan bool, 1)
	go func() {
		line, err := h.out.ReadSlice('\n')
		f := strings.Fields(string(line))
		ready <- err == nil && len(f) == 4 && f[0] == headProto && f[1] == "READY"
	}()
	select {
	case okv := <-ready:
		if okv {
			h.log.Info("head driver started", "pid", cmd.Process.Pid)
			return nil
		}
	case <-time.After(headReadyTimeout):
	}
	return h.crashed("ready")
}

// kill stops the child (safe to call from a timer; reaping happens in crashed/Close).
func (h *headDriver) kill() {
	if c := h.cmd; c != nil && c.Process != nil {
		_ = c.Process.Kill()
	}
}

// crashed reaps the child, counts the crash and returns the client error. Caller holds run.
func (h *headDriver) crashed(where string) *apiErr {
	h.kill()
	if h.cmd != nil {
		_ = h.stdin.Close()
		_ = h.cmd.Wait()
	}
	h.cmd, h.stdin, h.out = nil, nil, nil
	h.crashes++
	h.lastCrash = h.now()
	h.log.Info("head driver stopped unexpectedly", "where", where, "consecutive", h.crashes, "max_restarts", h.cfg.MaxRestarts)
	return newErr(502, "the distributed head failed; the request was not served", "head_driver_crashed")
}

// Close stops the child at gateway shutdown: EOF on stdin ends a head cleanly; it is killed after 2 s.
func (h *headDriver) Close() {
	if h == nil {
		return
	}
	select {
	case <-h.run:
	case <-time.After(3 * time.Second):
		h.kill()
		<-h.run
	}
	if h.cmd == nil {
		h.run <- struct{}{}
		return
	}
	_ = h.stdin.Close()
	done := make(chan struct{})
	go func() { _ = h.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		h.kill()
		<-done
	}
	h.cmd = nil
	h.run <- struct{}{}
}

// chatmlPrompt renders messages as the head's chatml input. Only system/user/assistant text turns are accepted;
// anything else is refused rather than guessed (CWE-20). 1-512 turns.
func chatmlPrompt(msgs []Map) ([]byte, *apiErr) {
	var b bytes.Buffer
	n := 0
	for _, m := range msgs {
		role, _ := m["role"].(string)
		txt, isStr := m["content"].(string)
		if (role != "system" && role != "user" && role != "assistant") || !isStr || txt == "" {
			return nil, newErr(400, "the distributed head accepts only non-empty system, user and assistant text turns", "invalid_request")
		}
		b.WriteString(role + "\t" + base64.StdEncoding.EncodeToString([]byte(txt)) + "\n")
		if n++; n > 512 || b.Len() > headMaxPrompt {
			return nil, newErr(400, "conversation too long for the distributed head", "invalid_request")
		}
	}
	if n == 0 {
		return nil, newErr(400, "messages are required", "invalid_request")
	}
	return b.Bytes(), nil
}

// serveChat is the Gateway.infer hook. handled=false means the model has no approved plan: normal routing goes on.
// Called after key entitlement, trust and slot checks.
//
// PRC-G-04: a sharded-pipeline model (GATEWAY_SHARDED_PIPELINES_FILE, sharded_pipelines.go) with the
// head driver off is NOT a head-driver request: it falls through to the normal route, which plans it
// onto its head node (plan()) and signs a fresh plan per attempt (postNodeOnce -> planForRequest,
// X-P2P-Plan header). So this hook only claims the models whose plans were approved for the in-process
// head driver; a pipeline model must never be sent to Ollama or a plain node (NIST AC-3).
func (g *Gateway) serveChat(w http.ResponseWriter, r *http.Request, key *APIKey, c *Canon, trust Trust) (handled bool, e *apiErr) {
	h := g.heads
	if h == nil || !h.handles(c.Model) {
		return false, nil
	}
	if c.Stream || len(c.Tools) > 0 || len(c.Attachments) > 0 || c.WorkspaceID != "" || len(c.Files) > 0 {
		return true, newErr(400, "the distributed head serves plain non-streaming text chats only", "unsupported_for_distributed")
	}
	prompt, pe := chatmlPrompt(c.Messages)
	if pe != nil {
		return true, pe
	}
	max := 512
	if f, ok := c.Options["num_predict"].(float64); ok && f >= 1 {
		max = min(int(f), headMaxTokens)
	}
	ans, se := h.serve(r.Context(), headRequest{Model: c.Model, Need: trust, Prompt: prompt, MaxTokens: max})
	if se != nil {
		return true, se
	}
	g.Keys.RecordModel(key.ID, c.Model, ans.PromptTokens, ans.Tokens)
	res := Map{}
	if !ans.HitEOS {
		res["done_reason"] = "length"
	}
	sv := servedInfo{Model: c.Model, Tier: splitCluster, Engine: splitCluster, Paid: c.paidMicro > 0, CostMicroUSD: c.paidMicro}
	sv.setHeaders(w.Header())
	g.formatFull(w, c, ans.Text, nil, res, ans.PromptTokens, ans.Tokens, sv)
	return true, nil
}

// adminHeadPlan serves POST /v1/admin/head-driver/plans {plan_b64, trust?}. 404 when the driver is off.
func (g *Gateway) adminHeadPlan(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	k, e := g.auth(ip, r, true) // admin key only (NIST AC-3, AC-6)
	if e != nil {
		return e
	}
	if g.heads == nil {
		return newErr(404, "head driver is off", "not_found")
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	for f := range b {
		if f != "plan_b64" && f != "trust" {
			return newErr(400, "unknown field "+safeField(f), "invalid_request")
		}
	}
	pb, _ := b["plan_b64"].(string)
	tr, _ := b["trust"].(string)
	p, e := g.heads.Approve(pb, tr)
	if e != nil {
		g.log.Info("head plan refused", "key_id", k.ID, "code", e.code)
		return e
	}
	g.log.Info("head plan approved", "key_id", k.ID, "plan_id", strconv.FormatUint(p.PlanID, 10), "model", p.Model.Name, "expires_at_s", p.ExpiresAt)
	return ok(w, Map{"approved": true, "plan_id": strconv.FormatUint(p.PlanID, 10), "model": p.Model.Name, "expires_at_s": p.ExpiresAt})
}
