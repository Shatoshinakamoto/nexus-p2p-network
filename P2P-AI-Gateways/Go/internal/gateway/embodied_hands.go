package gateway

// embodied_hands.go -- remote hands and the body directory of the embodied P2P-AI network (rows EMB-43, ENW-2 and
// the gateway half of ENW-6 in docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-hands.md).
// Opt-in: GATEWAY_EMBODIED_HANDS=on (off by default; off = every route answers 404).
//
// A provider is a node owner's connector (NEXUS desktop, or the Go helper P2P-AI-Nodes/Go/embodiedhands) that dials
// OUT to the gateway, advertises what its body can do, long-polls for tasks and runs each task only after its OWN
// policy admits the signed scope (embodiedscope.Admit). The gateway relays and keeps state; it never grants anything.
//
//	provider:  POST   /v1/embodied/hands                    {node_key, os, capabilities, apps, sandboxes, devices, ttl_s}
//	anyone:    GET    /v1/embodied/bodies?capability=&app=&os=          body directory (ENW-2), menus only
//	requester: POST   /v1/embodied/hands/{hp}/tasks         {scope: {scope, sig}}   -> task (queued)
//	provider:  GET    /v1/embodied/hands/{hp}/tasks?wait_s=25          long poll; also the provider's sign of life
//	requester: POST   /v1/embodied/hands/tasks/{id}/heartbeat          keeps the lease alive (dead-man, ENW-6)
//	both:      GET    /v1/embodied/hands/tasks/{id}                    status, last heartbeat, receipt digest; read by
//	                                                                   the provider's owner while the task runs, it is
//	                                                                   the provider's sign of life too (ENW-PC-5)
//	requester: DELETE /v1/embodied/hands/tasks/{id}                    cancel
//	provider:  POST   /v1/embodied/hands/{hp}/tasks/{id}    {status, error?, receipt_digest?, steps?}  final report
//	provider:  DELETE /v1/embodied/hands/{hp}                          stop (or: no sign of life for 90 s, or ttl)
//
// Trust boundaries: the requester's scope is untrusted until the provider admits it; the gateway checks signature,
// shape, node key, advertised capability/apps/sandbox and time so obviously wrong tasks never reach a provider, but
// the provider's own policy (owner opt-in per capability) is the decision. Provider reports are untrusted claims.
//
// Security controls:
//   - opt-in (NIST CM-7); every route needs a key; providers only manage their own registrations, requesters only see
//     their own tasks (others get 404, CWE-639); the directory shows menus and node public keys, never key ids or
//     owners (CWE-359);
//   - scopes pass embodiedscope.Parse (Ed25519, canonical, menus; CWE-347, CWE-20) and must name this provider's node
//     key; one task per scope id ever (replay, CWE-294); the requester must still be inside the scope's validity;
//   - irreversible actions cannot be asked for (no such intent in the grammar, ENW-12);
//   - dead-man: a task whose requester stops sending heartbeats shows an old last_beat; the provider's executor stops
//     at the next step when its lease lapses (embodiedhands); the gateway marks unfinished tasks expired at not_after;
//   - bounded: 2 providers per key, 256 per gateway, 16 apps/devices per advert, queue 4 per provider, 4 open tasks per
//     requester key, 1,024 tasks kept, 16 KiB bodies (CWE-400, CWE-770);
//   - audit: key ids, provider and task ids, capability and status words; never scope text (NIST AU-2/AU-3, CWE-532).
//
// Dependencies: Go standard library; the node module's embodiedscope package (scope grammar, shared with providers).

import (
	"encoding/json"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

const (
	handsMaxPerKey      = 2
	handsMaxProviders   = 256
	handsMaxList        = 16
	handsQueue          = 4
	handsOpenPerKey     = 4
	handsMaxTasks       = 1024
	handsBody           = 16 << 10
	handsRegisterBody   = 320 << 10 // an advert with an executor score: 128 KiB of records, doubled by JSON quoting
	handsIdle           = 90 * time.Second
	handsDefaultTTL     = 2 * time.Hour
	handsMaxTTL         = 8 * time.Hour
	handsMaxWait        = 30 * time.Second
	handsMinBeatSpacing = time.Second
)

var (
	handsProviderPathRe = regexp.MustCompile(`^/v1/embodied/hands/(hp_[0-9a-f]{16})(/tasks(?:/(ht_[0-9a-f]{16}))?)?$`)
	handsTaskPathRe     = regexp.MustCompile(`^/v1/embodied/hands/tasks/(ht_[0-9a-f]{16})(/heartbeat)?$`)
	handsOSRe           = regexp.MustCompile(`^(windows|macos|linux|android|ios|other)(:[a-z0-9._-]{1,24})?$`)
	handsDeviceRe       = regexp.MustCompile(`^(camera|microphone|speaker|printer|scanner|robot_arm|phone|display|gpu|keyboard_mouse):[a-z0-9._-]{1,32}$`)
	handsErrWordRe      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	handsSkillRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	handsFinal          = map[string]bool{"done": true, "refused": true, "failed": true, "stopped": true}
)

// embodiedHandsOn reports whether remote hands are switched on.
func (f FabricConfig) embodiedHandsOn() bool { return f.EmbodiedHands == "on" }

func isEmbodiedHandsRoute(p string) bool {
	return p == "/v1/embodied/hands" || p == "/v1/embodied/bodies" || strings.HasPrefix(p, "/v1/embodied/hands/") ||
		strings.HasPrefix(p, "/v1/embodied/reputation/") || p == "/v1/embodied/body/signals" || p == "/v1/embodied/body/pull"
}

type handsAdvert struct {
	NodeKey      string   `json:"node_key"`
	OS           string   `json:"os"`
	Capabilities []string `json:"capabilities"`
	Apps         []string `json:"apps"`
	Sandboxes    []string `json:"sandboxes"`
	Devices      []string `json:"devices"`
	// Witness: the owner also offers to check other nodes' results against a done-criterion (ENW-5).
	Witness bool `json:"witness"`
}

type handsProvider struct {
	ID      string
	Owner   string
	Advert  handsAdvert
	Created time.Time
	Expires time.Time
	// LastPoll is when the provider last showed that it is alive: a poll for tasks, witness checks or body signals,
	// or its owner's read of a task it is running (a provider cannot poll while it works, ENW-PC-5). A provider
	// that shows nothing for handsIdle is dropped (liveLocked).
	LastPoll time.Time
	// Executor is the verified executor score of the advert, or nil (ENW-22, embodied_executor.go).
	Executor *handsExecutor
	// Present is true while the provider says its own person is using the machine (ENW-20, poll present=1).
	Present bool
	queue   []string
	notify  chan struct{}
}

type handsTask struct {
	ID        string
	Provider  string
	Requester string
	ScopeText []byte
	// Skill names what to run: a commons pack id and a skill name in it (optional). Remote hands run known skills
	// from packs the provider already trusts, never free-text goals from a stranger (OWASP LLM01).
	Pack, Skill string
	ScopeID     string
	Capability  string
	NotAfter    time.Time
	Status      string // queued, running, done, refused, failed, stopped, cancelled, expired
	Error       string
	Receipt     string
	Steps       int
	Created     time.Time
	Updated     time.Time
	LastBeat    time.Time
	// NodeKey and ProvOwner are copied at submit so reputation and witness rules still work after the provider
	// leaves (embodied_trust.go).
	NodeKey, ProvOwner string
	trust              handsTrust
}

type embodiedHands struct {
	mu        sync.Mutex
	providers map[string]*handsProvider
	tasks     map[string]*handsTask
	scopeIDs  map[string]bool
	now       func() time.Time
	// rep is the reputation book per node key and logKeys the pinned receipt-log keys (embodied_trust.go).
	rep map[string][]*repOutcome
	// receipts maps a reported receipt digest to the outcome it counts for (one task per receipt, CWE-294).
	receipts map[string]*repOutcome
	logKeys  []string
	// body relays owner-body signals (embodied_body.go, ENW-9).
	body *bodyRelay
}

func newEmbodiedHands() *embodiedHands {
	return &embodiedHands{providers: map[string]*handsProvider{}, tasks: map[string]*handsTask{}, scopeIDs: map[string]bool{}, now: time.Now}
}

// liveLocked returns the provider if it is still live, removing it otherwise.
func (h *embodiedHands) liveLocked(id string) *handsProvider {
	p := h.providers[id]
	if p == nil {
		return nil
	}
	now := h.now()
	if now.After(p.Expires) || now.Sub(p.LastPoll) > handsIdle {
		h.endProviderLocked(p, "provider_gone")
		return nil
	}
	return p
}

func (h *embodiedHands) endProviderLocked(p *handsProvider, word string) {
	delete(h.providers, p.ID)
	for _, t := range h.tasks {
		if t.Provider == p.ID && (t.Status == "queued" || t.Status == "running") {
			t.Status, t.Error, t.Updated = "stopped", word, h.now()
		}
	}
	close(p.notify)
}

// expireLocked marks unfinished tasks past their scope's end and drops the oldest finished tasks over the cap.
func (h *embodiedHands) expireLocked() {
	now := h.now()
	for _, t := range h.tasks {
		if (t.Status == "queued" || t.Status == "running") && !now.Before(t.NotAfter) {
			t.Status, t.Error, t.Updated = "expired", "scope_expired", now
		}
	}
	if len(h.tasks) <= handsMaxTasks {
		return
	}
	var done []*handsTask
	for _, t := range h.tasks {
		if t.Status != "queued" && t.Status != "running" {
			done = append(done, t)
		}
	}
	sort.Slice(done, func(i, j int) bool { return done[i].Updated.Before(done[j].Updated) })
	for _, t := range done {
		if len(h.tasks) <= handsMaxTasks {
			break
		}
		delete(h.tasks, t.ID)
	}
}

func (t *handsTask) view() Map {
	m := Map{"id": t.ID, "provider": t.Provider, "scope_id": t.ScopeID, "capability": t.Capability, "status": t.Status,
		"not_after_ms": t.NotAfter.UnixMilli(), "created_ms": t.Created.UnixMilli(), "updated_ms": t.Updated.UnixMilli(),
		"steps": t.Steps}
	if !t.LastBeat.IsZero() {
		m["last_beat_ms"] = t.LastBeat.UnixMilli()
	}
	if t.Error != "" {
		m["error"] = t.Error
	}
	if t.Receipt != "" {
		m["receipt_digest"] = t.Receipt
	}
	t.trustView(m)
	return m
}

func (p *handsProvider) view(owner bool) Map {
	m := Map{"id": p.ID, "node_key": p.Advert.NodeKey, "os": p.Advert.OS, "capabilities": p.Advert.Capabilities,
		"apps": p.Advert.Apps, "sandboxes": p.Advert.Sandboxes, "devices": p.Advert.Devices, "busy": len(p.queue) >= handsQueue,
		"witness": p.Advert.Witness, "person_present": p.Present}
	if p.Executor != nil {
		m["executor"] = p.Executor.view()
	}
	if owner {
		m["expires_ms"] = p.Expires.UnixMilli()
	}
	return m
}

// handleEmbodiedHands serves the remote-hands routes.
func (g *Gateway) handleEmbodiedHands(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.Cfg.Fabric.embodiedHandsOn() || g.hands == nil {
		return newErr(404, "remote hands are not enabled on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p, m := r.URL.Path, r.Method
	if m != http.MethodGet {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	switch {
	case p == "/v1/embodied/hands" && m == http.MethodPost:
		return g.handsRegister(w, r, k)
	case p == "/v1/embodied/bodies" && m == http.MethodGet:
		return g.handsBodies(w, r)
	}
	if r, done := g.handsTrustRoute(w, r, k, p, m); done {
		return r
	}
	if r, done := g.handsBodyRoute(w, r, k, p, m); done {
		return r
	}
	if sm := handsTaskPathRe.FindStringSubmatch(p); sm != nil {
		switch {
		case sm[2] == "/heartbeat" && m == http.MethodPost:
			return g.handsBeat(w, k, sm[1])
		case sm[2] == "" && m == http.MethodGet:
			return g.handsTaskGet(w, k, sm[1])
		case sm[2] == "" && m == http.MethodDelete:
			return g.handsCancel(w, k, sm[1])
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	sm := handsProviderPathRe.FindStringSubmatch(p)
	if sm == nil {
		return newErr(404, "not found", "not_found")
	}
	hp, sub, tid := sm[1], sm[2], sm[3]
	switch {
	case sub == "" && m == http.MethodDelete:
		return g.handsStop(w, k, hp)
	case sub == "/tasks" && m == http.MethodPost:
		return g.handsSubmit(w, r, k, hp)
	case sub == "/tasks" && m == http.MethodGet:
		return g.handsPoll(w, r, k, hp)
	case tid != "" && m == http.MethodPost:
		return g.handsReport(w, r, k, hp, tid)
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// strList reads a list of strings, each matching ok, at most max entries, no duplicates.
func handsStrList(v any, max int, ok func(string) bool) ([]string, bool) {
	l, isList := v.([]any)
	if v == nil {
		return []string{}, true
	}
	if !isList || len(l) > max {
		return nil, false
	}
	out := make([]string, 0, len(l))
	seen := map[string]bool{}
	for _, x := range l {
		s, isStr := x.(string)
		if !isStr || !ok(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out, true
}

func inMenu(menu []string) func(string) bool {
	return func(s string) bool { return containsString(menu, s) }
}

// handsRegister handles POST /v1/embodied/hands.
func (g *Gateway) handsRegister(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	// The advert may carry a benchmark bundle (ENW-22), so its body limit is larger than a task's.
	body, e := g.readBodyLimit(w, r, handsRegisterBody)
	if e != nil {
		return e
	}
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	for f := range body {
		switch f {
		case "node_key", "os", "capabilities", "apps", "sandboxes", "devices", "ttl_s", "witness", "executor_score":
		default:
			return bad("unknown field " + safeField(f))
		}
	}
	var a handsAdvert
	a.NodeKey, _ = body["node_key"].(string)
	a.OS, _ = body["os"].(string)
	// SECURITY: every advertised value comes from a menu or a strict grammar, so the directory cannot carry
	// sentences, names or addresses (CWE-20, CWE-359).
	if !commonsHex64Re.MatchString(a.NodeKey) {
		return bad("node_key must be 64 lowercase hex characters (the node's Ed25519 public key)")
	}
	if !handsOSRe.MatchString(a.OS) {
		return bad("os must be windows|macos|linux|android|ios|other, optionally :version")
	}
	var ok1, ok2, ok3, ok4 bool
	a.Capabilities, ok1 = handsStrList(body["capabilities"], len(embodiedscope.Capabilities), inMenu(embodiedscope.Capabilities))
	a.Apps, ok2 = handsStrList(body["apps"], handsMaxList, commonsAppRe.MatchString)
	a.Sandboxes, ok3 = handsStrList(body["sandboxes"], len(embodiedscope.Sandboxes), inMenu(embodiedscope.Sandboxes))
	a.Devices, ok4 = handsStrList(body["devices"], handsMaxList, handsDeviceRe.MatchString)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(a.Capabilities) == 0 || len(a.Sandboxes) == 0 {
		return bad("capabilities and sandboxes come from the embodiedscope menus (at least one each); apps and devices at most 16, no duplicates")
	}
	if v, has := body["witness"]; has {
		b, isBool := v.(bool)
		if !isBool {
			return bad("witness must be true or false")
		}
		a.Witness = b
	}
	ttl := handsDefaultTTL
	if v, has := body["ttl_s"]; has {
		f, isNum := v.(float64)
		if !isNum || f != math.Trunc(f) || f < 60 || time.Duration(f)*time.Second > handsMaxTTL {
			return bad("ttl_s must be a whole number from 60 to 28800")
		}
		ttl = time.Duration(f) * time.Second
	}
	// ENW-22: an optional executor score is verified in full here, before the hands lock (signature work).
	var exec *handsExecutor
	if v, has := body["executor_score"]; has {
		if exec, e = g.parseHandsExecutor(v, a.NodeKey); e != nil {
			return e
		}
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	mine := 0
	for id := range h.providers {
		if p := h.liveLocked(id); p != nil && p.Owner == k.ID {
			mine++
		}
	}
	if mine >= handsMaxPerKey || len(h.providers) >= handsMaxProviders {
		return newErr(429, "too many hands providers; stop one first", "provider_limit")
	}
	now := h.now()
	p := &handsProvider{ID: "hp_" + randHex(8), Owner: k.ID, Advert: a, Created: now, Expires: now.Add(ttl), LastPoll: now,
		notify: make(chan struct{}, 1), Executor: exec}
	h.providers[p.ID] = p
	log.Printf("embodied hands: key %s registered provider %s (%d capabilities)", k.ID, p.ID, len(a.Capabilities))
	send(w, 201, p.view(true), nil)
	return nil
}

// handsBodies handles GET /v1/embodied/bodies (ENW-2 body directory).
func (g *Gateway) handsBodies(w http.ResponseWriter, r *http.Request) *apiErr {
	q := r.URL.Query()
	capF, appF, osF := q.Get("capability"), q.Get("app"), q.Get("os")
	if (capF != "" && !containsString(embodiedscope.Capabilities, capF)) || (appF != "" && !commonsAppRe.MatchString(appF)) ||
		(osF != "" && !handsOSRe.MatchString(osF)) {
		return newErr(400, "bad filter", "invalid_request")
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []Map{}
	for id := range h.providers {
		p := h.liveLocked(id)
		if p == nil {
			continue
		}
		if (capF != "" && !containsString(p.Advert.Capabilities, capF)) || (appF != "" && !containsString(p.Advert.Apps, appF)) ||
			(osF != "" && p.Advert.OS != osF && !strings.HasPrefix(p.Advert.OS, osF+":")) {
			continue
		}
		v := p.view(false)
		v["reputation"] = h.reputationLocked(p.Advert.NodeKey)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
	return ok(w, Map{"object": "list", "data": out})
}

// handsOwned returns a live provider owned by k, or 404 (CWE-639).
func (g *Gateway) handsOwnedLocked(k *APIKey, id string) (*handsProvider, *apiErr) {
	p := g.hands.liveLocked(id)
	if p == nil || p.Owner != k.ID {
		return nil, newErr(404, "no such hands provider", "not_found")
	}
	return p, nil
}

func (g *Gateway) handsStop(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	p, e := g.handsOwnedLocked(k, id)
	if e != nil {
		return e
	}
	h.endProviderLocked(p, "provider_stopped")
	log.Printf("embodied hands: key %s stopped provider %s", k.ID, id)
	return ok(w, Map{"id": id, "stopped": true})
}

// handsSubmit handles POST /v1/embodied/hands/{hp}/tasks {scope}.
func (g *Gateway) handsSubmit(w http.ResponseWriter, r *http.Request, k *APIKey, hp string) *apiErr {
	body, e := g.readBodyLimit(w, r, handsBody)
	if e != nil {
		return e
	}
	for f := range body {
		if f != "scope" && f != "task" && f != "min_score" {
			return newErr(400, "body must be {scope: {scope, sig}, task?: {pack, skill}, min_score?: {...}}", "invalid_request")
		}
	}
	if body["scope"] == nil {
		return newErr(400, "body must be {scope: {scope, sig}, task?: {pack, skill}, min_score?: {...}}", "invalid_request")
	}
	// ENW-22: an optional minimum benchmark score for the provider's executor model. SECURITY: never ignored
	// silently: with the switch off the task is refused, not queued unchecked (CWE-636).
	var floor *scoreFloor
	if v, has := body["min_score"]; has {
		if !g.hostRules().on {
			return newErr(400, "min_score is not enabled on this gateway", "min_score_off")
		}
		f, err := parseScoreFloor(v)
		if err != nil {
			return newErr(400, err.Error(), "invalid_request")
		}
		floor = f
	}
	// SECURITY: the optional task is a pack id and a skill name in fixed patterns, never free text (CWE-20, LLM01).
	var pack, skill string
	if tv, has := body["task"]; has {
		tm, isMap := tv.(Map)
		pack, _ = tm["pack"].(string)
		skill, _ = tm["skill"].(string)
		if !isMap || len(tm) != 2 || !commonsPathRe.MatchString("/v1/embodied/packs/"+pack) || !handsSkillRe.MatchString(skill) {
			return newErr(400, "task must be {pack: pk_<32 hex>, skill: 1-64 of a-z 0-9 _ . -}", "invalid_request")
		}
	}
	raw, err := json.Marshal(body["scope"])
	if err != nil {
		return newErr(400, "bad scope", "invalid_request")
	}
	// SECURITY: signature and grammar checked before anything is queued (CWE-347, CWE-20).
	s, err := embodiedscope.Parse(raw)
	if err != nil {
		return newErr(400, "the scope is malformed or its signature is wrong", "bad_scope")
	}
	h := g.hands
	if floor != nil {
		// The check reads the node registry and the benchmark queue, so it runs outside the hands lock. The
		// executor score never changes after registration, and provider ids are never reused.
		h.mu.Lock()
		var exec *handsExecutor
		p := h.liveLocked(hp)
		if p != nil {
			exec = p.Executor
		}
		h.mu.Unlock()
		// An unknown provider falls through to the 404 below.
		if _, why := g.handsScoreCheck(exec, floor); p != nil && why != "" {
			return newErr(409, "that body's executor does not meet min_score ("+why+")", "score_not_met")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked()
	p := h.liveLocked(hp)
	if p == nil {
		return newErr(404, "no such hands provider", "not_found")
	}
	// ENW-20 people first: the provider's own person is using the machine; say so now instead of queueing a
	// task the provider would refuse. Not an error of the requester's and not counted against the provider.
	if p.Present {
		return newErr(409, "the person at that machine is using it right now; try again later or pick another body", "person_present")
	}
	now := h.now()
	switch {
	case s.Node != p.Advert.NodeKey:
		return newErr(400, "the scope names another node", "not_for_this_node")
	case !containsString(p.Advert.Capabilities, s.Capability) || !containsString(p.Advert.Sandboxes, s.Sandbox):
		return newErr(400, "this provider does not offer that capability or sandbox", "not_offered")
	case !now.Before(time.UnixMilli(s.NotAfter)):
		return newErr(400, "the scope has expired", "scope_expired")
	}
	for _, a := range s.Apps {
		if !containsString(p.Advert.Apps, a) {
			return newErr(400, "this provider does not offer that app", "not_offered")
		}
	}
	// SECURITY: one task per scope id, ever (replay, CWE-294).
	if h.scopeIDs[s.ID] {
		return newErr(409, "this scope was already submitted", "scope_used")
	}
	open := 0
	for _, t := range h.tasks {
		if t.Requester == k.ID && (t.Status == "queued" || t.Status == "running") {
			open++
		}
	}
	if open >= handsOpenPerKey {
		return newErr(429, "at most 4 open remote-hands tasks per key", "task_limit")
	}
	if len(p.queue) >= handsQueue {
		return newErr(429, "this provider is busy", "provider_busy")
	}
	t := &handsTask{ID: "ht_" + randHex(8), Provider: p.ID, Requester: k.ID, ScopeText: raw, ScopeID: s.ID, Pack: pack, Skill: skill,
		NodeKey: p.Advert.NodeKey, ProvOwner: p.Owner,
		Capability: s.Capability, NotAfter: time.UnixMilli(s.NotAfter), Status: "queued", Created: now, Updated: now, LastBeat: now}
	if len(h.scopeIDs) > 100_000 {
		h.scopeIDs = map[string]bool{} // bounded; scopes live at most 30 minutes, so old ids cannot come back valid
	}
	h.scopeIDs[s.ID] = true
	h.tasks[t.ID] = t
	p.queue = append(p.queue, t.ID)
	select {
	case p.notify <- struct{}{}:
	default:
	}
	log.Printf("embodied hands: key %s queued task %s on %s (%s)", k.ID, t.ID, p.ID, s.Capability)
	send(w, 201, t.view(), nil)
	return nil
}

// handsPoll handles GET /v1/embodied/hands/{hp}/tasks?wait_s= (provider long poll).
func (g *Gateway) handsPoll(w http.ResponseWriter, r *http.Request, k *APIKey, hp string) *apiErr {
	wait := 25 * time.Second
	if v := r.URL.Query().Get("wait_s"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || time.Duration(n)*time.Second > handsMaxWait {
			return newErr(400, "wait_s must be a whole number from 0 to 30", "invalid_request")
		}
		wait = time.Duration(n) * time.Second
	}
	// ENW-20: present=1|0 says whether the provider's own person is using the machine. Absent = unchanged
	// (older providers). SECURITY: two fixed values only (CWE-20).
	present := r.URL.Query().Get("present")
	if present != "" && present != "0" && present != "1" {
		return newErr(400, "present must be 0 or 1", "invalid_request")
	}
	h := g.hands
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		h.mu.Lock()
		h.expireLocked()
		p, e := g.handsOwnedLocked(k, hp)
		if e != nil {
			h.mu.Unlock()
			return e
		}
		p.LastPoll = h.now()
		if present != "" {
			p.Present = present == "1"
		}
		data := []Map{}
		rest := p.queue[:0]
		for _, id := range p.queue {
			t := h.tasks[id]
			if t == nil || t.Status != "queued" {
				continue
			}
			t.Status, t.Updated = "running", h.now()
			v := t.view()
			v["scope"] = json.RawMessage(t.ScopeText)
			if t.Skill != "" {
				v["task"] = Map{"pack": t.Pack, "skill": t.Skill}
			}
			data = append(data, v)
		}
		p.queue = rest
		notify := p.notify
		h.mu.Unlock()
		if len(data) > 0 {
			return ok(w, Map{"object": "list", "data": data})
		}
		select {
		case _, open := <-notify:
			if !open {
				return newErr(404, "no such hands provider", "not_found")
			}
		case <-deadline.C:
			return ok(w, Map{"object": "list", "data": []Map{}})
		case <-r.Context().Done():
			return nil
		}
	}
}

// handsReport handles POST /v1/embodied/hands/{hp}/tasks/{id} (provider's final report).
func (g *Gateway) handsReport(w http.ResponseWriter, r *http.Request, k *APIKey, hp, tid string) *apiErr {
	body, e := g.readBodyLimit(w, r, 4<<10)
	if e != nil {
		return e
	}
	for f := range body {
		switch f {
		case "status", "error", "receipt_digest", "steps", "rehearsal":
		default:
			return newErr(400, "unknown field "+safeField(f), "invalid_request")
		}
	}
	st, _ := body["status"].(string)
	errW, _ := body["error"].(string)
	rec, _ := body["receipt_digest"].(string)
	steps, okSteps := wholeCount(body["steps"])
	// SECURITY: fixed words, a 64-hex digest and a bounded count only (CWE-20, CWE-117).
	if !handsFinal[st] || (errW != "" && !handsErrWordRe.MatchString(errW)) || (rec != "" && !commonsHex64Re.MatchString(rec)) || !okSteps || steps > 200 {
		return newErr(400, "status must be done|refused|failed|stopped; error a short word; receipt_digest 64 hex; steps 0-200", "invalid_request")
	}
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked()
	if _, e := g.handsOwnedLocked(k, hp); e != nil {
		return e
	}
	t := h.tasks[tid]
	if t == nil || t.Provider != hp {
		return newErr(404, "no such task", "not_found")
	}
	if t.Status != "running" {
		return newErr(409, "the task is not running (it may have been cancelled or expired)", "not_running")
	}
	// ENW-15: a physical task's "done" needs a passing simulator rehearsal named in the report.
	reh, e := handsRehearsalFrom(body["rehearsal"], t.Capability, st)
	if e != nil {
		return e
	}
	// SECURITY: one receipt counts for one task, whichever machine names it (CWE-294, ENW-27: the same rule and
	// the same moment as NXDB's reputation book, which refuses the outcome). Without this a provider could name one
	// receipt for every task. The task stays running; the provider reports again with its own receipt or as failed.
	if st == "done" && rec != "" && h.receipts[rec] != nil {
		return newErr(409, "this receipt already counts for another task", "receipt_reused")
	}
	t.Status, t.Error, t.Receipt, t.Steps, t.Updated = st, errW, rec, steps, h.now()
	t.trust.Rehearsal = reh
	h.recordOutcomeLocked(t)
	if o := t.trust.outcome; o != nil && st == "done" && rec != "" {
		if h.receipts == nil {
			h.receipts = map[string]*repOutcome{}
		}
		o.Receipt, h.receipts[rec] = rec, o // dropped with the outcome (forgetReceipts)
	}
	log.Printf("embodied hands: provider %s reported task %s %s", hp, tid, st)
	return ok(w, t.view())
}

// handsTaskFor returns a task visible to k: its requester, or the owner of its provider. Others get 404 (CWE-639).
func (g *Gateway) handsTaskForLocked(k *APIKey, tid string) (*handsTask, bool, *apiErr) {
	h := g.hands
	h.expireLocked()
	t := h.tasks[tid]
	if t == nil {
		return nil, false, newErr(404, "no such task", "not_found")
	}
	// ENW-PC-5: bring the task up to date before anyone reads or changes it. A provider that was silent for too
	// long is dropped here and its open tasks end as stopped / provider_gone. Before, that only happened when
	// somebody listed bodies, submitted or polled, so whether a requester saw a dead task as "running" depended on
	// what other callers did. The rule itself (handsIdle, ttl) is unchanged.
	h.liveLocked(t.Provider)
	if t.Requester == k.ID {
		return t, true, nil
	}
	if p := h.providers[t.Provider]; p != nil && p.Owner == k.ID {
		return t, false, nil
	}
	return nil, false, newErr(404, "no such task", "not_found")
}

// handsTaskGet handles GET /v1/embodied/hands/tasks/{id}: the task as its requester or the owner of its provider
// may see it (others get 404, CWE-639).
//
// ENW-PC-5: read by the key that owns the provider while that provider runs the task, it also counts as the
// provider's sign of life. A provider cannot poll while it works (a poll would hand it the next task), and the PC
// check lost a finished 171 s task to the 90 s idle rule. The provider helper reads its task before every step and
// between steps (embodiedhands, watch.go), so a working provider is never silent for long.
//
// Security: nothing new is granted. Only the key that owns the provider counts, only for a task that provider is
// running right now, and that key could keep the registration alive by polling anyway. A requester's read never
// counts, a finished task never counts, and the registration's own end (ttl_s) is not moved, so a registration
// still ends when its owner said it would (CWE-613).
func (g *Gateway) handsTaskGet(w http.ResponseWriter, k *APIKey, tid string) *apiErr {
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	t, _, e := g.handsTaskForLocked(k, tid)
	if e != nil {
		return e
	}
	// handsTaskForLocked has just dropped the provider if it was silent for too long, so a provider found here is live.
	if p := h.providers[t.Provider]; p != nil && p.Owner == k.ID && t.Status == "running" {
		p.LastPoll = h.now()
	}
	return ok(w, t.view())
}

// handsBeat handles the requester's heartbeat (dead-man, ENW-6).
func (g *Gateway) handsBeat(w http.ResponseWriter, k *APIKey, tid string) *apiErr {
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	t, isReq, e := g.handsTaskForLocked(k, tid)
	if e != nil || !isReq {
		return newErr(404, "no such task", "not_found")
	}
	if t.Status != "queued" && t.Status != "running" {
		return newErr(409, "the task has ended", "task_ended")
	}
	now := h.now()
	if now.Sub(t.LastBeat) >= handsMinBeatSpacing {
		t.LastBeat = now
	}
	return ok(w, t.view())
}

// handsCancel handles DELETE by the requester.
func (g *Gateway) handsCancel(w http.ResponseWriter, k *APIKey, tid string) *apiErr {
	h := g.hands
	h.mu.Lock()
	defer h.mu.Unlock()
	t, isReq, e := g.handsTaskForLocked(k, tid)
	if e != nil || !isReq {
		return newErr(404, "no such task", "not_found")
	}
	if t.Status == "queued" || t.Status == "running" {
		t.Status, t.Error, t.Updated = "cancelled", "cancelled_by_requester", h.now()
		log.Printf("embodied hands: key %s cancelled task %s", k.ID, tid)
	}
	return ok(w, t.view())
}
