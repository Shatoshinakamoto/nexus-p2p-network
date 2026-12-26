package gateway

// routing_combos.go — ADR-039 M9 (plan section 5b.2): runs a request whose model is "combo:<name>" or "combo:auto"
// through the owner's routing setup (routing_setup.go).
//
// How a combo request runs:
//  1. Pick the chain of combos: the named one, or for "combo:auto" the pool picker's answer (rules, "nexus first",
//     or the local decision model of M10 with the rules under its confidence line).
//  2. For each combo: check its budget, apply RTK if the combo has it (routing_rtk.go), then try its models in order.
//     Each try is a normal inference (Gateway.infer) with two gateway-built additions on the request: a node filter
//     (pool + tiers) and a usage hook (token budget). The filter runs AFTER plan() and every trust, approval,
//     licence, requirement and federation filter, so it can only drop or reorder nodes those already allowed.
//  3. A try that fails BEFORE anything was written to the client (no capacity, model unknown, node error, timeout)
//     moves on to the next model, then the next combo. Once the first byte of an answer went out there is no
//     fallback (the answer would be mixed from two models).
//
// Node tiers: "own" = nodes the owner enrolled with the token (and every non-open node), "slot" = tokenless nodes in
// Dev-Orchestrator slots (open enrollment), "standby" = nodes on the standby list or reporting standby for this
// upstream. Pools: the ollama setup only reaches plain-Ollama nodes (EnginePool "ollama"); the nexus setup only
// NEXUS nodes (EnginePool "nexus" or "mixed", i.e. nexus-proxy, nexus-native and swarm entry nodes). Tools-only
// nodes are never in either.
//
// Inputs / trust boundary: the client's request (untrusted) and the owner's setup. Outputs: the normal inference
// answer plus X-P2P-Combo / X-P2P-Combo-Model headers (names from the owner's setup, allow-listed).
// Security controls:
//   - narrowing only (NIST AC-4, AC-6, CWE-863): nodes come from plan(); the filter removes or reorders; a combo with
//     no node in its pool and tiers never provisions a model on another node (infer skips provisioning);
//   - entitlement (CWE-639): every model of a combo is checked with key.MayUse; models the key may not use are
//     skipped, and a combo with none answers like an unknown model;
//   - budgets (NIST SC-5, CWE-770): per-combo request-per-minute and token-per-hour limits on top of the per-key
//     limits; bounded state (one entry per combo name, reset when the setup changes);
//   - no prompt text in logs or answers (CWE-532); the dry run shows counts, combo names, node names and tiers to
//     admin keys only.
// Dependencies: Go standard library only.

import (
	"bufio"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- budgets

// comboBudget is one combo's usage: request times in the last minute (bounded by its limit) and tokens this hour.
type comboBudget struct {
	reqs      []time.Time
	hourStart time.Time
	tokens    int64
}

// comboBudgets holds every combo's budget. Bounded: one entry per combo name of the live setup.
type comboBudgets struct {
	mu sync.Mutex
	m  map[string]*comboBudget
}

func newComboBudgets() *comboBudgets { return &comboBudgets{m: map[string]*comboBudget{}} }

// reset drops all usage (called when the setup changes, so removed combos free their memory).
func (b *comboBudgets) reset() {
	b.mu.Lock()
	b.m = map[string]*comboBudget{}
	b.mu.Unlock()
}

func (b *comboBudgets) entryLocked(name string, now time.Time) *comboBudget {
	e := b.m[name]
	if e == nil {
		if len(b.m) >= 2*routingMaxCombos { // SECURITY: bounded (CWE-770); names come from the setup only
			b.m = map[string]*comboBudget{}
		}
		e = &comboBudget{hourStart: now}
		b.m[name] = e
	}
	if now.Sub(e.hourStart) >= time.Hour {
		e.hourStart, e.tokens = now, 0
	}
	return e
}

// allow reports whether combo c may take one more request now, and records it when it may.
func (b *comboBudgets) allow(c *RoutingCombo, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entryLocked(c.Name, now)
	if c.MaxTokensPerHour > 0 && e.tokens >= c.MaxTokensPerHour {
		return false
	}
	if c.MaxRequestsPerMinute > 0 {
		cut := now.Add(-time.Minute)
		k := 0
		for _, t := range e.reqs {
			if t.After(cut) {
				e.reqs[k] = t
				k++
			}
		}
		e.reqs = e.reqs[:k]
		if len(e.reqs) >= c.MaxRequestsPerMinute {
			return false
		}
		e.reqs = append(e.reqs, now)
	}
	return true
}

// addTokens counts n tokens against the combo's hourly budget.
func (b *comboBudgets) addTokens(name string, n int64, now time.Time) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.entryLocked(name, now).tokens += n
	b.mu.Unlock()
}

// status lists the usage per combo (admin view).
func (b *comboBudgets) status() []Map {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	out := make([]Map, 0, len(b.m))
	for n, e := range b.m {
		recent := 0
		for _, t := range e.reqs {
			if now.Sub(t) < time.Minute {
				recent++
			}
		}
		out = append(out, Map{"combo": n, "requests_last_minute": recent, "tokens_this_hour": e.tokens})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["combo"].(string) < out[j]["combo"].(string) })
	return out
}

// ---------------------------------------------------------------- pools and tiers

// routeTier is the node's routing tier for combos: standby, slot or own.
func (r *Registry) routeTier(n *Node) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case n.orchOverflow || (n.upKnown && n.upStandby):
		return routeTierStandby
	case n.openEnrolled:
		return routeTierSlot
	}
	return routeTierOwn
}

// inRoutingPool reports whether n belongs to the setup pool (poolOllama or poolNexus).
func inRoutingPool(n *Node, pool string) bool {
	switch n.EnginePool() {
	case poolOllama:
		return pool == poolOllama
	case poolNexus, poolMixed:
		return pool == poolNexus
	}
	return false // tools-only nodes hold no model
}

// comboFilter returns the node filter of one combo: keep nodes of its pool whose tier it lists, ordered by the
// combo's tier preference (stable, so the scheduler's order holds inside a tier).
//
// Security: it never adds a node, so routing can only narrow (NIST AC-4).
func (g *Gateway) comboFilter(ref comboRef) func([]*Node) []*Node {
	rank := map[string]int{}
	for i, t := range ref.combo.Tiers {
		rank[t] = i
	}
	return func(ns []*Node) []*Node {
		type tn struct {
			n *Node
			r int
		}
		kept := make([]tn, 0, len(ns))
		for _, n := range ns {
			if !inRoutingPool(n, ref.pool) {
				continue
			}
			if r, ok := rank[g.Reg.routeTier(n)]; ok {
				kept = append(kept, tn{n, r})
			}
		}
		sort.SliceStable(kept, func(i, j int) bool { return kept[i].r < kept[j].r })
		out := make([]*Node, len(kept))
		for i, k := range kept {
			out[i] = k.n
		}
		return out
	}
}

// ---------------------------------------------------------------- picker

// pickByRules returns the combo the picker's rules choose for c, and why.
func pickByRules(s *RoutingSetup, c *Canon) (comboRef, string) {
	toks := EstimateTokens(msgText(c.Messages))
	tools := len(c.Tools) > 0
	for i, r := range s.Picker.Rules {
		if r.HasTools != nil && *r.HasTools != tools {
			continue
		}
		if r.MinPromptTokens > 0 && toks < r.MinPromptTokens {
			continue
		}
		if r.MaxPromptTokens > 0 && toks > r.MaxPromptTokens {
			continue
		}
		if ref, ok := s.find(r.Combo); ok {
			return ref, "picker rule " + itoa(i+1) + " matched"
		}
	}
	ref, _ := s.find(s.Picker.Default)
	return ref, "no picker rule matched; default combo"
}

// pickChain returns the combos to try for "combo:auto", why, and the decision model's answer (nil when unused).
func (g *Gateway) pickChain(r *http.Request, st *routingStore, s *RoutingSetup, c *Canon) ([]comboRef, []string, Map) {
	var why []string
	var dec Map
	first, reason := pickByRules(s, c)
	switch s.Picker.Mode {
	case "decision":
		if d := st.decider(); d != nil {
			ans := d.pickCombo(r.Context(), s, c)
			dec = ans.view()
			if ans.ok {
				first, reason = ans.ref, "decision model chose it ("+ans.model+")"
			} else {
				reason = "decision model not used (" + ans.why + "); " + reason
			}
		}
	case "nexus-first":
		nx, _ := s.find(s.Picker.NexusCombo)
		why = append(why, "nexus-first: "+nx.combo.Name+" is tried first")
		chain := []comboRef{nx}
		if first.combo != nil && first.combo.Name != nx.combo.Name {
			chain = append(chain, first)
			why = append(why, "then "+first.combo.Name+": "+reason)
		}
		return chain, why, dec
	}
	if first.combo == nil {
		return nil, append(why, "no combos in the setup"), dec
	}
	return []comboRef{first}, append(why, first.combo.Name+": "+reason), dec
}

// resolveCombos returns the chain for a "combo:" model, or an error that looks like an unknown model.
func (g *Gateway) resolveCombos(r *http.Request, c *Canon) (*routingStore, []comboRef, []string, Map, *apiErr) {
	st := g.routingStoreOf()
	if st == nil {
		return nil, nil, nil, nil, errModelNotFound()
	}
	s := st.current()
	name := strings.TrimPrefix(c.Model, routingComboPrefix)
	if name == routingAutoCombo {
		chain, why, dec := g.pickChain(r, st, s, c)
		if len(chain) == 0 {
			return nil, nil, nil, nil, errModelNotFound()
		}
		return st, chain, why, dec, nil
	}
	ref, ok := s.find(name)
	if !ok {
		return nil, nil, nil, nil, errModelNotFound() // SECURITY: same answer as any unknown model (CWE-204)
	}
	return st, []comboRef{ref}, []string{name + ": named by the request"}, nil, nil
}

// ---------------------------------------------------------------- execution

// trackWriter notes whether anything reached the client, so a failed try can fall back only before that.
type trackWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackWriter) WriteHeader(code int) { t.wrote = true; t.ResponseWriter.WriteHeader(code) }
func (t *trackWriter) Write(b []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(b)
}
func (t *trackWriter) Flush() {
	if f, ok := t.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (t *trackWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// Hijack is never used by inference; refuse it rather than pass a raw connection through.
func (t *trackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, http.ErrNotSupported
}

// comboFallback reports whether a failed try may move on to the next model: the model or capacity was missing, or a
// node failed or timed out. Request errors (400), auth (401/403) and per-key limits (429) end the request.
func comboFallback(e *apiErr) bool {
	switch e.status {
	case 404:
		return e.code == "model_not_found"
	case 502, 504:
		return true
	case 503:
		return e.code != "overloaded"
	}
	return false
}

// inferCombo runs a "combo:" request (see the file header).
func (g *Gateway) inferCombo(w http.ResponseWriter, r *http.Request, key *APIKey, c *Canon) *apiErr {
	st, chain, _, _, e := g.resolveCombos(r, c)
	if e != nil {
		return e
	}
	tw := &trackWriter{ResponseWriter: w}
	setup := st.current()
	var last *apiErr
	for _, ref := range chain {
		combo := ref.combo
		if !st.budget.allow(combo, time.Now()) {
			last = newErr(429, "this combo's budget is used up for now", "combo_budget")
			last.retry = 30
			continue
		}
		msgs := c.Messages
		if combo.RTK {
			var saved int
			msgs, saved = rtkCompress(msgs, combo.RTKMaxToolChars)
			if saved > 0 {
				w.Header().Set("X-P2P-RTK-Saved", itoa(saved))
			}
		}
		for _, m := range combo.Models {
			// SECURITY: a key limited to some models may only reach those through a combo too (CWE-639).
			if !key.MayUse(m) {
				continue
			}
			try := *c
			try.Model, try.Messages = m, msgs
			if le := g.checkModelLicence(&try, m); le != nil {
				if last == nil || le.status == 403 {
					last = le
				}
				continue
			}
			try.Options = cloneMap(c.Options)
			try.routeFilter = g.comboFilter(ref)
			sid := ""
			if ref.pool == poolNexus && c.nexusInject && c.Stream && setup.Nexus.InjectRelay {
				// ADR-039 M9 injection relay (routing_inject.go): only inject-capable attached nodes, and the client
				// learns the session before the first byte.
				var ok bool
				if sid, ok = g.injects().open(key.ID, setup.Nexus.AllowRestart); !ok {
					e := newErr(503, "too many injectable streams are open", "overloaded")
					e.retry = 2
					return e
				}
				base := try.routeFilter
				try.routeFilter = func(ns []*Node) []*Node {
					out := []*Node{}
					for _, n := range base(ns) {
						if injectCapable(n) {
							out = append(out, n)
						}
					}
					return out
				}
				try.injectSID = sid
				w.Header().Set("X-P2P-Nexus-Session", sid)
				w.Header().Set("X-P2P-Nexus-Inject-Url", injectRoutePrefix+sid+"/inject")
			} else {
				w.Header().Del("X-P2P-Nexus-Session")
				w.Header().Del("X-P2P-Nexus-Inject-Url")
			}
			name := combo.Name
			try.onUsage = func(p, k int) { st.budget.addTokens(name, int64(p+k), time.Now()) }
			w.Header().Set("X-P2P-Combo", combo.Name)
			w.Header().Set("X-P2P-Combo-Model", m)
			e := g.infer(tw, r, key, &try)
			if sid != "" {
				g.injects().close(sid) // the stream has ended (or never started)
			}
			if e == nil || tw.wrote || !comboFallback(e) {
				return e
			}
			last = e
		}
	}
	if last == nil {
		return errModelNotFound()
	}
	return last
}

// cloneMap returns a shallow copy of m (nil stays nil).
func cloneMap(m Map) Map {
	if m == nil {
		return nil
	}
	out := make(Map, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------- dry run

// handleRoutingDryRun answers POST /v1/admin/routing/dry-run: where a request would go and why, without running it.
// Body: {"model": "combo:<name>" | "combo:auto", "messages": [...], "tools": [...], "trust": "public|trusted|private"}.
// adminGuard checked the key before dispatch.
func (g *Gateway) handleRoutingDryRun(w http.ResponseWriter, r *http.Request) *apiErr {
	if g.routingStoreOf() == nil {
		return newErr(404, "no routing setup on this gateway (set GATEWAY_ROUTING_SETUP_FILE)", "not_found")
	}
	if r.Method != http.MethodPost {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	trust := TrustPublic
	if v, ok := b["trust"]; ok {
		s, _ := v.(string)
		t, good := ParseTrust(s)
		if !good {
			return newErr(400, "trust must be private, trusted or public", "invalid_request")
		}
		trust = t
	}
	delete(b, "trust")
	p2pPol, le := extractP2PLicense(b)
	if le != nil {
		return le
	}
	c, e := parseOpenAI(b)
	if e != nil {
		return e
	}
	if le := g.applyRequestLicence(r, nil, b, p2pPol, c); le != nil {
		return le
	}
	if !strings.HasPrefix(c.Model, routingComboPrefix) {
		return newErr(400, "model must be combo:<name> or combo:auto", "invalid_request")
	}
	st, chain, why, dec, e := g.resolveCombos(r, c)
	if e != nil {
		return e
	}
	out := []Map{}
	for _, ref := range chain {
		msgs := c.Messages
		saved := 0
		if ref.combo.RTK {
			msgs, saved = rtkCompress(msgs, ref.combo.RTKMaxToolChars)
		}
		filter := g.comboFilter(ref)
		models := []Map{}
		for _, m := range ref.combo.Models {
			try := *c
			try.Model, try.Messages = m, msgs
			if le := g.checkModelLicence(&try, m); le != nil {
				models = append(models, Map{"model": m, "planned": 0, "eligible": 0, "licence_refused": le.code})
				continue
			}
			finals, _ := g.plan(&try, g.Cfg.RoutingMode, "", trust)
			kept := filter(finals)
			row := Map{"model": m, "planned": len(finals), "eligible": len(kept)}
			if len(kept) > 0 {
				row["first"] = Map{"node": kept[0].Name, "tier": g.Reg.routeTier(kept[0]), "engine_pool": kept[0].EnginePool()}
			}
			models = append(models, row)
		}
		out = append(out, Map{"combo": ref.combo.Name, "pool": ref.pool, "tiers": ref.combo.Tiers, "rtk_saved_chars": saved,
			"budget_ok": st.budget.peek(ref.combo, time.Now()), "models": models})
	}
	res := Map{"chain": out, "why": why, "trust": trust.String()}
	if dec != nil {
		res["decider"] = dec
	}
	send(w, 200, res, nil)
	return nil
}

// peek reports whether combo c has budget left now, without recording a request.
func (b *comboBudgets) peek(c *RoutingCombo, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.m[c.Name]
	if e == nil {
		return true
	}
	if c.MaxTokensPerHour > 0 && now.Sub(e.hourStart) < time.Hour && e.tokens >= c.MaxTokensPerHour {
		return false
	}
	if c.MaxRequestsPerMinute > 0 {
		n := 0
		for _, t := range e.reqs {
			if now.Sub(t) < time.Minute {
				n++
			}
		}
		return n < c.MaxRequestsPerMinute
	}
	return true
}
