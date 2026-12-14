// admin_observe.go: what an operator can see of the gateway's own history on the admin page: an audit
// trail of admin changes and refused admin requests, hourly token usage for charts, and the optional
// source-address allow-list for admin API paths.
//
// Routes (admin only, see adminGuard):
//
//	GET /v1/admin/audit           newest-first admin changes and refused admin requests on this replica
//	GET /v1/admin/usage/history   hourly token and request totals (up to 7 days) with the top keys
//	GET /v1/admin/usage/summary   month totals, a year of daily totals and the tokens-saved ledger (usage_summary.go)
//
// Trust boundaries: every admin request (method, path, client address, key id and result); the client
// address is the TCP peer, never a forwarded header, so the allow-list cannot be spoofed by a client.
//
// Security controls:
//   - Audit trail: every non-GET request to an admin path is recorded with the result, and every 401/403
//     on an admin path with the address, so a changed setting or a guessing attempt leaves a record
//     (NIST AU-2, AU-3, AU-12; ASVS V7.1; CWE-778). The trail holds method, path, key id, address and
//     status only: never request bodies, key secrets, tokens or prompts (CWE-532). Two bounded rings keep
//     a flood of refused requests from pushing out the record of real changes (CWE-770).
//   - Usage history holds counters only (key id, tokens, requests), in memory, bounded (CWE-770). The daily totals
//     (usage_summary.go) hold gateway-wide counts only, no key or model names, at most usageDays days.
//   - Admin source allow-list (GATEWAY_ADMIN_ALLOW_CIDRS): when set, admin API paths answer 403 to any other
//     address before the key is checked (NIST AC-3(7), SC-7; CWE-284). It narrows access and never widens it.
//
// Persistence (opt-in): with GATEWAY_ADMIN_HISTORY_FILE the history and the trail are saved with the
// maintenance tick and at shutdown, and loaded at start. The file is written owner-only and atomically
// (writeFileAtomic), read with a size cap, and events older than GATEWAY_ADMIN_HISTORY_DAYS are dropped
// (NIST AU-4, AU-11; CWE-732, CWE-770). A damaged file is logged and ignored: this is a record, not
// state the gateway needs, so it never blocks start-up.
//
// Limits: the trail and the history are per replica. Without the file they are lost on restart; ship the
// access log for long-term records (docs/features/gateway-admin-gui.md).
package gateway

import (
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	auditChangesMax = 500 // admin changes kept
	auditDeniedMax  = 200 // refused admin requests kept
	auditPathMax    = 120 // longest path stored (the path of a refused request is client text)
	usageHours      = 168 // 7 days of hourly buckets
	usageKeysPerHr  = 64  // distinct keys per bucket before the rest count as "other"
	// usageModelsPerHr: distinct models per bucket before the rest count as "other" (top models on the desktop app's
	// Gateway overview, ported from the website, 2026-11-17). SECURITY: bounds memory and Redis fields (CWE-400).
	usageModelsPerHr = 32
	adminAllowMax    = 32 // most entries in GATEWAY_ADMIN_ALLOW_CIDRS
)

// auditEvent is one audit record.
type auditEvent struct {
	At     int64  `json:"at"`
	Kind   string `json:"kind"` // "change", "denied" or "federation"
	Method string `json:"method"`
	Path   string `json:"path"`
	KeyID  string `json:"key_id"`
	IP     string `json:"ip"`
	Status int    `json:"status"`
	// Subject is the member id for federation events (40 hex, pattern-checked); empty for admin requests.
	Subject string `json:"subject,omitempty"`
	// Replica is the gateway id that recorded the event; set only with shared state (GATEWAY_REDIS_URL).
	Replica string `json:"replica,omitempty"`
}

// auditLog is the pair of bounded rings.
type auditLog struct {
	dirty   atomic.Bool
	mu      sync.Mutex
	changes []auditEvent
	denied  []auditEvent
	fed     []auditEvent // member-initiated federation events (joined, left, refused)
}

func (a *auditLog) add(e auditEvent) {
	a.dirty.Store(true)
	a.mu.Lock()
	defer a.mu.Unlock()
	ring, max := &a.changes, auditChangesMax
	switch e.Kind {
	case "denied":
		ring, max = &a.denied, auditDeniedMax
	case "federation":
		ring, max = &a.fed, auditDeniedMax
	}
	*ring = append(*ring, e)
	if len(*ring) > max {
		*ring = append([]auditEvent(nil), (*ring)[len(*ring)-max:]...)
	}
}

// view returns up to n events of both rings, newest first.
func (a *auditLog) view(n int) []auditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	all := make([]auditEvent, 0, len(a.changes)+len(a.denied)+len(a.fed))
	all = append(all, a.changes...)
	all = append(all, a.denied...)
	all = append(all, a.fed...)
	// Insertion sort by time, newest first: both rings are already ordered, so this is a merge in practice.
	for i := 1; i < len(all); i++ {
		for j := i; j > 0 && all[j].At > all[j-1].At; j-- {
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// recordAdmin notes the result of one request when it touched an admin path: a change (non-GET that
// ran, successful or not) or a refusal (401/403). Called once per request from handle.
func (g *Gateway) recordAdmin(method, path, ip, keyID string, status int) {
	if !isAdminPath(path) {
		return
	}
	kind := ""
	switch {
	case status == 401 || status == 403:
		kind = "denied"
	case method != "GET" && method != "HEAD" && method != "OPTIONS":
		kind = "change"
	default:
		return
	}
	if len(path) > auditPathMax {
		path = path[:auditPathMax]
	}
	g.auditAdd(auditEvent{At: time.Now().Unix(), Kind: kind, Method: method, Path: path, KeyID: keyID, IP: ip, Status: status})
}

// usageHistory keeps hourly token totals.
type usageHistory struct {
	collect atomic.Bool // true with shared state: also keep deltas to flush to Redis
	pending map[int64]*usageBucket
	dirty   atomic.Bool
	mu      sync.Mutex
	buckets map[int64]*usageBucket // hour start (unix) -> totals
	// days holds gateway-wide totals per UTC day for the desktop Usage page's year heatmap (usage_summary.go).
	// SECURITY: counts only, no key or model names, at most usageDays entries (CWE-359, CWE-770).
	days map[int64]*dayTotals
}

type usageBucket struct {
	tokens, requests int64
	byKey            map[string]int64
	byModel          map[string]int64 // nil until a request names a model
}

func newUsageHistory() *usageHistory {
	return &usageHistory{buckets: map[int64]*usageBucket{}, days: map[int64]*dayTotals{}}
}

// addTo counts tokens of key id (and of model, when not empty) in b, folding keys and models past the per-bucket
// limits into "other".
func addTo(b *usageBucket, id, model string, tokens int) {
	b.tokens += int64(tokens)
	b.requests++
	if _, known := b.byKey[id]; !known && len(b.byKey) >= usageKeysPerHr {
		id = "other"
	}
	b.byKey[id] += int64(tokens)
	if model == "" {
		return
	}
	// SECURITY: the model name comes from the request; only a well-formed name is kept, anything else counts as
	// "other", so no odd text reaches the admin view, the history file or Redis (CWE-20, CWE-117).
	if !explainModelRe.MatchString(model) {
		model = "other"
	}
	if b.byModel == nil {
		b.byModel = map[string]int64{}
	}
	if _, known := b.byModel[model]; !known && len(b.byModel) >= usageModelsPerHr {
		model = "other"
	}
	b.byModel[model] += int64(tokens)
}

// add counts one finished request of key id for model (may be empty) that used tokens tokens. Safe on a nil
// receiver.
func (h *usageHistory) add(id, model string, tokens int) {
	if h == nil {
		return
	}
	h.dirty.Store(true)
	hour := time.Now().Unix() / 3600 * 3600
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.buckets[hour]
	if b == nil {
		b = &usageBucket{byKey: map[string]int64{}}
		h.buckets[hour] = b
		for t := range h.buckets { // drop buckets older than the window
			if t < hour-int64(usageHours)*3600 {
				delete(h.buckets, t)
			}
		}
	}
	addTo(b, id, model, tokens)
	h.addDay(hour, tokens) // the year view's daily totals (usage_summary.go)
	if h.collect.Load() {
		if h.pending == nil {
			h.pending = map[int64]*usageBucket{}
		}
		p := h.pending[hour]
		if p == nil {
			p = &usageBucket{byKey: map[string]int64{}}
			h.pending[hour] = p
		}
		addTo(p, id, model, tokens)
	}
}

// takePending hands over the deltas not yet flushed to Redis.
func (h *usageHistory) takePending() map[int64]*usageBucket {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.pending
	h.pending = nil
	return p
}

// restorePending puts back deltas whose flush failed, so they are retried (the window bounds them).
func (h *usageHistory) restorePending(old map[int64]*usageBucket) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending == nil {
		h.pending = map[int64]*usageBucket{}
	}
	for t, b := range old {
		p := h.pending[t]
		if p == nil {
			h.pending[t] = b
			continue
		}
		p.tokens += b.tokens
		p.requests += b.requests
		for k, v := range b.byKey {
			p.byKey[k] += v
		}
		mergeModels(p, b.byModel)
	}
}

// mergeModels adds the per-model totals of from into b.
func mergeModels(b *usageBucket, from map[string]int64) {
	if len(from) == 0 {
		return
	}
	if b.byModel == nil {
		b.byModel = map[string]int64{}
	}
	for m, v := range from {
		b.byModel[m] += v
	}
}

// view returns the last hours hourly buckets of this replica, oldest first (empty hours included), and the
// keys with the most tokens in that window.
func (h *usageHistory) view(hours int) Map {
	h.mu.Lock()
	defer h.mu.Unlock()
	return buildUsageView(hours, h.buckets, true)
}

// buildUsageView renders buckets (hour start -> totals) as the response of GET /v1/admin/usage/history.
func buildUsageView(hours int, buckets map[int64]*usageBucket, replicaOnly bool) Map {
	if hours < 1 || hours > usageHours {
		hours = usageHours
	}
	now := time.Now().Unix() / 3600 * 3600
	rows := make([]Map, 0, hours)
	perKey, perModel := map[string]int64{}, map[string]int64{}
	for i := hours - 1; i >= 0; i-- {
		t := now - int64(i)*3600
		tok, req := int64(0), int64(0)
		if b := buckets[t]; b != nil {
			tok, req = b.tokens, b.requests
			for k, v := range b.byKey {
				perKey[k] += v
			}
			for m, v := range b.byModel {
				perModel[m] += v
			}
		}
		rows = append(rows, Map{"start": t, "tokens": tok, "requests": req})
	}
	return Map{"bucket_s": 3600, "buckets": rows, "top_keys": topTen(perKey, "key_id"),
		"top_models": topTen(perModel, "model"), "replica_only": replicaOnly}
}

// topTen lists the ten names with the most tokens, most first, as {field: name, "tokens": n}.
func topTen(per map[string]int64, field string) []Map {
	top := make([]Map, 0, len(per))
	for k, v := range per {
		top = append(top, Map{field: k, "tokens": v})
	}
	for i := 1; i < len(top); i++ { // few entries: insertion sort, most tokens first, then by name (stable output)
		for j := i; j > 0 && (top[j]["tokens"].(int64) > top[j-1]["tokens"].(int64) ||
			(top[j]["tokens"].(int64) == top[j-1]["tokens"].(int64) && top[j][field].(string) < top[j-1][field].(string))); j-- {
			top[j], top[j-1] = top[j-1], top[j]
		}
	}
	if len(top) > 10 {
		top = top[:10]
	}
	return top
}

// parseAdminAllow turns GATEWAY_ADMIN_ALLOW_CIDRS entries (CIDR blocks or single addresses) into prefixes.
func parseAdminAllow(list []string) ([]netip.Prefix, error) {
	if len(list) > adminAllowMax {
		return nil, errors.New("GATEWAY_ADMIN_ALLOW_CIDRS lists at most 32 entries")
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, e := range list {
		if p, err := netip.ParsePrefix(e); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(e)
		if err != nil || strings.Contains(e, "%") {
			return nil, errors.New("GATEWAY_ADMIN_ALLOW_CIDRS must list CIDR blocks or IP addresses")
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// adminSourceAllowed reports whether ip may reach admin API paths. With no allow-list every address may
// (the key still decides). An address that does not parse is refused when a list is set (fail closed).
func (c Config) adminSourceAllowed(ip string) bool {
	if len(c.AdminAllowCIDRs) == 0 {
		return true
	}
	prefixes, err := parseAdminAllow(c.AdminAllowCIDRs)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// adminHistoryFile is the on-disk form of the usage history and the audit trail.
type adminHistoryFile struct {
	Version int                `json:"version"`
	Usage   map[int64]usageRow `json:"usage"`
	Changes []auditEvent       `json:"changes"`
	Denied  []auditEvent       `json:"denied"`
	Fed     []auditEvent       `json:"federation,omitempty"`
	// Days are the daily totals (since 2026-12-12, usage_summary.go); older files have none, older gateways ignore it.
	Days map[int64]dayRow `json:"days,omitempty"`
}

type usageRow struct {
	Tokens   int64            `json:"tokens"`
	Requests int64            `json:"requests"`
	ByKey    map[string]int64 `json:"by_key"`
	ByModel  map[string]int64 `json:"by_model,omitempty"` // since 2026-11-17; older files have none
}

const adminHistoryMaxBytes = 8 << 20 // larger files are ignored (CWE-770)

// loadAdminHistory restores the history and the trail from GATEWAY_ADMIN_HISTORY_FILE, dropping what is
// past its retention. Problems are logged and the gateway starts with empty history.
func (g *Gateway) loadAdminHistory() {
	path := g.Cfg.AdminHistoryFile
	if path == "" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("gateway: GATEWAY_ADMIN_HISTORY_FILE unreadable (%v); starting with empty admin history", err)
		}
		return
	}
	if fi.Size() > adminHistoryMaxBytes {
		log.Printf("gateway: GATEWAY_ADMIN_HISTORY_FILE is larger than %d bytes; ignoring it", adminHistoryMaxBytes)
		return
	}
	b, err := os.ReadFile(path)
	var f adminHistoryFile
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil || f.Version != 1 {
		log.Printf("gateway: GATEWAY_ADMIN_HISTORY_FILE is not valid; starting with empty admin history")
		return
	}
	now := time.Now().Unix()
	oldest := now - g.historyDays()*86400
	keep := func(in []auditEvent, max int) []auditEvent {
		out := make([]auditEvent, 0, len(in))
		for _, e := range in {
			if e.At >= oldest && e.At <= now+60 {
				e.Path = clip(e.Path, auditPathMax)
				out = append(out, e)
			}
		}
		if len(out) > max {
			out = out[len(out)-max:]
		}
		return out
	}
	g.audit.mu.Lock()
	g.audit.changes, g.audit.denied, g.audit.fed = keep(f.Changes, auditChangesMax), keep(f.Denied, auditDeniedMax), keep(f.Fed, auditDeniedMax)
	g.audit.mu.Unlock()
	h := g.usageHist
	h.mu.Lock()
	for t, r := range f.Usage {
		if t%3600 == 0 && t >= now-int64(usageHours)*3600 && t <= now && len(r.ByKey) <= usageKeysPerHr+1 &&
			len(r.ByModel) <= usageModelsPerHr+1 {
			// SECURITY: the file is ours, but a damaged or edited one must not put odd names in the view (CWE-20).
			byModel := map[string]int64{}
			for m, v := range r.ByModel {
				if (m == "other" || explainModelRe.MatchString(m)) && v >= 0 {
					byModel[m] = v
				}
			}
			h.buckets[t] = &usageBucket{tokens: r.Tokens, requests: r.Requests, byKey: r.ByKey, byModel: byModel}
		}
	}
	h.loadDays(f.Days, now)
	h.mu.Unlock()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// saveAdminHistory writes the history and the trail when they changed since the last save.
func (g *Gateway) saveAdminHistory() {
	path := g.Cfg.AdminHistoryFile
	if path == "" || (!g.audit.dirty.Load() && !g.usageHist.dirty.Load()) {
		return
	}
	g.audit.dirty.Store(false)
	g.usageHist.dirty.Store(false)
	f := adminHistoryFile{Version: 1, Usage: map[int64]usageRow{}}
	oldest := time.Now().Unix() - g.historyDays()*86400
	g.audit.mu.Lock()
	for _, e := range g.audit.changes {
		if e.At >= oldest {
			f.Changes = append(f.Changes, e)
		}
	}
	for _, e := range g.audit.denied {
		if e.At >= oldest {
			f.Denied = append(f.Denied, e)
		}
	}
	for _, e := range g.audit.fed {
		if e.At >= oldest {
			f.Fed = append(f.Fed, e)
		}
	}
	g.audit.mu.Unlock()
	g.usageHist.mu.Lock()
	for t, b := range g.usageHist.buckets {
		by := make(map[string]int64, len(b.byKey))
		for k, v := range b.byKey {
			by[k] = v
		}
		var bm map[string]int64
		if len(b.byModel) > 0 {
			bm = make(map[string]int64, len(b.byModel))
			for m, v := range b.byModel {
				bm[m] = v
			}
		}
		f.Usage[t] = usageRow{Tokens: b.tokens, Requests: b.requests, ByKey: by, ByModel: bm}
	}
	f.Days = g.usageHist.saveDays()
	g.usageHist.mu.Unlock()
	b, err := json.Marshal(f)
	if err == nil {
		err = writeFileAtomic(path, b) // owner-only temp file, fsync, rename
	}
	if err != nil {
		g.audit.dirty.Store(true) // retry on the next tick
		log.Printf("gateway: saving GATEWAY_ADMIN_HISTORY_FILE failed (%v); retrying", err)
	}
}

// historyDays is the audit retention in days; a Config built without the default gets 30.
func (g *Gateway) historyDays() int64 {
	if d := g.Cfg.AdminHistoryDays; d >= 1 && d <= 90 {
		return int64(d)
	}
	return 30
}

// recordFederation notes a member-initiated federation event (a member joined, left or was refused for
// capacity) in the admin trail. Hub administrators' own actions (approve, revoke, tokens) are already
// recorded as admin changes; federated requests are too frequent for the trail and stay in the hub log.
func (g *Gateway) recordFederation(event, member string) {
	g.auditAdd(auditEvent{At: time.Now().Unix(), Kind: "federation", Path: event, Subject: member})
}
