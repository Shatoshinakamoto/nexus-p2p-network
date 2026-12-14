package gateway

// reach_stats.go — operator statistics for the connectivity services this gateway runs for others (ADR-026 design
// section 4.9 "For relay and rendezvous operators: tunnels held, connections and bytes per gateway, quota hits";
// thread "Finish remaining cloud roadmap items", B3c, 2026-12-07).
//
// Purpose: the in-process volunteer relay (GATEWAY_REACH_RELAY_OFFER, reach_relay_offer.go) and the HTTPS rendezvous
// (GATEWAY_REACH_RENDEZVOUS, reach_rendezvous.go) already log one fixed-format line per event
// ("reach relay kind=dial gateway=<id> outcome=ok bytes_up=.. bytes_down=.."). This file taps those lines on their way
// to the log and keeps counters, so an operator can see what the service carries without reading logs:
// GET /v1/admin/reach/stats (admin, admin_observe).
//
// Inputs / trust boundaries: log lines produced by this process's own relay and rendezvous code (their values come
// from untrusted peers, so every field is re-checked against an allow-list here). Output: counters and per-gateway
// rows to authenticated admins only.
//
// Security controls:
//   - Counts only: no addresses, no tokens, no payload; gateway ids are 40-hex hashes of public keys, already in the
//     log (CWE-200, CWE-532). Fields that do not match their allow-list are dropped (CWE-20, CWE-117).
//   - Bounded state: at most reachStatsMaxGateways rows per service (least recently seen evicted, never a mass clear,
//     ADR-053) and at most reachStatsMaxEvents distinct kind:outcome keys (CWE-770). Counters saturate (CWE-190).
//   - Admin-only route behind adminGuard; read-only, so admin_observe may use it (NIST AC-6).
// Dependencies: standard library only.

import (
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// reachStatsMaxGateways bounds the per-gateway rows of one service (the relay's own --max-gateways default is 64,
	// the rendezvous's 1024).
	reachStatsMaxGateways = 4096
	// reachStatsMaxEvents bounds the distinct kind:outcome keys of one service.
	reachStatsMaxEvents = 64
	// reachStatsTop is how many gateway rows the route returns (busiest first).
	reachStatsTop = 50
)

var (
	reachStatsLineRe = regexp.MustCompile(`^reach (relay|rendezvous) (.*)$`)
	reachStatsWordRe = regexp.MustCompile(`^[a-z_]{1,24}$`)
	reachStatsOutRe  = regexp.MustCompile(`^[a-z_]{1,24}(:[a-z_]{1,32})?$`)
	reachStatsIDRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// reachGatewayStats is one gateway's row in a service.
type reachGatewayStats struct {
	OK, Refused, Failed uint64
	BytesUp, BytesDown  uint64
	last                time.Time
}

// reachServiceStats is one service's counters.
type reachServiceStats struct {
	events             map[string]uint64 // "kind:outcome" -> count
	bytesUp, bytesDown uint64
	gateways           map[string]*reachGatewayStats
}

// reachStats holds the counters of every tapped service. The zero value is not usable; use newReachStats.
type reachStats struct {
	mu       sync.Mutex
	since    time.Time
	now      func() time.Time
	services map[string]*reachServiceStats
	print    func(string) // where tapped lines go (log.Print; tests replace it)
}

func newReachStats() *reachStats {
	return &reachStats{since: time.Now(), now: time.Now, services: map[string]*reachServiceStats{},
		print: func(s string) { log.Print(s) }}
}

// logf is a Logf for the relay and rendezvous: it logs the line exactly as before and counts it.
func (s *reachStats) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	s.print(line)
	s.count(line)
}

// satAdd adds without wrapping (CWE-190).
func satAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// count parses one "reach relay|rendezvous key=value ..." line and updates the counters; other lines are ignored.
func (s *reachStats) count(line string) {
	m := reachStatsLineRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	svcName := m[1]
	f := map[string]string{}
	for _, tok := range strings.Fields(m[2]) {
		if k, v, ok := strings.Cut(tok, "="); ok && len(f) < 16 {
			f[k] = v
		}
	}
	kind, outcome, id := f["kind"], f["outcome"], f["gateway"]
	if !reachStatsWordRe.MatchString(kind) {
		return
	}
	if outcome == "" {
		outcome = "done" // unregister and inbox lines carry no outcome
	}
	if !reachStatsOutRe.MatchString(outcome) {
		outcome = "other"
	}
	if !reachStatsIDRe.MatchString(id) {
		id = ""
	}
	up, _ := strconv.ParseUint(f["bytes_up"], 10, 64)
	down, _ := strconv.ParseUint(f["bytes_down"], 10, 64)
	s.mu.Lock()
	defer s.mu.Unlock()
	svc := s.services[svcName]
	if svc == nil {
		svc = &reachServiceStats{events: map[string]uint64{}, gateways: map[string]*reachGatewayStats{}}
		s.services[svcName] = svc
	}
	key := kind + ":" + outcome
	if _, known := svc.events[key]; known || len(svc.events) < reachStatsMaxEvents {
		svc.events[key] = satAdd(svc.events[key], 1)
	}
	svc.bytesUp, svc.bytesDown = satAdd(svc.bytesUp, up), satAdd(svc.bytesDown, down)
	if id == "" || kind == "register" || kind == "unregister" {
		return
	}
	gw := svc.gateways[id]
	if gw == nil {
		if len(svc.gateways) >= reachStatsMaxGateways {
			// SECURITY: evict the least recently seen row, never clear the table (ADR-053, CWE-770).
			evictOldest(svc.gateways, func(g *reachGatewayStats) float64 { return float64(g.last.UnixNano()) })
		}
		gw = &reachGatewayStats{}
		svc.gateways[id] = gw
	}
	gw.last = s.now()
	switch {
	case outcome == "ok":
		gw.OK = satAdd(gw.OK, 1)
	case strings.HasPrefix(outcome, "refused"):
		gw.Refused = satAdd(gw.Refused, 1)
	case strings.HasPrefix(outcome, "failed"):
		gw.Failed = satAdd(gw.Failed, 1)
	}
	gw.BytesUp, gw.BytesDown = satAdd(gw.BytesUp, up), satAdd(gw.BytesDown, down)
}

// isQuotaHit reports whether an outcome is a limit being reached (rate, full, busy) rather than a bad request.
func isQuotaHit(outcome string) bool {
	switch outcome {
	case "refused:rate", "refused:full", "refused:no_gateway_or_busy", "refused:busy":
		return true
	}
	return false
}

// view is the route's answer for one service, or nil when it has seen nothing.
func (s *reachStats) view(name string) Map {
	svc := s.services[name]
	if svc == nil {
		return nil
	}
	events := Map{}
	quota := uint64(0)
	for k, v := range svc.events {
		events[k] = v
		if _, out, _ := strings.Cut(k, ":"); isQuotaHit(out) {
			quota = satAdd(quota, v)
		}
	}
	ids := make([]string, 0, len(svc.gateways))
	for id := range svc.gateways {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := svc.gateways[ids[i]], svc.gateways[ids[j]]
		ta, tb := satAdd(a.BytesUp, a.BytesDown), satAdd(b.BytesUp, b.BytesDown)
		if ta != tb {
			return ta > tb
		}
		if a.OK != b.OK {
			return a.OK > b.OK
		}
		return ids[i] < ids[j]
	})
	rows := []Map{}
	for _, id := range ids {
		if len(rows) >= reachStatsTop {
			break
		}
		g := svc.gateways[id]
		rows = append(rows, Map{"gateway": id, "ok": g.OK, "refused": g.Refused, "failed": g.Failed,
			"bytes_up": g.BytesUp, "bytes_down": g.BytesDown, "last": g.last.UTC().Format(time.RFC3339)})
	}
	return Map{"events": events, "quota_hits": quota, "bytes_up": svc.bytesUp, "bytes_down": svc.bytesDown,
		"gateways_seen": len(svc.gateways), "gateways": rows}
}

// handleReachStats is GET /v1/admin/reach/stats: counters of the relay this gateway offers and of its rendezvous.
// Each service is null when it is off; "registered" is the live registration count where the service exposes it.
func (g *Gateway) handleReachStats(w http.ResponseWriter, r *http.Request) *apiErr {
	if r.Method != http.MethodGet {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	out := Map{"relay_offer": nil, "rendezvous": nil}
	// PRC-B-38: the effective reach mode and the setting NAMES it turned off (never their values, CWE-200).
	out["mode"] = orDefault(g.Cfg.ReachMode, reachModeAuto)
	out["mode_off"] = append([]string{}, g.Cfg.ReachModeOff...)
	if g.reachStats != nil {
		g.reachStats.mu.Lock()
		out["since"] = g.reachStats.since.UTC().Format(time.RFC3339)
		if g.relayOfferURL != "" {
			v := g.reachStats.view("relay")
			if v == nil {
				v = Map{"events": Map{}, "quota_hits": 0, "bytes_up": 0, "bytes_down": 0, "gateways_seen": 0, "gateways": []Map{}}
			}
			v["url"] = g.relayOfferURL
			out["relay_offer"] = v
		}
		if g.rv != nil {
			v := g.reachStats.view("rendezvous")
			if v == nil {
				v = Map{"events": Map{}, "quota_hits": 0, "bytes_up": 0, "bytes_down": 0, "gateways_seen": 0, "gateways": []Map{}}
			}
			out["rendezvous"] = v
		}
		g.reachStats.mu.Unlock()
	}
	if g.rv != nil {
		reg, max := g.rv.registered()
		if v, ok := out["rendezvous"].(Map); ok {
			v["registered"], v["max_gateways"] = reg, max
		}
	}
	send(w, 200, out, nil)
	return nil
}

// relayLogf is the volunteer relay's Logf: counted when operator statistics are on, else plain log.Printf.
func (g *Gateway) relayLogf() func(string, ...any) {
	if g.reachStats != nil {
		return g.reachStats.logf
	}
	return log.Printf
}
