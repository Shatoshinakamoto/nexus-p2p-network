package gateway

// ext_routes.go — ADR-051 RS-1: mounts the routes and hooks a private build registered in package ext.
//
// Purpose: the public gateway stays the single source of truth; a private build (the private master repository, cmd/master-gateway)
// adds its own routes and read-only hooks through the public `ext` package and runs this gateway unchanged. The
// public binary registers nothing, so every path here is a no-op for it (404 on /v1/ext/ and /v1/admin/ext/).
//
// Trust boundaries: extension handlers are code compiled into the binary by its builder (trusted at build time),
// but they handle untrusted requests. The gateway authenticates every call before the handler runs: AuthUser routes
// need a valid key, AuthAdmin routes an admin key (adminGuard already covers /v1/admin/), and the caller is passed in
// the context, never a raw token (CWE-522). Paths are exact matches under fixed prefixes, so an extension can never
// shadow a core route (CWE-284). Hooks get value copies on one dispatcher goroutine with a bounded queue and panic
// recovery (CWE-248, CWE-400); events carry no prompts, answers or credentials (CWE-200, CWE-532).
// Dependencies: package ext (same module, standard library only).

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/p2p-network-gpu/p2p-ai-gateway/ext"
)

// extEventQueue bounds the hook queue: a slow extension drops events instead of holding requests (CWE-400).
const extEventQueue = 1024

// extState is what the gateway mounted at start.
type extState struct {
	routes  map[string]ext.Route // "METHOD path" -> route
	paths   map[string]bool      // known paths, for 405 vs 404
	attach  []func(ext.NodeEvent)
	jobDone []func(ext.JobEvent)
	events  chan func()
	dropped atomic.Uint64
}

// extRegistered freezes package ext and returns what a private build registered before the gateway started.
func extRegistered() ext.Registered { return ext.Freeze() }

// initExt mounts what was registered. Called once from New (and by tests with their own set).
func (g *Gateway) initExt(reg ext.Registered) {
	if len(reg.Routes) == 0 && len(reg.OnAttach) == 0 && len(reg.OnJobDone) == 0 {
		return // the public build: nothing registered, nothing started
	}
	s := &extState{routes: map[string]ext.Route{}, paths: map[string]bool{}, attach: reg.OnAttach, jobDone: reg.OnJobDone}
	for _, r := range reg.Routes {
		s.routes[r.Method+" "+r.Path] = r
		s.paths[r.Path] = true
	}
	if len(s.attach)+len(s.jobDone) > 0 {
		s.events = make(chan func(), extEventQueue)
		go g.extDispatch(s.events)
	}
	g.ext = s
	log.Printf("gateway extensions: %d routes, %d attach hooks, %d job hooks", len(reg.Routes), len(s.attach), len(s.jobDone))
}

// extDispatch runs hook calls one at a time until the gateway closes.
func (g *Gateway) extDispatch(ch chan func()) {
	for {
		select {
		case <-g.stop:
			return
		case fn := <-ch:
			func() {
				defer func() {
					if p := recover(); p != nil {
						// SECURITY: a panicking extension never takes the gateway down (CWE-248); the value is logged
						// with %v only, bounded and without request data.
						log.Printf("gateway extension hook panicked: %.200s", fmt.Sprint(p))
					}
				}()
				fn()
			}()
		}
	}
}

// extEmit queues one hook call; full queue = dropped and counted.
func (g *Gateway) extEmit(fn func()) {
	s := g.ext
	if s == nil || s.events == nil {
		return
	}
	select {
	case s.events <- fn:
	default:
		s.dropped.Add(1)
	}
}

// extNodeAttached tells the attach hooks about an approved node. Caller must not hold Reg.mu or a.mu.
func (g *Gateway) extNodeAttached(n *Node) {
	if g.ext == nil || len(g.ext.attach) == 0 {
		return
	}
	var ev ext.NodeEvent
	g.Reg.View(func(v RegView) {
		ev = ext.NodeEvent{Name: n.Name, Kind: n.Kind, Cluster: n.Cluster, Trust: n.Trust().String(),
			Models: append([]string(nil), n.Models...)}
	})
	for _, h := range g.ext.attach {
		h := h
		g.extEmit(func() { h(ev) })
	}
}

// extJobDone tells the job hooks about a job in a final state (a copy; no node identity, prompt or answer).
func (g *Gateway) extJobDone(j job) {
	if g.ext == nil || len(g.ext.jobDone) == 0 {
		return
	}
	ev := ext.JobEvent{ID: j.ID, Model: j.Model, State: j.State, Trust: j.Trust, Engine: j.ModelEngine}
	for _, h := range g.ext.jobDone {
		h := h
		g.extEmit(func() { h(ev) })
	}
}

// extRoute serves /v1/ext/ and /v1/admin/ext/ when a private build registered routes there.
func (g *Gateway) extRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	admin := strings.HasPrefix(p, ext.AdminPrefix)
	if !admin && !strings.HasPrefix(p, ext.UserPrefix) {
		return false, nil
	}
	s := g.ext
	if s == nil || !s.paths[p] {
		return true, newErr(404, "not found", "not_found")
	}
	rt, ok := s.routes[r.Method+" "+p]
	if !ok {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	// SECURITY: authenticate before the extension runs; admin routes need a full admin key (NIST AC-3, CWE-862).
	k, e := g.auth(ip, r, rt.Auth == ext.AuthAdmin)
	if e != nil {
		return true, e
	}
	if rt.Auth == ext.AuthAdmin && k.Role != "admin" {
		return true, newErr(403, "admin key required", "forbidden")
	}
	ctx := ext.WithCaller(r.Context(), ext.Caller{KeyID: k.ID, Role: k.Role})
	rt.Handler.ServeHTTP(w, r.WithContext(ctx))
	return true, nil
}
