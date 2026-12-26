// Package ext is the public gateway's compile-time extension point (ADR-051 RS-1, brainstorm 06 section 3).
//
// Purpose: a separate build (the private master gateway in its own repository, `cmd/master-gateway`) imports this module
// at a pinned version, registers extra HTTP routes and read-only event hooks here, and then starts the normal gateway
// with gatewayrun.Main. The public binary registers nothing, so it contains no master-only code, and the private
// build does not fork the gateway (no copied files that drift).
//
// Trust boundaries and rules:
//   - Registration happens at program start, before gatewayrun.Main. The gateway freezes the registry when it
//     builds its handler; a later Register call returns ErrFrozen. There is no run-time plugin loading and no
//     `plugin` package, so nothing is loaded from disk (CWE-829).
//   - Routes live only under two prefixes, so an extension can never shadow or replace a core route (CWE-284):
//     AuthUser routes under /v1/ext/ (any valid API key) and AuthAdmin routes under /v1/admin/ext/ (admin key; the
//     gateway's admin guard covers the whole /v1/admin/ tree). The gateway authenticates before the handler runs and
//     passes the caller's key id and role in the request context (CallerFrom). Unauthenticated routes do not exist.
//   - Paths are allow-listed (lower-case letters, digits, '-', '_', '/', at most 128 bytes) and each method+path may
//     be registered once (CWE-20). At most 64 routes and 16 hooks of each kind (CWE-770).
//   - Hooks receive copies of plain values, never gateway internals; they run on one dispatcher goroutine with a
//     bounded queue (events are dropped, and counted, when an extension is slow) and a panic in a hook is recovered
//     and logged, so an extension cannot stall or crash request handling (CWE-248, CWE-400). Hook events carry no
//     prompt or answer text and no credentials (CWE-200, CWE-532).
//
// Dependencies: standard library only.
package ext

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sync"
)

// Auth is who may call an extension route.
type Auth int

const (
	// AuthUser: any valid API key (user or admin). Path must start with UserPrefix.
	AuthUser Auth = iota + 1
	// AuthAdmin: an admin key (or a master scope grant the gateway accepts as admin). Path must start with AdminPrefix.
	AuthAdmin
)

const (
	UserPrefix  = "/v1/ext/"
	AdminPrefix = "/v1/admin/ext/"
	maxRoutes   = 64
	maxHooks    = 16
)

// Route is one extension HTTP route. Method is an upper-case HTTP method; Path is exact (no wildcards).
type Route struct {
	Method  string
	Path    string
	Auth    Auth
	Handler http.Handler
}

// NodeEvent is a copy of what the gateway knows about a node that just attached and was approved.
type NodeEvent struct {
	Name, Kind, Cluster, Trust string
	Models                     []string
}

// JobEvent is a copy of a finished job's public facts (no prompt, answer or node identity beyond the name an admin
// already sees in the job list).
type JobEvent struct {
	ID, Model, State, Trust, Engine string
}

// Caller identifies the authenticated caller of an extension route.
type Caller struct {
	KeyID string
	Role  string // "admin" or "user"
}

var (
	// ErrFrozen: Register was called after the gateway started.
	ErrFrozen = errors.New("ext: registration is closed (the gateway has started)")
	// ErrInvalid: a route or hook failed validation.
	ErrInvalid = errors.New("ext: invalid registration")

	pathRe = regexp.MustCompile(`^/v1/(admin/)?ext/[a-z0-9][a-z0-9_/-]{0,110}$`) // anchored, linear (CWE-1333)
	method = map[string]bool{http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
		http.MethodPatch: true, http.MethodDelete: true}

	mu        sync.Mutex
	frozen    bool
	routes    []Route
	seen      = map[string]bool{}
	onAttach  []func(NodeEvent)
	onJobDone []func(JobEvent)
)

// RegisterRoute adds an extension route. It must be called before the gateway starts.
func RegisterRoute(r Route) error {
	if r.Handler == nil || !method[r.Method] || len(r.Path) > 128 || !pathRe.MatchString(r.Path) {
		return ErrInvalid
	}
	switch r.Auth {
	case AuthUser:
		if len(r.Path) <= len(UserPrefix) || r.Path[:len(UserPrefix)] != UserPrefix {
			return ErrInvalid
		}
	case AuthAdmin:
		if len(r.Path) <= len(AdminPrefix) || r.Path[:len(AdminPrefix)] != AdminPrefix {
			return ErrInvalid
		}
	default:
		return ErrInvalid // SECURITY: no unauthenticated extension routes (deny by default, NIST AC-3)
	}
	mu.Lock()
	defer mu.Unlock()
	if frozen {
		return ErrFrozen
	}
	key := r.Method + " " + r.Path
	if seen[key] || len(routes) >= maxRoutes {
		return ErrInvalid
	}
	seen[key] = true
	routes = append(routes, r)
	return nil
}

// OnAttach adds a hook called after a node attaches and is approved.
func OnAttach(fn func(NodeEvent)) error { return addHook(&onAttach, fn) }

// OnJobDone adds a hook called when a job reaches a final state.
func OnJobDone(fn func(JobEvent)) error { return addHook(&onJobDone, fn) }

func addHook[T any](list *[]func(T), fn func(T)) error {
	if fn == nil {
		return ErrInvalid
	}
	mu.Lock()
	defer mu.Unlock()
	if frozen {
		return ErrFrozen
	}
	if len(*list) >= maxHooks {
		return ErrInvalid
	}
	*list = append(*list, fn)
	return nil
}

// Registered is what the gateway mounts. The first call freezes registration. Used by the gateway only.
type Registered struct {
	Routes    []Route
	OnAttach  []func(NodeEvent)
	OnJobDone []func(JobEvent)
}

// Freeze closes registration and returns copies of what was registered. Called by the gateway when it starts.
func Freeze() Registered {
	mu.Lock()
	defer mu.Unlock()
	frozen = true
	return Registered{Routes: append([]Route(nil), routes...), OnAttach: append(([]func(NodeEvent))(nil), onAttach...),
		OnJobDone: append(([]func(JobEvent))(nil), onJobDone...)}
}

type callerKey struct{}

// WithCaller is used by the gateway to pass the authenticated caller to an extension handler.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerFrom returns the authenticated caller of an extension route (ok false outside one).
func CallerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// resetForTest clears the registry (tests in this package only).
func resetForTest() {
	mu.Lock()
	defer mu.Unlock()
	frozen, routes, seen, onAttach, onJobDone = false, nil, map[string]bool{}, nil, nil
}
