// File: P2P-AI-Nodes/Go/internal/labreplica/serve.go (B5, 2026-12-12)
//
// Purpose: serve a Capture on loopback so dynamic lab tools have a target with no network and no execution of the
// person's app. Also the replica summary: which endpoints the capture covers, by method and path, with query
// parameter NAMES only (never values), for the lab's tool plan and the model.
//
// Matching: exact method + raw path + normalised query + request-body hash first; then method + path + query
// (body ignored). Several recorded answers for one key are played in recorded order and the last one repeats, so a
// recorded "create then list" sequence replays the same way. HEAD answers like GET without a body. Anything not in
// the capture gets 404 with a fixed text body.
//
// Trust boundary: requests come from lab tools (fuzzers, crawlers, scanners), which may send hostile input on
// purpose. The replica only looks requests up in memory; it never forwards, fetches or executes anything.
//
// Security controls:
//   - Loopback only: Listen refuses any address that is not a loopback IP literal or "localhost" (CWE-1327,
//     NIST SC-7); inside the lab the network namespace has only lo anyway, this is defence in depth.
//   - Bounded requests: header size, read/write/idle timeouts, and request bodies capped for hashing
//     (CWE-400, CWE-770); a body over the cap is not hashed and falls back to the body-less match.
//   - Fixed 404 and error bodies with no echo of the request (CWE-79, CWE-209).
//   - Every answer carries X-P2P-Replica: 1 so reports and people can tell the replica from the real app.
//
// Dependencies: Go standard library only.
package labreplica

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxSummary caps the endpoint list.
const maxSummary = 500

// Replica serves one Capture.
type Replica struct {
	exact map[string][]*Response // method \x00 path \x00 query \x00 bodyhash
	loose map[string][]*Response // method \x00 path \x00 query
	mu    sync.Mutex
	next  map[string]int // per-key position in the recorded sequence
	cap   *Capture
}

// New indexes a Capture for serving.
func New(c *Capture) *Replica {
	r := &Replica{exact: map[string][]*Response{}, loose: map[string][]*Response{}, next: map[string]int{}, cap: c}
	for i := range c.Entries {
		e := &c.Entries[i]
		lk := e.Method + "\x00" + e.Path + "\x00" + e.Query
		r.loose[lk] = append(r.loose[lk], &e.Response)
		if e.BodyHash != "" {
			ek := lk + "\x00" + e.BodyHash
			r.exact[ek] = append(r.exact[ek], &e.Response)
		}
	}
	return r
}

// pick returns the next recorded answer for key in list, repeating the last one.
func (r *Replica) pick(key string, list []*Response) *Response {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.next[key]
	if i < len(list)-1 {
		r.next[key] = i + 1
	}
	if i >= len(list) {
		i = len(list) - 1
	}
	return list[i]
}

// lookup finds the answer for a request, or nil.
func (r *Replica) lookup(method, path, query string, body []byte, bodyOK bool) *Response {
	lk := method + "\x00" + path + "\x00" + NormaliseQuery(query)
	if bodyOK && len(body) > 0 {
		ek := lk + "\x00" + hashBody(body)
		if l := r.exact[ek]; len(l) > 0 {
			return r.pick(ek, l)
		}
	}
	if l := r.loose[lk]; len(l) > 0 {
		return r.pick(lk, l)
	}
	return nil
}

// ServeHTTP answers from the capture.
func (r *Replica) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("X-P2P-Replica", "1")
	method := req.Method
	head := method == http.MethodHead
	if head {
		method = http.MethodGet
	}
	// SECURITY: read at most maxReqBodyHash+1 bytes; a longer body is not hashed (CWE-400).
	var body []byte
	bodyOK := false
	if req.Body != nil {
		b, err := io.ReadAll(io.LimitReader(req.Body, maxReqBodyHash+1))
		if err == nil && len(b) <= maxReqBodyHash {
			body, bodyOK = b, true
		}
	}
	res := r.lookup(method, req.URL.EscapedPath(), req.URL.RawQuery, body, bodyOK)
	if res == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNotFound)
		if !head {
			_, _ = io.WriteString(w, "not in the recorded capture\n")
		}
		return
	}
	for _, h := range res.Headers {
		w.Header().Add(h.Name, h.Value)
	}
	w.WriteHeader(res.Status)
	if !head && res.Status != http.StatusNoContent && res.Status != http.StatusNotModified {
		_, _ = w.Write(res.Body)
	}
}

// ErrNotLoopback means Listen was given an address that is not loopback.
var ErrNotLoopback = errors.New("labreplica: the replica listens on loopback only (127.0.0.1, ::1 or localhost)")

// LoopbackAddr checks host:port and returns it with "localhost" turned into 127.0.0.1.
// SECURITY: the replica must never be reachable from outside the lab (CWE-1327, NIST SC-7).
func LoopbackAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", ErrNotLoopback
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", ErrNotLoopback
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// Listen binds a loopback address ("127.0.0.1:0" picks a free port).
func Listen(addr string) (net.Listener, error) {
	a, err := LoopbackAddr(addr)
	if err != nil {
		return nil, err
	}
	return net.Listen("tcp", a)
}

// Serve answers on ln until ctx ends, then shuts down within 5 seconds.
func (r *Replica) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		<-done
		return nil
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Endpoint is one covered method + path, with the recorded statuses and query parameter names.
type Endpoint struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	QueryNames  []string `json:"query_names,omitempty"`
	Statuses    []int    `json:"statuses"`
	ContentType string   `json:"content_type,omitempty"`
	Recorded    int      `json:"recorded"`
}

// Summary describes what the replica covers.
type Summary struct {
	Origins         []string       `json:"origins"`
	Entries         int            `json:"entries"`
	Endpoints       []Endpoint     `json:"endpoints"`
	Truncated       bool           `json:"truncated,omitempty"`
	Dropped         map[string]int `json:"dropped,omitempty"`
	CookiesRedacted int            `json:"cookies_redacted"`
}

// Summary lists the covered endpoints (method + path), sorted, at most maxSummary.
// SECURITY: query parameter values and bodies are left out; only names, statuses and content types (CWE-200).
func (r *Replica) Summary() Summary {
	type acc struct {
		ep    Endpoint
		names map[string]bool
		st    map[int]bool
	}
	by := map[string]*acc{}
	for i := range r.cap.Entries {
		e := &r.cap.Entries[i]
		k := e.Method + " " + e.Path
		a := by[k]
		if a == nil {
			a = &acc{ep: Endpoint{Method: e.Method, Path: e.Path}, names: map[string]bool{}, st: map[int]bool{}}
			by[k] = a
		}
		a.ep.Recorded++
		a.st[e.Response.Status] = true
		for _, kv := range strings.Split(e.Query, "&") {
			if n, _, _ := strings.Cut(kv, "="); n != "" && len(a.names) < 32 {
				a.names[n] = true
			}
		}
		if a.ep.ContentType == "" {
			for _, h := range e.Response.Headers {
				if h.Name == "Content-Type" {
					a.ep.ContentType = h.Value
					break
				}
			}
		}
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := by[keys[i]].ep, by[keys[j]].ep
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Method < b.Method
	})
	s := Summary{Origins: r.cap.Origins, Entries: len(r.cap.Entries), Dropped: r.cap.Dropped,
		CookiesRedacted: r.cap.CookiesRedacted, Endpoints: []Endpoint{}}
	for i, k := range keys {
		if i >= maxSummary {
			s.Truncated = true
			break
		}
		a := by[k]
		for n := range a.names {
			a.ep.QueryNames = append(a.ep.QueryNames, n)
		}
		sort.Strings(a.ep.QueryNames)
		for st := range a.st {
			a.ep.Statuses = append(a.ep.Statuses, st)
		}
		sort.Ints(a.ep.Statuses)
		s.Endpoints = append(s.Endpoints, a.ep)
	}
	if len(s.Dropped) == 0 {
		s.Dropped = nil
	}
	return s
}
