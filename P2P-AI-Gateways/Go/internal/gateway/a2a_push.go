package gateway

// a2a_push.go — plan A2A-4b (docs/features/a2a-protocol-support.md, owner decision "Full core opt in",
// 2026-12-21): A2A 1.0 push notifications, the one A2A feature that makes the gateway send a request to an address a
// client chose. Guide: docs/features/a2a-server.md ("Push notifications").
//
//	client --CreateTaskPushNotificationConfig {taskId, url, token?, authentication?}--> gateway   (or the same
//	         config inside SendMessage's configuration.taskPushNotificationConfig)
//	gateway --POST url  StreamResponse JSON {statusUpdate | artifactUpdate}-->  client webhook   (on every change)
//
// JSON-RPC: CreateTaskPushNotificationConfig, GetTaskPushNotificationConfig, ListTaskPushNotificationConfigs,
// DeleteTaskPushNotificationConfig. HTTP+JSON: POST|GET /tasks/{id}/pushNotificationConfigs and
// GET|DELETE /tasks/{id}/pushNotificationConfigs/{configId} (a2a_rest.go).
//
// Inputs / trust boundaries: the webhook URL, token and credentials are untrusted client input; the webhook's
// answer is untrusted network data (read, bounded, discarded). The A2A spec itself warns that a push URL can aim the
// server at internal services (server-side request forgery) or use it to flood a third party.
//
// SECURITY controls (CWE / NIST / OWASP):
//   - Off by default (GATEWAY_A2A_PUSH=false); needs GATEWAY_A2A and a non-empty operator list of webhook hosts
//     (GATEWAY_A2A_PUSH_HOSTS). Without the switch every push method answers PushNotificationNotSupported, as
//     before (CISA Secure by Design, NIST CM-7, CWE-1188).
//   - URL rules: https only, port 443, no user info, at most 2048 bytes, a public-looking host name (never an IP
//     literal or a local name) that is on the operator's list (CWE-918, CWE-319, OWASP API7). The list is the
//     spec's "allowlist of trusted webhook domains".
//   - Connection rules: every address the name resolves to is checked when the socket is opened (net.Dialer
//     Control), so DNS rebinding to a private, loopback, link-local, carrier-grade NAT, documentation, multicast,
//     reserved, NAT64 or 6to4/Teredo address is refused (CWE-918, CWE-350, NIST SC-7). No proxy from the
//     environment (a proxy would hide the real destination from that check), no redirects, TLS 1.2+ with normal
//     certificate checks (CWE-295, NIST SC-8).
//   - Only the task's own key may add, read or delete its configs (agentStore.get + run.KeyID; CWE-639, OWASP API1).
//     Credentials and the token are kept in memory only, sent only to that webhook, never returned by Get/List
//     and never logged (CWE-522, CWE-532, NIST IA-5).
//   - Bounded: 4 configs per task, 256 in all, 8 deliveries at a time, a 10 s deadline per attempt, 3 attempts per
//     event, a 4 KiB read of the answer, one watcher per task that ends with the task or after 24 hours, and a
//     config dropped after 5 events in a row that could not be delivered (CWE-400, CWE-770). Payloads are the same
//     StreamResponse objects SubscribeToTask streams, so nothing reaches a webhook that the key could not read.
//   - Logs carry key, task and config ids and a fixed outcome word, never the URL, token or payload (NIST AU-3).
//
// Dependencies: Go standard library only (net/netip for address classes, net/http for the client).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	a2aPushMaxPerTask    = 4
	a2aPushMaxTotal      = 256
	a2aPushMaxInFlight   = 8
	a2aPushAttemptWait   = 10 * time.Second
	a2aPushAttempts      = 3
	a2aPushMaxFails      = 5
	a2aPushMaxLife       = 24 * time.Hour
	a2aPushMaxAnswer     = 4 << 10
	a2aPushMaxToken      = 256
	a2aPushMaxCredential = 4096
	a2aPushMaxHosts      = 256
)

// a2aPushBlocked are address ranges that are not reachable public hosts, beyond what netip's own predicates catch
// (loopback, private, link-local, multicast, unspecified). Sources: IANA special-purpose address registries.
var a2aPushBlocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// a2aPushAddrAllowed reports whether a resolved address is a public unicast address a webhook may live at.
//
// SECURITY: the check that keeps push requests off internal networks (CWE-918); it runs on the address the socket
// is about to connect to, after DNS, so a name that resolves to an internal address is refused too (CWE-350).
func a2aPushAddrAllowed(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range a2aPushBlocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var errA2APushAddr = errors.New("a2a push: destination address not allowed")

// a2aPushControl is the net.Dialer Control hook: it refuses a connection to any address a2aPushAddrAllowed rejects.
func a2aPushControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !a2aPushAddrAllowed(ap.Addr()) || ap.Port() != 443 {
		return errA2APushAddr
	}
	return nil
}

// newA2APushClient is the HTTP client for deliveries. dial nil = the guarded dialer (production); tests pass their
// own dialer and root pool to reach a local TLS server.
func newA2APushClient(dial func(ctx context.Context, network, addr string) (net.Conn, error), roots *x509.CertPool) *http.Client {
	if dial == nil {
		d := &net.Dialer{Timeout: 5 * time.Second, Control: a2aPushControl}
		dial = d.DialContext
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12} // SECURITY: normal certificate checks, TLS 1.2+ (CWE-295)
	if roots != nil {
		tc.RootCAs = roots
	}
	tr := &http.Transport{
		Proxy:                 nil, // SECURITY: never an environment proxy; the dial check must see the real peer
		DialContext:           dial,
		TLSClientConfig:       tc,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: a2aPushAttemptWait,
	}
	return &http.Client{Transport: tr, Timeout: a2aPushAttemptWait,
		// SECURITY: a redirect would send the token and credentials to another address (CWE-601, CWE-918).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// a2aPushConfig is one webhook registration of one task.
type a2aPushConfig struct {
	ID     string
	TaskID string
	KeyID  string
	URL    string
	Token  string // sent as X-A2A-Notification-Token; never returned or logged
	Scheme string // "Bearer" or ""
	Cred   string // Authorization credential; never returned or logged
	fails  int
}

// view is the TaskPushNotificationConfig a client reads back: without the token and the credential.
func (c *a2aPushConfig) view() Map {
	m := Map{"id": c.ID, "taskId": c.TaskID, "url": c.URL}
	if c.Scheme != "" {
		m["authentication"] = Map{"scheme": c.Scheme}
	}
	return m
}

// a2aPusher keeps the registrations and runs one watcher per task that has any.
type a2aPusher struct {
	mu       sync.Mutex
	hosts    []string
	byTask   map[string][]*a2aPushConfig
	keys     map[string]*APIKey // task id -> the key that registered (reads the run like SubscribeToTask)
	total    int
	watching map[string]bool
	client   *http.Client
	sem      chan struct{}
}

func newA2APusher(hosts []string) *a2aPusher {
	return &a2aPusher{hosts: hosts, byTask: map[string][]*a2aPushConfig{}, keys: map[string]*APIKey{},
		watching: map[string]bool{}, client: newA2APushClient(nil, nil), sem: make(chan struct{}, a2aPushMaxInFlight)}
}

// parseA2APushHosts reads GATEWAY_A2A_PUSH_HOSTS: exact host names or ".domain" for a domain and its subdomains.
//
// SECURITY: every entry must be a public-looking name; there is no wildcard for everything (CWE-183).
func parseA2APushHosts(v string) ([]string, error) {
	out, seen := []string{}, map[string]bool{}
	for _, e := range strings.Split(v, ",") {
		e = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e)), ".")
		if e == "" {
			continue
		}
		if !netPublicHost(strings.TrimPrefix(e, ".")) {
			return nil, errors.New("GATEWAY_A2A_PUSH_HOSTS: every entry must be a public host name, or a domain with a leading dot")
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) > a2aPushMaxHosts {
		return nil, errors.New("GATEWAY_A2A_PUSH_HOSTS lists more than 256 entries")
	}
	sort.Strings(out)
	return out, nil
}

func validA2APushConfig(c *Config) error {
	// The list is stored checked, in lower case, without duplicates and sorted (also when push is off, so a typo
	// is caught before someone switches it on).
	hosts, err := parseA2APushHosts(strings.Join(c.A2APushHosts, ","))
	if err != nil {
		return err
	}
	c.A2APushHosts = hosts
	if !c.A2APush {
		return nil
	}
	if !c.A2A {
		return errors.New("GATEWAY_A2A_PUSH needs GATEWAY_A2A")
	}
	if len(c.A2APushHosts) == 0 {
		return errors.New("GATEWAY_A2A_PUSH needs GATEWAY_A2A_PUSH_HOSTS (the webhook hosts clients may name)")
	}
	return nil
}

func (p *a2aPusher) hostAllowed(host string) bool {
	for _, e := range p.hosts {
		if e == host || (strings.HasPrefix(e, ".") && (host == e[1:] || strings.HasSuffix(host, e))) {
			return true
		}
	}
	return false
}

// parseA2APushConfig validates a TaskPushNotificationConfig. wantTask is the task the config belongs to ("" when it
// comes with a SendMessage that starts a new task, where taskId must be absent).
func (p *a2aPusher) parseA2APushConfig(m Map, wantTask string) (*a2aPushConfig, *a2aErr) {
	bad := func(msg string) *a2aErr { return newA2AErr(a2aErrInvalidParams, msg) }
	c := &a2aPushConfig{}
	for k, v := range m {
		switch k {
		case "tenant":
			if v != nil && v != "" {
				return nil, bad("this agent has no tenants; leave tenant empty")
			}
		case "id":
			// The server names configs; a client-chosen id is ignored.
		case "taskId":
			s, _ := v.(string)
			if wantTask == "" && s != "" {
				return nil, bad("taskId must be empty when the config comes with a new message")
			}
			if wantTask != "" && s != "" && s != wantTask {
				return nil, bad("taskId does not match the task")
			}
		case "url":
			s, _ := v.(string)
			c.URL = s
		case "token":
			s, ok := v.(string)
			if !ok || len(s) > a2aPushMaxToken || !a2aHeaderSafe(s) {
				return nil, bad("token must be at most 256 printable ASCII characters")
			}
			c.Token = s
		case "authentication":
			am, ok := v.(map[string]any)
			if !ok {
				return nil, bad("authentication must be an object")
			}
			for ak, av := range am {
				s, ok := av.(string)
				if !ok {
					return nil, bad("authentication values must be strings")
				}
				switch ak {
				case "scheme":
					// Only Bearer: the one scheme the gateway can send without holding signing material.
					if !strings.EqualFold(s, "bearer") {
						return nil, bad(`authentication.scheme must be "Bearer"`)
					}
					c.Scheme = "Bearer"
				case "credentials":
					if s == "" || len(s) > a2aPushMaxCredential || !a2aHeaderSafe(s) {
						return nil, bad("authentication.credentials must be 1-4096 printable ASCII characters")
					}
					c.Cred = s
				default:
					return nil, bad("unknown authentication field " + safeField(ak))
				}
			}
			if c.Scheme == "" || c.Cred == "" {
				return nil, bad("authentication needs scheme and credentials")
			}
		default:
			return nil, bad("unknown push config field " + safeField(k))
		}
	}
	u, _, ae := p.checkURL(c.URL)
	if ae != nil {
		return nil, ae
	}
	c.URL = u
	return c, nil
}

// checkURL applies the URL rules (see the file header) and returns the cleaned URL and its host.
func (p *a2aPusher) checkURL(raw string) (string, string, *a2aErr) {
	bad := func(msg string) (string, string, *a2aErr) { return "", "", newA2AErr(a2aErrInvalidParams, msg) }
	if raw == "" || len(raw) > netMaxURLBytes {
		return bad("url must be an https address of 1 to 2048 characters")
	}
	u, err := url.Parse(raw)
	// SECURITY: https only, no user info, no opaque form (CWE-319, CWE-918).
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return bad("url must be an https address with a host and no user info")
	}
	if pt := u.Port(); pt != "" && pt != "443" {
		return bad("url must use port 443")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !netPublicHost(host) {
		return bad("url must name a public host, not an IP address or a local name")
	}
	if !p.hostAllowed(host) {
		return bad("url's host is not on this gateway's list of webhook hosts")
	}
	u.Fragment, u.RawFragment = "", ""
	return u.String(), host, nil
}

// a2aHeaderSafe reports whether s can go into an HTTP header value as is: printable ASCII, no CR/LF (CWE-113).
func a2aHeaderSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func newA2APushID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // crypto/rand never fails on supported platforms
	return "push_" + hex.EncodeToString(b)
}

// room reports whether another config fits for task id.
func (p *a2aPusher) room(id string) *a2aErr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total >= a2aPushMaxTotal || len(p.byTask[id]) >= a2aPushMaxPerTask {
		return newA2AErr(a2aErrInvalidParams, "too many push notification configs (4 per task)")
	}
	return nil
}

// add stores c for the task of run (owned by k) and starts the task's watcher if none runs.
func (g *Gateway) a2aPushAdd(k *APIKey, run *agentRun, c *a2aPushConfig) (*a2aPushConfig, *a2aErr) {
	p := g.a2aPush
	p.mu.Lock()
	if p.total >= a2aPushMaxTotal || len(p.byTask[run.ID]) >= a2aPushMaxPerTask {
		p.mu.Unlock()
		return nil, newA2AErr(a2aErrInvalidParams, "too many push notification configs (4 per task)")
	}
	c.ID, c.TaskID, c.KeyID = newA2APushID(), run.ID, k.ID
	p.byTask[run.ID] = append(p.byTask[run.ID], c)
	p.keys[run.ID] = k
	p.total++
	start := !p.watching[run.ID]
	p.watching[run.ID] = true
	p.mu.Unlock()
	if start {
		go g.a2aPushWatch(run.ID, g.a2aState(run))
	}
	log.Printf("a2a: key %s added push config %s to task %s", k.ID, c.ID, run.ID)
	return c, nil
}

// a2aPushOwned returns the run when key k owns it (admins read other keys' tasks but never register webhooks).
func (g *Gateway) a2aPushOwned(k *APIKey, taskID string) (*agentRun, *a2aErr) {
	run, err := g.agents.get(k, taskID)
	if err != nil || run.KeyID != k.ID {
		return nil, newA2AErr(a2aErrTaskNotFound, "task not found") // CWE-639: like an unknown id
	}
	return run, nil
}

func (g *Gateway) a2aPushCreate(k *APIKey, taskID string, body Map) (Map, *a2aErr) {
	run, ae := g.a2aPushOwned(k, taskID)
	if ae != nil {
		return nil, ae
	}
	if a2aTerminalState(g.a2aState(run)) {
		return nil, newA2AErr(a2aErrUnsupportedOp, "the task has finished")
	}
	c, ae := g.a2aPush.parseA2APushConfig(body, run.ID)
	if ae != nil {
		return nil, ae
	}
	c, ae = g.a2aPushAdd(k, run, c)
	if ae != nil {
		return nil, ae
	}
	return c.view(), nil
}

func (g *Gateway) a2aPushGet(k *APIKey, taskID, id string) (Map, *a2aErr) {
	if _, ae := g.a2aPushOwned(k, taskID); ae != nil {
		return nil, ae
	}
	p := g.a2aPush
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.byTask[taskID] {
		if c.ID == id {
			return c.view(), nil
		}
	}
	return nil, newA2AErr(a2aErrTaskNotFound, "push notification config not found")
}

func (g *Gateway) a2aPushList(k *APIKey, taskID string) (Map, *a2aErr) {
	if _, ae := g.a2aPushOwned(k, taskID); ae != nil {
		return nil, ae
	}
	p := g.a2aPush
	p.mu.Lock()
	defer p.mu.Unlock()
	l := []any{}
	for _, c := range p.byTask[taskID] {
		l = append(l, c.view())
	}
	return Map{"configs": l, "nextPageToken": ""}, nil
}

func (g *Gateway) a2aPushDelete(k *APIKey, taskID, id string) *a2aErr {
	if _, ae := g.a2aPushOwned(k, taskID); ae != nil {
		return ae
	}
	if !g.a2aPush.remove(taskID, id) {
		return newA2AErr(a2aErrTaskNotFound, "push notification config not found")
	}
	log.Printf("a2a: key %s deleted push config %s of task %s", k.ID, id, taskID)
	return nil
}

func (p *a2aPusher) remove(taskID, id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.byTask[taskID]
	for i, c := range l {
		if c.ID == id {
			p.byTask[taskID] = append(l[:i:i], l[i+1:]...)
			p.total--
			if len(p.byTask[taskID]) == 0 {
				delete(p.byTask, taskID)
			}
			return true
		}
	}
	return false
}

// snapshot returns copies of the task's configs and its key (nil when none are left).
func (p *a2aPusher) snapshot(taskID string) ([]a2aPushConfig, *APIKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []a2aPushConfig
	for _, c := range p.byTask[taskID] {
		out = append(out, *c)
	}
	return out, p.keys[taskID]
}

// dropTask forgets every config of a task and ends its watcher's registration.
func (p *a2aPusher) dropTask(taskID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total -= len(p.byTask[taskID])
	delete(p.byTask, taskID)
	delete(p.keys, taskID)
	delete(p.watching, taskID)
}

// a2aPushWatch follows one task and sends every state change to its configs, like SubscribeToTask streams it.
func (g *Gateway) a2aPushWatch(taskID, last string) {
	p := g.a2aPush
	defer p.dropTask(taskID)
	life := time.NewTimer(a2aPushMaxLife)
	defer life.Stop()
	for {
		_, _, changed := g.agents.watch(taskID)
		cfgs, k := p.snapshot(taskID)
		if len(cfgs) == 0 || k == nil {
			return
		}
		run, err := g.agents.get(k, taskID)
		if err != nil {
			return
		}
		state := g.a2aState(run)
		if state != last {
			var events []Map
			if a := a2aResultArtifact(run); a != nil && state == "TASK_STATE_COMPLETED" {
				events = append(events, Map{"artifactUpdate": Map{"taskId": run.ID, "contextId": run.ID, "artifact": a, "lastChunk": true}})
			}
			events = append(events, Map{"statusUpdate": Map{"taskId": run.ID, "contextId": run.ID, "status": g.a2aStatus(run)}})
			for i := range cfgs {
				g.a2aPushDeliver(&cfgs[i], events)
			}
			last = state
		}
		if a2aTerminalState(state) {
			return
		}
		select {
		case <-changed:
		case <-life.C:
			return
		case <-g.stop:
			return
		}
	}
}

// a2aPushDeliver sends the events to one webhook in order; an event that fails all attempts counts as one failure,
// and a config with a2aPushMaxFails failures in a row is dropped.
func (g *Gateway) a2aPushDeliver(c *a2aPushConfig, events []Map) {
	p := g.a2aPush
	for _, ev := range events {
		body, err := json.Marshal(ev)
		if err != nil {
			return
		}
		ok := false
		for attempt := 0; attempt < a2aPushAttempts && !ok; attempt++ {
			if attempt > 0 {
				select {
				case <-time.After(time.Duration(attempt*attempt) * time.Second):
				case <-g.stop:
					return
				}
			}
			ok = p.post(c, body)
		}
		p.mu.Lock()
		for _, live := range p.byTask[c.TaskID] {
			if live.ID != c.ID {
				continue
			}
			if ok {
				live.fails = 0
			} else {
				live.fails++
			}
			c.fails = live.fails
		}
		p.mu.Unlock()
		outcome := "delivered"
		if !ok {
			outcome = "failed"
		}
		log.Printf("a2a: push %s of task %s %s", c.ID, c.TaskID, outcome)
		if !ok && c.fails >= a2aPushMaxFails {
			p.remove(c.TaskID, c.ID)
			log.Printf("a2a: push %s of task %s dropped after %d failed events", c.ID, c.TaskID, a2aPushMaxFails)
			return
		}
	}
}

// post makes one delivery attempt; true on a 2xx answer.
func (p *a2aPusher) post(c *a2aPushConfig, body []byte) bool {
	p.sem <- struct{}{}
	defer func() { <-p.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), a2aPushAttemptWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("A2A-Version", a2aVersion)
	if c.Token != "" {
		req.Header.Set("X-A2A-Notification-Token", c.Token)
	}
	if c.Scheme != "" {
		req.Header.Set("Authorization", c.Scheme+" "+c.Cred)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, a2aPushMaxAnswer)) // SECURITY: bounded read (CWE-400)
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// a2aPushRPC serves the four push methods of the JSON-RPC binding (push on).
func (g *Gateway) a2aPushRPC(k *APIKey, method string, params Map) (any, *a2aErr) {
	str := func(key string) string { s, _ := params[key].(string); return s }
	if t, present := params["tenant"]; present && t != nil && t != "" {
		return nil, newA2AErr(a2aErrInvalidParams, "this agent has no tenants; leave tenant empty")
	}
	switch method {
	case "CreateTaskPushNotificationConfig":
		return g.a2aPushCreate(k, str("taskId"), params)
	case "GetTaskPushNotificationConfig":
		if ae := onlyKeys(params, "tenant", "taskId", "id"); ae != nil {
			return nil, ae
		}
		return g.a2aPushGet(k, str("taskId"), str("id"))
	case "ListTaskPushNotificationConfigs":
		if ae := onlyKeys(params, "tenant", "taskId", "pageSize", "pageToken"); ae != nil {
			return nil, ae
		}
		return g.a2aPushList(k, str("taskId"))
	case "DeleteTaskPushNotificationConfig":
		if ae := onlyKeys(params, "tenant", "taskId", "id"); ae != nil {
			return nil, ae
		}
		if ae := g.a2aPushDelete(k, str("taskId"), str("id")); ae != nil {
			return nil, ae
		}
		return Map{}, nil
	}
	return nil, newA2AErr(a2aErrMethodNotFound, "Method not found")
}
