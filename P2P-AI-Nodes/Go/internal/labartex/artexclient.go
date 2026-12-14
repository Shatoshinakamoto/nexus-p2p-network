// artexclient.go -- a minimal HTTP client for a locally-running ARTEX server (ADR-063 section 8.3.3),
// used by the ARTEX lab driver to bring one task to completion and read its findings. It talks only
// to ARTEX's loopback JSON API inside the sealed lab container.
//
// Trust boundary: ARTEX is a separate AGPL-3.0 program (section 8.3.1); this client reaches it only
// over loopback HTTP and shares no code with it. Everything ARTEX returns — findings, names,
// evidence — is untrusted data derived from the person's own (possibly malicious) code, so it is
// bounded on read and never executed; the converter (convert.go) escapes it for the report.
//
// The endpoints and payload shapes here were read from the ARTEX fork (Shatoshinakamoto/ARTEX,
// AGPL-3.0): POST /api/auth/init {password,setup_token}, POST /api/auth/login {username,password} ->
// {token}, POST /api/tasks {description,goal} -> {id}, POST /api/tasks/{id}/scope {kind,value,reason}, GET
// /api/tasks/{id}, GET /api/exploration/findings?task={id}. They are exercised here only against a
// fake server (artexclient_test.go); the live path is verified in the image/e2e increment.
//
// Security controls: bearer token kept out of logs (CWE-532); every response bounded (CWE-400);
// a single pinned base URL, always loopback in the lab; context deadlines on every call (CWE-400).
//
// Dependencies: Go standard library only.
package labartex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const artexRespLimit = 8 << 20 // cap any ARTEX JSON response (CWE-400)

// ArtexClient talks to a running ARTEX server over its loopback API.
type ArtexClient struct {
	base      string // e.g. http://127.0.0.1:8787
	token     string
	http      *http.Client
	idleGrace time.Duration        // see SetIdleGrace / WaitForTask; 0 disables idle-settle
	activity  func() (int64, bool) // see SetActivityProbe; nil disables idle-settle (run to budget)
}

// SetIdleGrace sets how long WaitForTask keeps polling after the task last showed any real progress
// before it treats the task as settled (stopped working) rather than waiting out the whole budget. 0
// disables the behaviour (the default), so WaitForTask only returns on a done status or ctx deadline.
func (c *ArtexClient) SetIdleGrace(d time.Duration) { c.idleGrace = d }

// SetActivityProbe gives WaitForTask a real "is a worker still working" signal: a function returning a
// monotonic activity count (model calls begun) and whether any call is in flight or queued right now.
// The ARTEX lab driver wires this to the in-lab bridge's Bridge.Activity.
//
// SECURITY (CWE-754): idle-settle ONLY runs when an activity probe is set. Without one WaitForTask
// never settles early and runs to the budget, because ARTEX's status text alone is not a reliable
// idleness signal (it stays constant while agents work); keying the timer on it cut busy scans short
// and let a partial run be reported "complete". With the probe, the timer resets on any activity and
// refuses to settle while the bridge is busy, so a settle means the run genuinely stopped working.
func (c *ArtexClient) SetActivityProbe(f func() (int64, bool)) { c.activity = f }

// NewArtexClient builds a client for baseURL (no trailing slash needed).
func NewArtexClient(baseURL string) *ArtexClient {
	return &ArtexClient{
		base: strings.TrimRight(baseURL, "/"),
		http: &http.Client{Timeout: 60 * time.Second},
	}
}

// ArtexFinding mirrors the fields of ARTEX's finding DTO (server/dto.go FindingDTO) this driver
// consumes. Unused fields are ignored by the JSON decoder.
type ArtexFinding struct {
	ID        string              `json:"id"`
	FindingID string              `json:"finding_id"`
	VulnClass string              `json:"vulnclass"`
	Name      string              `json:"name"`
	Severity  string              `json:"severity"` // critical | high | medium | low
	Status    string              `json:"status"`
	Summary   string              `json:"summary"`
	Evidence  string              `json:"evidence"`
	Report    string              `json:"report"`
	Assets    []ArtexFindingAsset `json:"assets"`
}

// ArtexFindingAsset is one asset a finding is anchored to (FindingAssetDTO).
type ArtexFindingAsset struct {
	Type  string `json:"type"`
	Label string `json:"label"`
}

// do performs a JSON request, decoding the response into out (may be nil). SECURITY: bounds the
// response body and never logs the token.
func (c *ArtexClient) do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("artex %s %s: unreachable", method, path)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, artexRespLimit+1))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("artex %s %s: status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("artex %s %s: bad response", method, path)
		}
	}
	return nil
}

// WaitReady polls the public GET /api/auth/status until ARTEX answers or limit passes. ARTEX prints
// its setup token before it opens its listener, so the first real call could otherwise be refused.
// SECURITY: bounded by limit and ctx (CWE-400).
func (c *ArtexClient) WaitReady(ctx context.Context, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		err := c.do(ctx, http.MethodGet, "/api/auth/status", nil, nil)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("artex did not become ready: %w", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Init sets the admin password on first run using the setup token (POST /api/auth/init). It is a
// no-op error-wise if ARTEX reports the account already exists; callers can ignore that and log in.
func (c *ArtexClient) Init(ctx context.Context, setupToken, password string) error {
	return c.do(ctx, http.MethodPost, "/api/auth/init",
		map[string]string{"password": password, "setup_token": setupToken}, nil)
}

// Login authenticates as the ARTEX admin and stores the bearer token for later calls.
func (c *ArtexClient) Login(ctx context.Context, password string) error {
	var out struct {
		Token string `json:"token"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/auth/login",
		map[string]string{"username": "ARTEX", "password": password}, &out); err != nil {
		return err
	}
	if out.Token == "" {
		return errors.New("artex login: no token")
	}
	c.token = out.Token
	return nil
}

// CreateTask creates an ARTEX task with a description and goal and returns its id.
func (c *ArtexClient) CreateTask(ctx context.Context, description, goal string) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/tasks",
		map[string]string{"description": description, "goal": goal}, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", errors.New("artex create task: no id")
	}
	return out.ID, nil
}

// SetTaskScope adds allowed-target scope entries to a task, one POST /api/tasks/{id}/scope
// {kind,value,reason} per entry: kind "ip" for an IP address, "subdomain" for a host name. It stops
// at the first refused entry.
// SECURITY: in the lab this is only ever 127.0.0.1 / the loopback target; the netns blocks anything
// else regardless, but ARTEX's own scope gate is set to match (defense in depth, NIST AC-4).
func (c *ArtexClient) SetTaskScope(ctx context.Context, taskID string, scope []string) error {
	for _, v := range scope {
		kind := "subdomain"
		if net.ParseIP(v) != nil {
			kind = "ip"
		}
		if err := c.do(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(taskID)+"/scope",
			map[string]string{"kind": kind, "value": v, "reason": "offline lab: loopback only"}, nil); err != nil {
			return err
		}
	}
	return nil
}

// DisableTool disables an ARTEX tool by key via PUT /api/tools/{key} with enabled=false. Used to turn
// off ask_operator in the unattended lab: that tool pauses a worker intent until a human answers a
// captcha/OTP prompt, and no human is present, so it would only stall the run until the wall budget.
// SECURITY: this narrows ARTEX's own capability (NIST AC-6, fail-safe for an unattended run); a key the
// server does not know returns 404, which the caller treats as non-fatal. Best-effort.
func (c *ArtexClient) DisableTool(ctx context.Context, key string) error {
	// enabled=false with an empty agent list: a disabled, unbound tool is never offered to an agent.
	return c.do(ctx, http.MethodPut, "/api/tools/"+url.PathEscape(key),
		map[string]any{"enabled": false, "agents": []string{}}, nil)
}

// TaskStatus is the subset of GET /api/tasks/{id} this driver needs.
type TaskStatus struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Done   bool   `json:"done"`
	// Settled is set by WaitForTask (never from JSON) when the task stopped doing any real work for the
	// idle grace — no new model-call activity and nothing in flight or queued — without reaching a done
	// status. A static source review cannot close ARTEX's goal (that needs network traffic it has none
	// of offline), so it would otherwise idle until the budget; the driver treats a settle WITH findings
	// as a finished review (see Drive). Because the settle requires genuine inactivity (the activity
	// probe), it means no worker is running or waiting — so a settle with findings really is complete.
	Settled bool `json:"-"`
}

// GetTask reads a task's current status.
func (c *ArtexClient) GetTask(ctx context.Context, taskID string) (*TaskStatus, error) {
	var out TaskStatus
	if err := c.do(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(taskID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListFindings reads the findings for a task.
func (c *ArtexClient) ListFindings(ctx context.Context, taskID string) ([]ArtexFinding, error) {
	// ARTEX returns either a bare array or {findings:[...]}; accept both.
	q := "/api/exploration/findings?task=" + url.QueryEscape(taskID)
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, q, nil, &raw); err != nil {
		return nil, err
	}
	var arr []ArtexFinding
	if json.Unmarshal(raw, &arr) == nil {
		return arr, nil
	}
	var wrapped struct {
		Findings []ArtexFinding `json:"findings"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		return wrapped.Findings, nil
	}
	return nil, errors.New("artex findings: unexpected shape")
}

// taskDone reports whether a status string marks a finished task.
func taskDone(s *TaskStatus) bool {
	if s.Done {
		return true
	}
	switch strings.ToLower(s.Status) {
	case "done", "completed", "finished", "stopped", "failed", "error", "cancelled", "canceled":
		return true
	}
	return false
}

// WaitForTask polls GetTask until the task is finished or ctx is done, with the given interval. It
// returns the last status seen. SECURITY: the overall wall-clock bound comes from ctx (the lab
// budget), so this cannot spin forever (CWE-400).
func (c *ArtexClient) WaitForTask(ctx context.Context, taskID string, interval time.Duration) (*TaskStatus, error) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var lastGood *TaskStatus // remembered so the deadline path can still return a status to export
	// Idle-settle tracking. The task is "advancing" when EITHER ARTEX's status text changes OR the
	// bridge reports new model-call activity (the activity probe). The timer resets on any such
	// advance and will NOT settle while a model call is in flight or queued (busy). A static source
	// review cannot close ARTEX's goal (no network traffic to attach), so without this it would sit
	// idle until the whole budget elapses; settling only on GENUINE inactivity lets the driver export
	// what was found without cutting a working scan short. Bounded by ctx regardless (CWE-400).
	//
	// SECURITY (CWE-754): idle-settle is active only when an activity probe is set. The previous
	// version keyed the timer on the status text alone — which stays constant while agents work — so
	// 300 s of busy work read as "idle", cut the scan off mid-run, and reported a partial result as
	// complete. With the probe, a settle means the run truly stopped working (no activity, not busy).
	lastStatus := ""
	var lastActivity int64 = -1
	lastChange := time.Now()
	for {
		st, err := c.GetTask(ctx, taskID)
		if err == nil {
			lastGood = st
			if taskDone(st) {
				return st, nil
			}
		}
		// Sample real activity (model calls begun) and whether a worker is mid-call or queued.
		var act int64
		busy := false
		if c.activity != nil {
			act, busy = c.activity()
		}
		advanced := false
		if st != nil && st.Status != lastStatus {
			lastStatus = st.Status
			advanced = true
		}
		if c.activity != nil && act != lastActivity {
			lastActivity = act
			advanced = true
		}
		if advanced || busy {
			lastChange = time.Now()
		}
		// Settle only with a real activity probe (CWE-754), a positive grace, no in-flight/queued work,
		// and no advance for the whole grace. The caller decides completeness from the findings; because
		// we only reach here when the run is genuinely idle, a settle with findings is a finished review.
		if c.idleGrace > 0 && c.activity != nil && !busy && time.Since(lastChange) >= c.idleGrace {
			s := st
			if s == nil {
				s = lastGood
			}
			if s != nil {
				s.Settled = true
				return s, nil
			}
		}
		select {
		case <-ctx.Done():
			// budget reached; return the last status we did read so the caller still exports
			// whatever findings exist (CWE-400: bounded by ctx, never an infinite wait).
			return lastGood, ctx.Err()
		case <-t.C:
		}
	}
}
