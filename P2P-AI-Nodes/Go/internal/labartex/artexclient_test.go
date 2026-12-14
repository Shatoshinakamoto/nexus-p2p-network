// artexclient_test.go -- the ARTEX client and the finding converter, against a fake ARTEX HTTP
// server that mimics the fork's auth/task/findings endpoints. No real ARTEX, Postgres or network.
package labartex

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeArtex is a stand-in ARTEX server with just the endpoints the driver uses.
type fakeArtex struct {
	setupToken string
	password   string
	token      string
	taskStatus string
	scopeSet   []string
	findings   []ArtexFinding
}

func (f *fakeArtex) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/init", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Password   string `json:"password"`
			SetupToken string `json:"setup_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.SetupToken != f.setupToken {
			http.Error(w, "bad setup token", http.StatusForbidden)
			return
		}
		f.password = b.Password
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Username != "ARTEX" || b.Password != f.password {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": f.token})
	})
	mux.HandleFunc("/api/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "t1"})
	})
	mux.HandleFunc("/api/tasks/t1/scope", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		// Real ARTEX refuses an empty value or unknown kind with 400 (db/task_scope.go).
		if b.Value == "" || (b.Kind != "ip" && b.Kind != "subdomain") {
			http.Error(w, "bad scope", http.StatusBadRequest)
			return
		}
		f.scopeSet = append(f.scopeSet, b.Kind+"="+b.Value)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/tasks/t1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "t1", "status": f.taskStatus})
	})
	mux.HandleFunc("/api/exploration/findings", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(f.findings)
	})
	return mux
}

func newClientTo(t *testing.T, f *fakeArtex) (*ArtexClient, func()) {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	c := NewArtexClient(srv.URL)
	return c, srv.Close
}

func TestArtexClientFlow(t *testing.T) {
	f := &fakeArtex{setupToken: "setup-ok", token: "jwt-123", taskStatus: "done",
		findings: []ArtexFinding{{VulnClass: "sql-injection", Severity: "critical", Summary: "SQLi in login",
			Evidence: "' OR 1=1", Assets: []ArtexFindingAsset{{Label: "POST http://127.0.0.1:8080/login"}}}}}
	c, done := newClientTo(t, f)
	defer done()
	ctx := context.Background()

	if err := c.Init(ctx, "setup-ok", "pw-correct-horse"); err != nil {
		t.Fatalf("init: %v", err)
	}
	if err := c.Login(ctx, "pw-correct-horse"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.token != "jwt-123" {
		t.Fatalf("token not stored: %q", c.token)
	}
	id, err := c.CreateTask(ctx, "lab", "probe 127.0.0.1")
	if err != nil || id != "t1" {
		t.Fatalf("createTask: %v %q", err, id)
	}
	if err := c.SetTaskScope(ctx, id, labScope); err != nil {
		t.Fatalf("scope: %v", err)
	}
	if strings.Join(f.scopeSet, ",") != "ip=127.0.0.1,subdomain=localhost" {
		t.Fatalf("scope not set: %v", f.scopeSet)
	}
	st, err := c.WaitForTask(ctx, id, 10*time.Millisecond)
	if err != nil || !taskDone(st) {
		t.Fatalf("wait: %v %+v", err, st)
	}
	fs, err := c.ListFindings(ctx, id)
	if err != nil || len(fs) != 1 || fs[0].VulnClass != "sql-injection" {
		t.Fatalf("findings: %v %+v", err, fs)
	}
}

func TestInitRejectsBadSetupToken(t *testing.T) {
	f := &fakeArtex{setupToken: "right", token: "x"}
	c, done := newClientTo(t, f)
	defer done()
	if err := c.Init(context.Background(), "wrong", "pw"); err == nil {
		t.Fatal("bad setup token accepted")
	}
}

func TestLoginRequiresCorrectPassword(t *testing.T) {
	f := &fakeArtex{setupToken: "s", token: "x", password: "set"}
	c, done := newClientTo(t, f)
	defer done()
	if err := c.Login(context.Background(), "nope"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestWaitForTaskHonorsBudget(t *testing.T) {
	f := &fakeArtex{token: "x", taskStatus: "running"} // never finishes
	c, done := newClientTo(t, f)
	defer done()
	c.token = "x"
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	st, err := c.WaitForTask(ctx, "t1", 10*time.Millisecond)
	if err == nil {
		t.Fatal("expected budget deadline error")
	}
	if st == nil || st.Status != "running" {
		t.Fatalf("should still return last status for export: %+v", st)
	}
}

func TestListFindingsWrappedShape(t *testing.T) {
	// ARTEX may return {findings:[...]} instead of a bare array; accept both.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"findings": []map[string]any{{"vulnclass": "xss", "severity": "medium"}}})
	}))
	defer srv.Close()
	c := NewArtexClient(srv.URL)
	fs, err := c.ListFindings(context.Background(), "t1")
	if err != nil || len(fs) != 1 || fs[0].VulnClass != "xss" {
		t.Fatalf("wrapped findings: %v %+v", err, fs)
	}
}

func TestBuildReportConversion(t *testing.T) {
	findings := []ArtexFinding{
		{VulnClass: "sql-injection (CWE-89)", Name: "SQL injection", Severity: "critical",
			Summary: "param id", Evidence: "' OR 1=1", Assets: []ArtexFindingAsset{{Label: "POST http://127.0.0.1:8080/login"}}},
		{VulnClass: "reflected-xss", Severity: "medium", Summary: "reflected in q"},
		{VulnClass: "info-leak", Severity: "low", Summary: "version banner"},
	}
	rep := BuildReport("dynamic", "127.0.0.1:8080", "127.0.0.1:8080", findings, "task hit budget", 2000)
	if rep.Engine != "artex (dynamic)" {
		t.Fatalf("engine label: %q", rep.Engine)
	}
	if len(rep.Findings) != 3 {
		t.Fatalf("findings: %d", len(rep.Findings))
	}
	// severity mapping
	if rep.Findings[0].Severity != "error" || rep.Findings[1].Severity != "warning" || rep.Findings[2].Severity != "note" {
		t.Fatalf("severity map: %+v", rep.Findings)
	}
	// CWE extraction and source tag
	if rep.Findings[0].CWE != "CWE-89" || rep.Findings[0].Source != "artex" {
		t.Fatalf("cwe/source: %+v", rep.Findings[0])
	}
	// asset label becomes the location
	if !strings.Contains(rep.Findings[0].File, "127.0.0.1:8080/login") {
		t.Fatalf("location: %q", rep.Findings[0].File)
	}
	if rep.ModelNote != "task hit budget" {
		t.Fatalf("model note dropped: %q", rep.ModelNote)
	}
}

func TestBuildReportCapsFindings(t *testing.T) {
	var findings []ArtexFinding
	for i := 0; i < 50; i++ {
		findings = append(findings, ArtexFinding{VulnClass: "x", Severity: "low"})
	}
	rep := BuildReport("static", "src", "src", findings, "", 10)
	if len(rep.Findings) != 10 {
		t.Fatalf("not capped: %d", len(rep.Findings))
	}
}

// A static finding with no ARTEX asset must be anchored to the source path, not "127.0.0.1", and its
// summary must be preserved in the message (PC e2e: static findings showed 127.0.0.1 + dropped summary).
func TestBuildReportStaticLocationAndSummary(t *testing.T) {
	findings := []ArtexFinding{
		{VulnClass: "hardcoded-secret", Name: "Hardcoded API key", Severity: "high",
			Summary: "AWS key committed in config.go"}, // no Assets
	}
	rep := BuildReport("static", "the user's own code", "/work/target/config.go", findings, "", 10)
	if len(rep.Findings) != 1 {
		t.Fatalf("findings: %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.File != "/work/target/config.go" {
		t.Fatalf("static location not anchored to source: %q", f.File)
	}
	if !strings.Contains(f.Message, "Hardcoded API key") || !strings.Contains(f.Message, "AWS key committed") {
		t.Fatalf("summary dropped from message: %q", f.Message)
	}
}

// A static finding that cites a concrete file:line in its evidence should anchor there, not at the
// source folder with line 0 (PC e2e: static findings showed folder:0). Falls back otherwise.
func TestBuildReportExtractsFileLine(t *testing.T) {
	findings := []ArtexFinding{
		{VulnClass: "sql-injection", Name: "SQLi", Severity: "high",
			Evidence: "unsanitized input flows into the query at app.py:59 (string concatenation)"},
		{VulnClass: "cmd-injection", Name: "no ref", Severity: "medium",
			Evidence: "shell call with user input"}, // no file:line -> fallback
	}
	rep := BuildReport("static", "the user's own code", "/work/target", findings, "", 10)
	if len(rep.Findings) != 2 {
		t.Fatalf("findings: %d", len(rep.Findings))
	}
	if rep.Findings[0].File != "app.py" || rep.Findings[0].Line != 59 {
		t.Fatalf("file:line not extracted: %q:%d", rep.Findings[0].File, rep.Findings[0].Line)
	}
	if rep.Findings[1].File != "/work/target" || rep.Findings[1].Line != 0 {
		t.Fatalf("fallback location wrong: %q:%d", rep.Findings[1].File, rep.Findings[1].Line)
	}
}

// When ARTEX names the vulnerability class but omits a "CWE-nnn" id (seen with gpt-oss:20b on the PC),
// the converter fills the CWE column from a conservative name->id map; an explicit id always wins.
func TestCWENameFallbackFillsMissingId(t *testing.T) {
	findings := []ArtexFinding{
		{VulnClass: "os_command_injection", Name: "Command injection at /ping", Severity: "high"},
		{VulnClass: "sqli", Name: "SQL injection at /user", Severity: "critical"},
		{VulnClass: "credential", Name: "Hard-coded API key", Severity: "high"},
		{VulnClass: "sql-injection (CWE-89)", Name: "explicit wins", Severity: "high"}, // explicit id present
		{VulnClass: "business-logic", Name: "no standard class", Severity: "low"},      // no confident map
	}
	rep := BuildReport("static", "the user's own code", "/work/target", findings, "", 10)
	want := []string{"CWE-78", "CWE-89", "CWE-798", "CWE-89", ""}
	for i, w := range want {
		if rep.Findings[i].CWE != w {
			t.Fatalf("finding %d CWE = %q, want %q", i, rep.Findings[i].CWE, w)
		}
	}
}

// The REAL regression this guards against (PC run, 2026-12-13): ARTEX's status text stays "running"
// while its agents work, so an idle timer keyed on the status alone cut a busy scan short after the
// grace and reported a partial run "complete". WaitForTask must keep running while the activity probe
// reports model-call traffic (even with the status unchanged) and settle only once that traffic stops.
func TestWaitForTaskStaysAliveDuringActivityThenSettles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Status never changes: the only progress signal is the activity probe.
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "t1", "status": "running", "done": false})
	}))
	defer srv.Close()
	c := NewArtexClient(srv.URL)
	c.SetIdleGrace(50 * time.Millisecond)
	// Simulate a worker making model calls for ~150 ms (count rises), then going quiet (count frozen).
	start := time.Now()
	var frozen int64 = -1
	c.SetActivityProbe(func() (int64, bool) {
		elapsed := time.Since(start)
		if elapsed < 150*time.Millisecond {
			return int64(elapsed / (10 * time.Millisecond)), false // rising: a worker is active
		}
		if frozen < 0 {
			frozen = int64(elapsed / (10 * time.Millisecond))
		}
		return frozen, false // quiet: no more model calls
	})
	// A budget well past the active window so a settle, not the deadline, must end the wait.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := c.WaitForTask(ctx, "t1", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("a quiet task should settle, not hit the budget: %v", err)
	}
	if st == nil || !st.Settled {
		t.Fatalf("task should have settled once activity stopped: %+v", st)
	}
	// It must not have settled during the active window + before the grace elapsed afterwards.
	if waited := time.Since(start); waited < 150*time.Millisecond {
		t.Fatalf("settled too early (%v): it was cut off while the worker was still active", waited)
	}
}

// While the probe reports a call in flight or queued (busy), WaitForTask must NEVER settle, even if
// the activity count and status are unchanged — a worker is mid-call. Here it only ends at the budget.
func TestWaitForTaskNeverSettlesWhileBusy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "t1", "status": "running", "done": false})
	}))
	defer srv.Close()
	c := NewArtexClient(srv.URL)
	c.SetIdleGrace(30 * time.Millisecond)
	c.SetActivityProbe(func() (int64, bool) { return 7, true }) // always busy, count never changes
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	st, err := c.WaitForTask(ctx, "t1", 10*time.Millisecond)
	if err == nil {
		t.Fatal("a busy task must not settle; it should run to the budget")
	}
	if st != nil && st.Settled {
		t.Fatal("settled while a worker was in flight")
	}
}

// Without an activity probe, idle-settle is disabled (CWE-754: the status text is not a reliable
// idleness signal), so WaitForTask runs to the budget rather than settling on elapsed time alone.
func TestWaitForTaskNoProbeNeverSettles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "t1", "status": "running", "done": false})
	}))
	defer srv.Close()
	c := NewArtexClient(srv.URL)
	c.SetIdleGrace(20 * time.Millisecond) // set, but no probe
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	st, err := c.WaitForTask(ctx, "t1", 10*time.Millisecond)
	if err == nil {
		t.Fatal("without an activity probe the task must run to the budget, not settle")
	}
	if st != nil && st.Settled {
		t.Fatal("settled without an activity probe")
	}
}

// WaitReady must ride out refused/failed calls while ARTEX opens its listener, and give up in time.
func TestWaitReady(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/status" || n.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	if err := NewArtexClient(srv.URL).WaitReady(context.Background(), 5*time.Second); err != nil {
		t.Fatalf("not ready: %v", err)
	}
	srv.Close()
	if err := NewArtexClient(srv.URL).WaitReady(context.Background(), 300*time.Millisecond); err == nil {
		t.Fatal("reported a closed server as ready")
	}
}
