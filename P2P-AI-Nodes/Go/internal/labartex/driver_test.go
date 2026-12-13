// driver_test.go -- the ARTEX orchestration policy against a fake ArtexAPI. Asserts the fixed
// sequence, the loopback-only scope, the mode-driven goal text, and that a budget deadline still
// yields a report. No real ARTEX.
package labartex

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeAPI struct {
	inited      bool
	loggedIn    bool
	createdGoal string
	createdDesc string
	scope       []string
	findings    []ArtexFinding
	findingsErr error
	waitErr     error
	status      string
	loginErr    error
	disabled    []string
	settled     bool
}

func (f *fakeAPI) Init(ctx context.Context, s, p string) error { f.inited = true; return nil }
func (f *fakeAPI) DisableTool(ctx context.Context, key string) error {
	f.disabled = append(f.disabled, key)
	return nil
}
func (f *fakeAPI) Login(ctx context.Context, p string) error {
	if f.loginErr != nil {
		return f.loginErr
	}
	f.loggedIn = true
	return nil
}
func (f *fakeAPI) CreateTask(ctx context.Context, d, g string) (string, error) {
	f.createdDesc, f.createdGoal = d, g
	return "tX", nil
}
func (f *fakeAPI) SetTaskScope(ctx context.Context, id string, scope []string) error {
	f.scope = scope
	return nil
}
func (f *fakeAPI) WaitForTask(ctx context.Context, id string, iv time.Duration) (*TaskStatus, error) {
	return &TaskStatus{ID: id, Status: f.status, Settled: f.settled}, f.waitErr
}
func (f *fakeAPI) ListFindings(ctx context.Context, id string) ([]ArtexFinding, error) {
	return f.findings, f.findingsErr
}

func TestDriveDynamicHappyPath(t *testing.T) {
	f := &fakeAPI{status: "done", findings: []ArtexFinding{{VulnClass: "xss", Severity: "high"}}}
	rep, err := Drive(context.Background(), f, DriveConfig{
		Mode: "dynamic", SetupToken: "s", Password: "p", TargetURL: "http://127.0.0.1:8080",
		TargetDesc: "myapp", MaxFindings: 100, PollEvery: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("drive: %v", err)
	}
	if !f.inited || !f.loggedIn {
		t.Fatal("setup/login not done")
	}
	// scope pinned to loopback
	if strings.Join(f.scope, ",") != "127.0.0.1,localhost" {
		t.Fatalf("scope not loopback-only: %v", f.scope)
	}
	// goal names the loopback URL and stays in scope
	if !strings.Contains(f.createdGoal, "127.0.0.1:8080") || !strings.Contains(strings.ToLower(f.createdGoal), "loopback") {
		t.Fatalf("goal wrong: %q", f.createdGoal)
	}
	if rep.Engine != "artex (dynamic)" || len(rep.Findings) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	// The unattended lab must turn off the interactive operator tool so a worker cannot stall on it.
	if len(f.disabled) != 1 || f.disabled[0] != "ask_operator" {
		t.Fatalf("ask_operator not disabled: %v", f.disabled)
	}
}

func TestDriveStaticGoalNoNetwork(t *testing.T) {
	f := &fakeAPI{status: "done"}
	_, err := Drive(context.Background(), f, DriveConfig{Mode: "static", Password: "p", TargetDesc: "proj"})
	if err != nil {
		t.Fatalf("drive: %v", err)
	}
	if !strings.Contains(strings.ToLower(f.createdGoal), "no network") && !strings.Contains(strings.ToLower(f.createdGoal), "do not attempt to reach") {
		t.Fatalf("static goal should forbid network: %q", f.createdGoal)
	}
}

func TestDriveBudgetStillReports(t *testing.T) {
	f := &fakeAPI{status: "running", waitErr: context.DeadlineExceeded,
		findings: []ArtexFinding{{VulnClass: "sqli", Severity: "critical"}}}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "dynamic", Password: "p", TargetURL: "http://127.0.0.1:9"})
	if err != nil {
		t.Fatalf("budget should not be fatal when findings exist: %v", err)
	}
	if len(rep.Findings) != 1 || !strings.Contains(rep.ModelNote, "budget") {
		t.Fatalf("budget note/findings: %+v", rep)
	}
	// Partial, so fail-closed marks it incomplete even though it is not a hard error.
	if !rep.Incomplete {
		t.Fatal("budget-hit report must be marked incomplete")
	}
}

// A static review that settles (ARTEX stopped advancing, never closed its goal) WITH findings is a
// finished review, not a failure: complete, not incomplete, no error.
func TestDriveSettleWithFindingsIsComplete(t *testing.T) {
	f := &fakeAPI{status: "running", settled: true,
		findings: []ArtexFinding{{VulnClass: "sqli", Severity: "critical"}}}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "static", Password: "p", TargetDesc: "proj"})
	if err != nil {
		t.Fatalf("settle with findings should not error: %v", err)
	}
	if rep.Incomplete {
		t.Fatal("settle WITH findings must be complete, not incomplete")
	}
	if len(rep.Findings) != 1 || !strings.Contains(rep.ModelNote, "settled") {
		t.Fatalf("settle report wrong: %+v", rep)
	}
}

// A settle with NO findings cannot be claimed as a clean assessment: incomplete, but not a hard error.
func TestDriveSettleNoFindingsIncomplete(t *testing.T) {
	f := &fakeAPI{status: "running", settled: true}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "static", Password: "p", TargetDesc: "proj"})
	if err != nil {
		t.Fatalf("settle with no findings is not a hard error: %v", err)
	}
	if !rep.Incomplete {
		t.Fatal("settle with no findings must be incomplete")
	}
}

// A budget hit with NO findings assessed nothing, so it is a hard error AND an incomplete report.
func TestDriveBudgetNoFindingsIsError(t *testing.T) {
	f := &fakeAPI{status: "running", waitErr: context.DeadlineExceeded}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "dynamic", Password: "p", TargetURL: "http://127.0.0.1:9"})
	if err == nil {
		t.Fatal("budget hit with no findings must be an error")
	}
	if rep == nil || !rep.Incomplete {
		t.Fatalf("must still return an incomplete report: %+v", rep)
	}
}

// A task that finished without success must be an error and an incomplete report, so an empty result
// can never read as a clean pass (fail-closed, CWE-754).
func TestDriveFailedTaskIsIncomplete(t *testing.T) {
	f := &fakeAPI{status: "failed"}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "static", Password: "p", TargetDesc: "proj"})
	if err == nil {
		t.Fatal("failed task must return an error")
	}
	if rep == nil || !rep.Incomplete {
		t.Fatalf("failed task must yield an incomplete report, got %+v", rep)
	}
}

// Even when findings cannot be read at all, a non-nil incomplete report is returned (never nil), so
// the caller always has something to write.
func TestDriveFindingsUnreadableStillReports(t *testing.T) {
	f := &fakeAPI{status: "done", findingsErr: errors.New("boom")}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "static", Password: "p", TargetDesc: "proj"})
	if err == nil {
		t.Fatal("unreadable findings must return an error")
	}
	if rep == nil || !rep.Incomplete {
		t.Fatalf("must still return an incomplete report: %+v", rep)
	}
}

func TestDriveRejectsBadMode(t *testing.T) {
	rep, err := Drive(context.Background(), &fakeAPI{}, DriveConfig{Mode: "nmap"})
	if err == nil {
		t.Fatal("bad mode accepted")
	}
	if rep == nil || !rep.Incomplete {
		t.Fatalf("bad mode must still return an incomplete report: %+v", rep)
	}
}

func TestDriveLoginFailureFatal(t *testing.T) {
	f := &fakeAPI{loginErr: errors.New("nope")}
	rep, err := Drive(context.Background(), f, DriveConfig{Mode: "dynamic", Password: "p"})
	if err == nil {
		t.Fatal("login failure should be fatal")
	}
	// Fail-closed: even a setup failure returns a non-nil report the caller can write, marked incomplete.
	if rep == nil || !rep.Incomplete {
		t.Fatalf("login failure must still return an incomplete report: %+v", rep)
	}
}

// The static-mode goal tells agents to read the source via the shell (ARTEX's file-read tool refuses
// paths outside its task workspace; the shell can read the mounted source — PC e2e fault 5).
func TestStaticGoalReadsSourceViaShell(t *testing.T) {
	f := &fakeAPI{status: "done"}
	_, err := Drive(context.Background(), f, DriveConfig{Mode: "static", Password: "p", TargetDesc: "proj", TargetPath: "/work/target"})
	if err != nil {
		t.Fatalf("drive: %v", err)
	}
	g := strings.ToLower(f.createdGoal)
	if !strings.Contains(f.createdGoal, "/work/target") || !strings.Contains(g, "shell") {
		t.Fatalf("static goal should point at the source path via the shell: %q", f.createdGoal)
	}
}
