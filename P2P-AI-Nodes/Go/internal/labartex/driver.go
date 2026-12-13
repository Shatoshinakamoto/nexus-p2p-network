// driver.go -- the ARTEX lab orchestration policy (ADR-063 section 8.3.3): the fixed sequence that
// brings one ARTEX task to completion inside the sealed lab and turns its findings into the lab's
// standard report. The process supervision (Postgres, the ARTEX server, the bridge) lives in
// cmd/p2plab-artex; this file is the part that is pure enough to unit-test against a fake API.
//
// Security: the task scope is pinned to loopback only (NIST AC-4; the netns blocks anything else
// regardless); the goal text is fixed by the mode, not taken from the caller, so a job cannot steer
// ARTEX off the person's own target; the whole run is bounded by the context deadline (the lab
// budget, CWE-400). Findings are untrusted and only ever become escaped report text.
package labartex

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab"
)

// ArtexAPI is the subset of the ARTEX client the orchestration needs; the real *ArtexClient
// satisfies it, and tests supply a fake.
type ArtexAPI interface {
	Init(ctx context.Context, setupToken, password string) error
	Login(ctx context.Context, password string) error
	DisableTool(ctx context.Context, key string) error
	CreateTask(ctx context.Context, description, goal string) (string, error)
	SetTaskScope(ctx context.Context, taskID string, scope []string) error
	WaitForTask(ctx context.Context, taskID string, interval time.Duration) (*TaskStatus, error)
	ListFindings(ctx context.Context, taskID string) ([]ArtexFinding, error)
}

// DriveConfig is the orchestration input, assembled from the runner-set environment.
type DriveConfig struct {
	Mode        string // "dynamic" | "static"
	SetupToken  string // one-time ARTEX setup token (generated per run)
	Password    string // ARTEX admin password (generated per run; never logged)
	TargetURL   string // loopback target for dynamic mode, e.g. http://127.0.0.1:8080
	TargetDesc  string // short human label of the target (its name/path), for the task + report
	TargetPath  string // absolute path to the target's OWN source inside the lab, for static review
	MaxFindings int
	PollEvery   time.Duration
}

// labScope is the only scope an ARTEX lab task is ever given. SECURITY: loopback only (NIST AC-4).
var labScope = []string{"127.0.0.1", "localhost"}

// goalFor returns the fixed task goal for a mode. SECURITY: fixed wording, never caller-supplied, so
// ARTEX is always aimed at the person's own loopback target and told to stay in scope and stop.
func goalFor(mode, targetURL, targetDesc, targetPath string) (description, goal string) {
	desc := strings.TrimSpace(targetDesc)
	if desc == "" {
		desc = "the user's own code"
	}
	// SECURITY: the source path is a fixed, runner-set container path under the lab workspace, never a
	// caller-supplied value; the netns and ARTEX's own loopback scope stop anything leaving (NIST AC-4).
	path := strings.TrimSpace(targetPath)
	srcClause := ""
	if path != "" {
		// Fault from the PC e2e: ARTEX's Read/file tool refuses paths outside its own task workspace,
		// but the shell (Bash) tool can read the mounted source. Tell agents to use the shell for the
		// source so they can actually open it. SECURITY: read-only inspection inside the sealed netns.
		srcClause = " The project's source is on disk at " + path +
			"; read it with the shell tool (e.g. `ls`, `cat`, `grep` under " + path + "), not the file-read tool."
	}
	switch mode {
	case "static":
		return "offline lab (static) — " + desc,
			"Review the source of the user's own project (" + desc + ") for security weaknesses." + srcClause +
				" You have no network. Do not attempt to reach any host. Record findings with evidence and stop."
	default: // dynamic
		t := strings.TrimSpace(targetURL)
		if t == "" {
			t = "http://127.0.0.1"
		}
		return "offline lab (dynamic) — " + desc,
			"Security-test the user's own application running at " + t + " (loopback only; " + desc + ")." + srcClause +
				" Stay strictly within scope 127.0.0.1/localhost — there is no other network. " +
				"Record each finding with the request/response evidence that proves it, then stop."
	}
}

// taskSucceeded reports whether a finished ARTEX task ended in success (as opposed to failed,
// errored or cancelled). SECURITY (fail-closed, CWE-754): anything that is not a clear success is
// treated as incomplete so its report cannot read as a clean result.
func taskSucceeded(st *TaskStatus) bool {
	if st == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(st.Status)) {
	case "done", "completed", "finished", "complete", "success", "succeeded":
		return true
	case "stopped":
		// "stopped" without an explicit failure is a clean operator/agent stop.
		return true
	}
	return false
}

// Drive runs the fixed ARTEX lab sequence and ALWAYS returns a non-nil report (fail-closed): if the
// run did not complete cleanly the report is marked Incomplete so it can never be read as a clean
// result, and the error is returned alongside so the caller can still exit non-zero. The report is
// written whether or not err is nil.
func Drive(ctx context.Context, api ArtexAPI, cfg DriveConfig) (*lab.Report, error) {
	if cfg.Mode == "" {
		cfg.Mode = "dynamic"
	}
	target := cfg.TargetDesc
	if cfg.Mode == "dynamic" && strings.TrimSpace(cfg.TargetURL) != "" {
		target = cfg.TargetURL
	}
	// fallbackLoc anchors a finding that carries no ARTEX asset: the mounted source path for a static
	// review (so it is not mislabelled "127.0.0.1"), the loopback target for a dynamic run (PC e2e).
	fallbackLoc := target
	if cfg.Mode == "static" && strings.TrimSpace(cfg.TargetPath) != "" {
		fallbackLoc = cfg.TargetPath
	}
	// incompleteReport builds the fail-closed empty report used when the run could not finish.
	incompleteReport := func(note string) *lab.Report {
		rep := BuildReport(cfg.Mode, target, fallbackLoc, nil, note, cfg.MaxFindings)
		rep.Incomplete = true
		return rep
	}
	if cfg.Mode != "dynamic" && cfg.Mode != "static" {
		return incompleteReport("ARTEX engine was not driven: invalid mode."), errors.New("artex mode must be dynamic or static")
	}
	// First-run setup is best-effort: on a reused data dir the account already exists and Init
	// errors; that is fine, we still log in.
	_ = api.Init(ctx, cfg.SetupToken, cfg.Password)
	if err := api.Login(ctx, cfg.Password); err != nil {
		return incompleteReport("ARTEX engine login failed; nothing was assessed."), err
	}
	// Disable the interactive operator tool: the lab is unattended, so ask_operator would only pause a
	// worker until the wall budget. Best-effort (a 404 on an older ARTEX is harmless); never fatal.
	if err := api.DisableTool(ctx, "ask_operator"); err != nil {
		log.Printf("labartex: could not disable ask_operator (non-fatal): %v", err)
	}
	desc, goal := goalFor(cfg.Mode, cfg.TargetURL, cfg.TargetDesc, cfg.TargetPath)
	taskID, err := api.CreateTask(ctx, desc, goal)
	if err != nil {
		return incompleteReport("ARTEX task could not be created; nothing was assessed."), err
	}
	// SECURITY: pin ARTEX's own scope gate to loopback too (defense in depth).
	if err := api.SetTaskScope(ctx, taskID, labScope); err != nil {
		return incompleteReport("ARTEX task scope could not be set; nothing was assessed."), err
	}
	st, waitErr := api.WaitForTask(ctx, taskID, cfg.PollEvery)
	// On a budget/deadline hit ctx is already done, so reading findings on it would fail; use a
	// fresh, short, bounded context so partial findings can still be exported (CWE-400, fail-closed).
	listCtx := ctx
	if waitErr != nil {
		var c2 context.CancelFunc
		listCtx, c2 = context.WithTimeout(context.Background(), 15*time.Second)
		defer c2()
	}
	findings, ferr := api.ListFindings(listCtx, taskID)
	if ferr != nil {
		note := "ARTEX run did not complete and its findings could not be read; target was not assessed."
		reason := ferr
		if waitErr != nil {
			reason = waitErr
		}
		return incompleteReport(note), reason
	}
	switch {
	case waitErr != nil:
		// Budget/deadline hit. The run is incomplete, but partial findings are still useful, so this
		// is not a hard failure when we got some: mark Incomplete (the report banner says "partial")
		// and return nil so the runner keeps the report. With NO findings, nothing was assessed, so
		// return an error too (fail-closed, CWE-754).
		note := "ARTEX task did not finish within the lab budget; only partial findings are reported — the target was not fully assessed."
		rep := BuildReport(cfg.Mode, target, fallbackLoc, findings, note, cfg.MaxFindings)
		rep.Incomplete = true
		if len(rep.Findings) == 0 {
			return rep, errors.New("artex hit the lab budget before assessing the target")
		}
		return rep, nil
	case st != nil && st.Settled:
		// ARTEX stopped advancing without formally closing its goal. In a static source review it often
		// cannot close the goal at all — that needs recorded network traffic, which an offline review
		// has none of — so a settle WITH findings is a finished review, not a failure. With NO findings
		// we cannot claim the target was assessed, so stay incomplete (fail-closed, CWE-754) but do not
		// treat it as a hard error (it ran; it simply found nothing to report).
		note := "ARTEX stopped after recording " + strconv.Itoa(len(findings)) +
			" finding(s) (it did not formally close its goal — expected for a static review, which has " +
			"no network traffic to attach). Treated as a settled review."
		rep := BuildReport(cfg.Mode, target, fallbackLoc, findings, note, cfg.MaxFindings)
		if len(rep.Findings) == 0 {
			rep.Incomplete = true
			rep.ModelNote = "ARTEX stopped without recording any finding and did not formally close its " +
				"goal; the target was not confirmed assessed."
		}
		return rep, nil
	case !taskSucceeded(st):
		// The task finished but did NOT succeed (failed/errored/cancelled). This is exactly the fault
		// where an empty report could read as "clean": mark Incomplete and return an error so the
		// process exits non-zero, while the report is still written by the caller (fail-closed).
		status := "unknown"
		if st != nil && strings.TrimSpace(st.Status) != "" {
			status = st.Status
		}
		note := "ARTEX task ended without success (status: " + status + "); results are partial — the target was not fully assessed."
		rep := BuildReport(cfg.Mode, target, fallbackLoc, findings, note, cfg.MaxFindings)
		rep.Incomplete = true
		return rep, errors.New(note)
	default:
		return BuildReport(cfg.Mode, target, fallbackLoc, findings, "ARTEX task completed (status: "+st.Status+").", cfg.MaxFindings), nil
	}
}
