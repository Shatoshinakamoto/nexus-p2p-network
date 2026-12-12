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
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lab"
)

// ArtexAPI is the subset of the ARTEX client the orchestration needs; the real *ArtexClient
// satisfies it, and tests supply a fake.
type ArtexAPI interface {
	Init(ctx context.Context, setupToken, password string) error
	Login(ctx context.Context, password string) error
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
		srcClause = " The project's source is on disk at " + path + "; read it there with your file tools."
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

// Drive runs the fixed ARTEX lab sequence and returns the finished report. It always returns a
// report when it got far enough to read findings, even if the task hit the budget (the deadline is
// not treated as a hard failure once findings exist).
func Drive(ctx context.Context, api ArtexAPI, cfg DriveConfig) (*lab.Report, error) {
	if cfg.Mode == "" {
		cfg.Mode = "dynamic"
	}
	if cfg.Mode != "dynamic" && cfg.Mode != "static" {
		return nil, errors.New("artex mode must be dynamic or static")
	}
	// First-run setup is best-effort: on a reused data dir the account already exists and Init
	// errors; that is fine, we still log in.
	_ = api.Init(ctx, cfg.SetupToken, cfg.Password)
	if err := api.Login(ctx, cfg.Password); err != nil {
		return nil, err
	}
	desc, goal := goalFor(cfg.Mode, cfg.TargetURL, cfg.TargetDesc, cfg.TargetPath)
	taskID, err := api.CreateTask(ctx, desc, goal)
	if err != nil {
		return nil, err
	}
	// SECURITY: pin ARTEX's own scope gate to loopback too (defense in depth).
	if err := api.SetTaskScope(ctx, taskID, labScope); err != nil {
		return nil, err
	}
	st, waitErr := api.WaitForTask(ctx, taskID, cfg.PollEvery)
	findings, ferr := api.ListFindings(ctx, taskID)
	if ferr != nil {
		if waitErr != nil {
			return nil, waitErr // budget hit and we could not even read findings
		}
		return nil, ferr
	}
	note := ""
	if waitErr != nil {
		note = "ARTEX task did not finish within the lab budget; findings so far are reported."
	} else if st != nil && st.Status != "" {
		note = "ARTEX task ended with status: " + st.Status + "."
	}
	target := cfg.TargetDesc
	if cfg.Mode == "dynamic" && strings.TrimSpace(cfg.TargetURL) != "" {
		target = cfg.TargetURL
	}
	return BuildReport(cfg.Mode, target, findings, note, cfg.MaxFindings), nil
}
