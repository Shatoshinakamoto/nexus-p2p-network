package gateway

// runs.go -- POST /v1/runs: run a job in the sandbox runner of an attached peer (platform
// roadmap phase 3, docs/features/sandbox-runner.md).
//
// Flow: client -> gateway (this file: auth, strict validation, peer choice) -> signed run_job
// command (node_attach.go) -> node (its own policy; forwards the envelope unchanged) ->
// p2psandbox runner (verifies the signature again, runs the steps with no network) -> evidence
// back the same way -> this file re-validates it and answers the client.
//
// Inputs / trust boundaries:
//   - The request body is untrusted client input. Every field is allow-listed and bounded here
//     (defense in depth: the runner validates the same fields again against its own limits).
//   - The peer's answer is untrusted: a peer may be dishonest or compromised. The evidence is
//     rebuilt from allow-listed fields only, bound to this run's job id and size-bounded, and
//     the artifact's size and SHA-256 are recomputed. The archive is opened and every member is
//     checked against the per-file list (path, size, SHA-256; no extra, missing, duplicate,
//     non-regular or traversing entries), with decompression bounded (CWE-409, CWE-22). It stays
//     "self_reported": the gateway cannot prove that the peer ran the job as described.
//
// Security controls:
//   - Off by default: GATEWAY_EXEC=off answers 404 (NIST CM-7). "admin" needs an admin key,
//     "all" any key (AC-3, AC-6). Per-key and gateway-wide concurrency limits plus a run cap
//     (GATEWAY_RUN_MAX_CONCURRENT) bound memory and peer load (CWE-770).
//   - The request, the signed command and the peer's result are all size-bounded (CWE-400,
//     CWE-770); the larger result bound applies only to a peer with a run outstanding.
//   - Only approved, routed peers whose runner reports network "none" are chosen, and only when
//     the peer's mode serves the request's origin (deny by default, as for chat).
//   - A peer's error text passes through only if it matches a short allow-list (CWE-117,
//     CWE-209); otherwise a fixed text is returned.
//   - Audit: one log line per run with job id, key id, peer and outcome. Never argv, env, file
//     content or output (CWE-532, NIST AU-2, AU-3).
//   - Inputs by reference ("inputs": [{name, file_id}]): only the caller's own, available
//     (scanned, not quarantined) records are accepted (CWE-639, NIST AC-3). Their size and
//     SHA-256 come from the gateway's record, never from the client, go into the signed command,
//     and a grant for exactly those files and that one peer lets the node download them; it is
//     revoked when the run ends (CWE-613). The runner checks the content against the signed
//     digests (CWE-345).
//
// Dependencies: Go standard library only.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/uploads"
)

// Request limits. The runner's own defaults are the same or lower (P2P-AI-Nodes/Go/internal/
// sandbox/spec.go), and it refuses anything over them; these bound what the gateway accepts at all.
const (
	runMaxSteps      = 16
	runMaxArgs       = 64
	runMaxArgBytes   = 4096
	runMaxFiles      = 256
	runMaxCollect    = 32
	runMaxEnv        = 32
	runMaxWallS      = 3600
	runDefaultWallS  = 300
	runMaxPathBytes  = 1024
	runMaxPathDepth  = 32
	runMaxStreamOut  = 1 << 20  // bytes of stdout or stderr per step accepted back from a peer
	runMaxArtifactN  = 4096     // file names in an artifact accepted back from a peer
	runMaxUnzipBytes = 64 << 20 // content bytes of an artifact (the runner's highest P2P_SANDBOX_MAX_ARTIFACT_BYTES)
	runResultMarginS = 60       // heartbeat delivery and the result's way back, on top of wall_s
)

var (
	// The same rules as the runner's CleanRel and env checks (spec.go), so a request the
	// gateway accepts is not refused there for its shape.
	runComponentRe = regexp.MustCompile(`^[A-Za-z0-9 ._+@=,#%~()\[\]{}-]{1,255}$`)
	runEnvNameRe   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	runReservedEnv = map[string]bool{"HOME": true, "TMPDIR": true, "PATH": true, "PWD": true, "SHELL": true, "USER": true}
	runSHA256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Peer answers.
	runVersionRe   = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)
	runSignalRe    = regexp.MustCompile(`^[a-z0-9 ]{1,40}$`)
	runStartErrRe  = regexp.MustCompile(`^[a-z_]{1,32}$`)
	runArtifactRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	runPeerMessage = regexp.MustCompile(`^[A-Za-z0-9 _.,:;()\[\]/-]{1,200}$`)
	runRequestKeys = map[string]bool{"files": true, "inputs": true, "steps": true, "env": true, "collect": true, "wall_s": true, "stop_on_failure": true, "requirements": true}
	runFileIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// "cancelled" only appears when the gateway sent cancel_run (abandonRun); accepted so such an
	// answer still validates if it arrives.
	runStatusValues = map[string]bool{"succeeded": true, "failed": true, "timed_out": true, "cancelled": true}
)

// sandboxCaps is the validated "sandbox" record a node sends in its capabilities: the runner's
// GET /v1/sandbox/info (version, network, limits, platform).
type sandboxCaps struct {
	Version string
	// Isolation is where the peer runs code: isoContainer, isoHostOS or isoPolicyOnly (ADR-028).
	Isolation     string
	MaxWallS      int
	MaxSteps      int
	MaxFiles      int   // input files per job (inline and by reference)
	MaxFilesBytes int64 // decoded input bytes per job
	// Inputs is true when the runner (features) and the node (node_features) both handle
	// inputs by reference ("inputs_v1"); jobs with inputs go only to such peers.
	Inputs bool
	// Workspace is true when both also handle snapshots of a project copy ("workspace_v1",
	// sandbox workspace tools, node_workspace_sandbox.go), within the runner's snapshot limits.
	Workspace         bool
	MaxStepS          int
	MaxWorkspaceFiles int
	MaxWorkspaceBytes int64
	// Sessions is true when the runner and the node both keep process sessions ("sessions_v1",
	// shell_session_tools.go) of at least a minute; MaxSessionS is the runner's longest session.
	Sessions    bool
	MaxSessionS int
	Platform    *PlatformCaps
	// Backend is the Windows sandbox backend the runner uses (flow.WindowsBackends: vm,
	// appcontainer, codex-elevated, codex-restricted; "" for other runners). Backends are all the
	// ones the node can serve. An older Windows record without the field is read as vm
	// (container) or appcontainer (host-os), the only two such runners before the field existed.
	Backend  string
	Backends []string
	// CopyKind is "universal" for the universal sandbox container (ADR-035 U2; sandbox.copy_kind),
	// "" for an OS runner. Universal copies go only to such runners and other copies never there.
	CopyKind string
	// Lab is the offline-lab record (ADR-063, lab.go) when this runner serves labs: its signing
	// public key, the engines its image carries, and whether it is in lab service. nil otherwise.
	// A lab runner takes lab jobs only, and no other runner takes a lab (labs.go).
	Lab *labCaps
}

// labCaps is the validated "lab" record of a sandbox that serves offline security labs (ADR-063).
type labCaps struct {
	Pubkey  string
	Engines []string
	OK      bool
	Profile string
}

// listHas reports whether v is a list of strings that contains want.
// listHasStr reports whether a []string slice contains want.
func listHasStr(l []string, want string) bool {
	for _, s := range l {
		if s == want {
			return true
		}
	}
	return false
}

func listHas(v any, want string) bool {
	l, _ := v.([]any)
	for _, x := range l {
		if s, _ := x.(string); s == want {
			return true
		}
	}
	return false
}

// Runner isolation values of a sandbox record (NODE-SPEC section 3, ADR-028).
const (
	isoContainer  = "container"
	isoHostOS     = "host-os"
	isoPolicyOnly = "policy-only"
)

// runnerAccepted reports whether this gateway sends code to a runner with s's isolation.
//
// SECURITY: deny by default (NIST AC-4, CM-7): "container" always; "host-os" only with
// GATEWAY_ACCEPT_HOST_RUNNERS; "policy-only" only with GATEWAY_ACCEPT_POLICY_ONLY_RUNNERS as
// well. Anything else was already refused by parseSandboxCaps.
func runnerAccepted(c *Config, s *sandboxCaps) bool {
	// SECURITY: the Codex restricted-token mode limits neither reads nor network, so it is only
	// for commands a person starts on their own computer; this gateway never sends it code of
	// any origin (CWE-269, NIST AC-6). Such a peer is treated as having no runner.
	if s.Backend == flow.BackendCodexRestricted {
		return false
	}
	switch s.Isolation {
	case isoContainer:
		return true
	case isoHostOS:
		return c.AcceptHostRunners
	case isoPolicyOnly:
		return c.AcceptHostRunners && c.AcceptPolicyOnlyRunners
	}
	return false
}

// hostCodeAllowed reports whether code with this signed origin may go to p's runner: code from
// the public network (origin public_network) or the master gateway (origin master, ADR-032 M2: isolation is never
// bypassed) reaches a host runner only with
// GATEWAY_PUBLIC_HOST_CODE. Every peer choice for code calls it next to peerServesOrigin.
// SECURITY: NIST AC-4; a container runner is not affected. Caller holds a.mu.
func hostCodeAllowed(c *Config, p *attachedPeer, origin string) bool {
	return p.sandbox == nil || p.sandbox.Isolation == isoContainer || !strangerOrigin(origin) || c.PublicHostCode
}

// parseSandboxCaps validates a node's "sandbox" capabilities record.
//
// Returns (nil, nil) when v is absent, or an error naming the field (never its value) when the
// record is malformed. SECURITY: a runner that does not report network "none" is refused, so a
// dev-mode runner with network (P2P_SANDBOX_ALLOW_NETWORK=1) never receives jobs (CWE-20). The
// one exception is isolation "policy-only", which must report network "host" (it has no OS
// sandbox, so claiming "none" would be false); whether such a runner gets code at all is
// runnerAccepted's decision. An unknown isolation makes the record invalid (fail closed).
func parseSandboxCaps(v any) (*sandboxCaps, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(Map)
	if !ok {
		return nil, errors.New("sandbox must be an object")
	}
	ver, _ := m["version"].(string)
	if !runVersionRe.MatchString(ver) {
		return nil, errors.New("sandbox.version is invalid")
	}
	iso := isoContainer
	if v, has := m["isolation"]; has && v != nil {
		str, _ := v.(string)
		if str != isoContainer && str != isoHostOS && str != isoPolicyOnly {
			return nil, errors.New("sandbox.isolation is invalid")
		}
		iso = str
	}
	if iso == isoPolicyOnly {
		if m["network"] != "host" {
			return nil, errors.New("sandbox.network of a policy-only runner is not host")
		}
	} else if m["network"] != "none" {
		return nil, errors.New("sandbox.network is not none")
	}
	lim, _ := m["limits"].(Map)
	s := &sandboxCaps{Version: ver, Isolation: iso, MaxWallS: int(clampNum(lim["max_wall_s"], runMaxWallS)), MaxSteps: int(clampNum(lim["max_steps"], runMaxSteps)),
		MaxFiles: int(clampNum(lim["max_files"], runMaxFiles)), MaxFilesBytes: int64(clampNum(lim["max_files_bytes"], runMaxUnzipBytes)),
		Inputs: listHas(m["features"], "inputs_v1") && listHas(m["node_features"], "inputs_v1")}
	if s.MaxWallS < 1 || s.MaxSteps < 1 {
		return nil, errors.New("sandbox.limits are invalid")
	}
	// An absent max_step_s (a runner before 0.3.0 always reported it) means the wall clock.
	if s.MaxStepS = int(clampNum(lim["max_step_s"], float64(s.MaxWallS))); s.MaxStepS < 1 {
		s.MaxStepS = s.MaxWallS
	}
	// SECURITY: node data, clamped to the node's own ceilings (sandbox_workspace.go); a runner
	// with snapshots off (limits 0) is treated as not offering them (CWE-20).
	s.MaxWorkspaceFiles = int(clampNum(lim["max_workspace_files"], runMaxWorkspaceFiles))
	s.MaxWorkspaceBytes = int64(clampNum(lim["max_workspace_bytes"], runMaxWorkspaceBytes))
	s.Workspace = listHas(m["features"], "workspace_v1") && listHas(m["node_features"], "workspace_v1") &&
		s.MaxWorkspaceFiles >= 1 && s.MaxWorkspaceBytes >= 1
	// SECURITY: node data, clamped like the other limits; sessions need snapshots too (CWE-20).
	s.MaxSessionS = int(clampNum(lim["max_session_s"], 3600))
	s.Sessions = s.Workspace && listHas(m["features"], "sessions_v1") && listHas(m["node_features"], "sessions_v1") && s.MaxSessionS >= 60
	if pv, has := m["platform"]; has && pv != nil {
		p, err := ParsePlatform(pv)
		if err != nil {
			return nil, fmt.Errorf("sandbox.platform: %w", err)
		}
		s.Platform = p
	}
	if err := parseSandboxBackend(m, s); err != nil {
		return nil, err
	}
	if v, has := m["copy_kind"]; has && v != nil {
		// SECURITY: allow-list; the universal container is a Linux container runner with no
		// network (its hardening is the sandbox runner's), so the claim must agree (CWE-20).
		if v != syncOSUniversal {
			return nil, errors.New("sandbox.copy_kind is invalid")
		}
		if s.Isolation != isoContainer || s.Backend != "" || (s.Platform != nil && s.Platform.OS.Family != "linux") {
			return nil, errors.New("sandbox.copy_kind universal needs a Linux container runner")
		}
		s.CopyKind = syncOSUniversal
	}
	if lv, has := m["lab"]; has && lv != nil {
		lm, ok := lv.(Map)
		if !ok {
			return nil, errors.New("sandbox.lab must be an object")
		}
		pub, _ := lm["pubkey"].(string)
		if !hex64Re.MatchString(pub) {
			return nil, errors.New("sandbox.lab.pubkey is invalid")
		}
		// SECURITY: a lab runner must be a no-network container runner; the claim must agree
		// (CWE-20). A host or VM backend never serves labs (design section 4).
		if s.Isolation != isoContainer || s.Backend != "" || s.CopyKind != "" {
			return nil, errors.New("sandbox.lab needs a Linux container runner")
		}
		lc := &labCaps{Pubkey: pub, OK: lm["ok"] == true}
		if prof, _ := lm["profile"].(string); prof != "" {
			lc.Profile = prof
		}
		for _, e := range []string{"native", "artex", "decepticon"} {
			if listHas(lm["engines"], e) {
				lc.Engines = append(lc.Engines, e)
			}
		}
		if len(lc.Engines) == 0 {
			return nil, errors.New("sandbox.lab lists no known engine")
		}
		s.Lab = lc
	}
	return s, nil
}

// parseSandboxBackend reads the Windows sandbox backend fields of a sandbox record into s:
// "backend" (the one in use) and "backends" (every one the node can serve).
//
// SECURITY: both are allow-lists (CWE-20) and must agree with the isolation the record claims:
// vm runs in the VM (isolation container); appcontainer and the Codex modes run on the host
// (host-os), so GATEWAY_ACCEPT_HOST_RUNNERS still decides whether they get code at all. A record
// that breaks a rule is invalid (fail closed). The fields only ever keep work away from a peer
// or match a narrower allow-list, so a false claim cannot draw more work to it.
func parseSandboxBackend(m Map, s *sandboxCaps) error {
	win := s.Platform != nil && s.Platform.OS.Family == "windows"
	// Every name a runner may report: the Windows backends and the Linux native one (ADR-057).
	known := append(append([]string(nil), flow.WindowsBackends...), flow.LinuxBackends...)
	bv, has := m["backend"]
	if has && bv != nil {
		str, _ := bv.(string)
		if !containsStr(known, str) {
			return errors.New("sandbox.backend is invalid")
		}
		s.Backend = str
	}
	if lv, has := m["backends"]; has && lv != nil {
		arr, ok := lv.([]any)
		if !ok || len(arr) == 0 || len(arr) > len(known) {
			return errors.New("sandbox.backends is invalid")
		}
		for _, x := range arr {
			str, _ := x.(string)
			if !containsStr(known, str) || containsStr(s.Backends, str) {
				return errors.New("sandbox.backends is invalid")
			}
			s.Backends = append(s.Backends, str)
		}
		if s.Backend == "" || !containsStr(s.Backends, s.Backend) {
			return errors.New("sandbox.backends does not hold sandbox.backend")
		}
	}
	if s.Backend == "" && win {
		// Records from before the field: the VM runner or the AppContainer toolkit.
		switch s.Isolation {
		case isoContainer:
			s.Backend = flow.BackendVM
		case isoHostOS:
			s.Backend = flow.BackendAppContainer
		}
	}
	if s.Backend == "" {
		return nil
	}
	if len(s.Backends) == 0 {
		s.Backends = []string{s.Backend}
	}
	// SECURITY: a backend belongs to one OS: Windows names only on Windows runners, linux-native
	// only on Linux runners (a record without a platform may claim neither OS's routing, CWE-20).
	linux := s.Platform != nil && s.Platform.OS.Family == "linux"
	for _, b := range s.Backends {
		if containsStr(flow.LinuxBackends, b) && !linux {
			return errors.New("sandbox.backend linux-native and codex-linux are only for Linux runners")
		}
		if containsStr(flow.WindowsBackends, b) && s.Platform != nil && !win {
			return errors.New("sandbox.backend is only for Windows runners")
		}
	}
	// Each backend has one isolation; vm is the only one inside a VM.
	for _, b := range s.Backends {
		if (b == flow.BackendVM) != (s.Isolation == isoContainer) {
			return errors.New("sandbox.backend does not match sandbox.isolation")
		}
		if b != flow.BackendVM && s.Isolation != isoHostOS {
			return errors.New("sandbox.backend does not match sandbox.isolation")
		}
	}
	return nil
}

// runnerFamily is the OS family a peer's runner claims in its sandbox record ("" without a
// runner or a record). The claim is used only to keep work away from a peer (runs that name no
// OS, project copies), never to send it more, so a false claim cannot draw work to it.
// Caller holds a.mu.
func runnerFamily(p *attachedPeer) string {
	if p == nil || p.sandbox == nil || p.sandbox.Platform == nil {
		return ""
	}
	return p.sandbox.Platform.OS.Family
}

// cleanRunPath applies the runner's path rules: relative, no "." or "..", no empty or
// non-allow-listed components, at most 32 deep. "" is the workspace root (CWE-22).
func cleanRunPath(p string) (string, bool) {
	if p == "" || p == "." {
		return "", true
	}
	if len(p) > runMaxPathBytes || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(p, "/"), "/")
	if len(parts) > runMaxPathDepth {
		return "", false
	}
	for _, c := range parts {
		if c == "." || c == ".." || !runComponentRe.MatchString(c) {
			return "", false
		}
	}
	return strings.Join(parts, "/"), true
}

// runRequest is a validated POST /v1/runs body.
type runRequest struct {
	body   Map // the run_job body for the peer; job_id and origin are added when it is sent
	req    *Requirements
	wallS  int
	steps  int
	nFiles int        // inline files plus inputs
	inputs []runInput // inputs by reference, resolved by resolveRunInputs
	// Set by resolveRunInputs: the references sent in the signed command and their total size.
	refs       []syncRef
	inputBytes int64
	// inputOwner is the pseudo-owner whose records the grant covers: the caller's key id for the
	// caller's own files, "project:<id>" for the files of one project. All inputs of a run share
	// one owner, because a run has one grant (set by resolveRunInputs).
	inputOwner string
	// inputProject is the project the inputs come from ("" for the caller's own files), and
	// inputPaths the project path of each ref, in order, for the answer.
	inputProject string
	inputPaths   []string
	// maxFindings is the lab engine's finding cap (labs.go); 0 for an ordinary run.
	maxFindings int
	// labEngine is set for an offline-lab run (ADR-063, labs.go): the run goes only to a lab runner
	// that carries the engine, and an ordinary run never goes to a lab runner.
	labEngine string
}

// runInput is one entry of a request's inputs: {name, file_id} (a record of the caller) or
// {name?, project_id, path} (a file of a project the caller can read). projectID is "" for the
// first kind.
type runInput struct{ name, fileID, projectID, path string }

// btoi is 1 for true and 0 for false.
func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func badRun(msg string) *apiErr { return newErr(400, msg, "invalid_request") }

// parseRunRequest validates a POST /v1/runs body against an allow-list and builds the run_job
// body. Messages name the field only, never its value (CWE-117, CWE-209).
func parseRunRequest(b Map) (*runRequest, *apiErr) {
	for k := range b {
		if !runRequestKeys[k] {
			return nil, badRun("unknown field in run request")
		}
	}
	out := &runRequest{body: Map{}}
	var ok bool
	if out.wallS, ok = wholeIn(b, "wall_s", 1, runMaxWallS, runDefaultWallS); !ok {
		return nil, badRun(fmt.Sprintf("wall_s must be a whole number in 1-%d", runMaxWallS))
	}
	out.body["wall_s"] = out.wallS
	if v, has := b["stop_on_failure"]; has && v != nil {
		sf, isBool := v.(bool)
		if !isBool {
			return nil, badRun("stop_on_failure must be true or false")
		}
		out.body["stop_on_failure"] = sf
	}
	// Steps: argv arrays only, never a shell string (CWE-78).
	steps, isList := b["steps"].([]any)
	if !isList || len(steps) == 0 || len(steps) > runMaxSteps {
		return nil, badRun(fmt.Sprintf("steps must be a list of 1-%d objects", runMaxSteps))
	}
	outSteps := make([]any, 0, len(steps))
	for _, x := range steps {
		s, isMap := x.(Map)
		if !isMap {
			return nil, badRun("steps[] must be objects")
		}
		for k := range s {
			if k != "argv" && k != "cwd" && k != "timeout_s" {
				return nil, badRun("unknown field in steps[]")
			}
		}
		argv, isList := s["argv"].([]any)
		if !isList || len(argv) == 0 || len(argv) > runMaxArgs {
			return nil, badRun(fmt.Sprintf("steps[].argv must be a list of 1-%d strings", runMaxArgs))
		}
		for i, a := range argv {
			str, isStr := a.(string)
			// SECURITY: NUL would cut the argument at execve (CWE-158).
			if !isStr || len(str) > runMaxArgBytes || strings.IndexByte(str, 0) >= 0 || (i == 0 && str == "") {
				return nil, badRun("steps[].argv has an invalid entry")
			}
		}
		step := Map{"argv": argv}
		if v, has := s["cwd"]; has && v != nil {
			cwd, isStr := v.(string)
			c, good := cleanRunPath(cwd)
			if !isStr || !good {
				return nil, badRun("steps[].cwd is invalid")
			}
			step["cwd"] = c
		}
		t, good := wholeIn(s, "timeout_s", 1, out.wallS, out.wallS)
		if !good {
			return nil, badRun("steps[].timeout_s must be a whole number in 1-wall_s")
		}
		step["timeout_s"] = t
		outSteps = append(outSteps, step)
	}
	out.body["steps"], out.steps = outSteps, len(outSteps)
	// Files: the run_inference shape {name, gzip_b64, sha256}; the runner decodes, bounds the
	// decompressed size and checks each hash (CWE-409, CWE-345).
	if v, has := b["files"]; has && v != nil {
		files, isList := v.([]any)
		if !isList || len(files) > runMaxFiles {
			return nil, badRun(fmt.Sprintf("files must be a list of at most %d objects", runMaxFiles))
		}
		seen := map[string]bool{}
		outFiles := make([]any, 0, len(files))
		for _, x := range files {
			f, isMap := x.(Map)
			if !isMap || len(f) != 3 {
				return nil, badRun("files[] must be {name, gzip_b64, sha256}")
			}
			name, _ := f["name"].(string)
			clean, good := cleanRunPath(name)
			if !good || clean == "" || seen[clean] {
				return nil, badRun("files[].name is invalid or repeats")
			}
			seen[clean] = true
			data, isStr := f["gzip_b64"].(string)
			if _, err := base64.StdEncoding.Strict().DecodeString(data); !isStr || err != nil {
				return nil, badRun("files[].gzip_b64 is not valid base64")
			}
			sum, _ := f["sha256"].(string)
			if !runSHA256Re.MatchString(sum) {
				return nil, badRun("files[].sha256 must be 64 lowercase hex characters")
			}
			outFiles = append(outFiles, Map{"name": clean, "gzip_b64": data, "sha256": sum})
		}
		out.body["files"] = outFiles
		out.nFiles = len(outFiles)
	}
	// Inputs by reference: {name, file_id} of a record the caller owns. Size and SHA-256 are taken
	// from the gateway's record later (resolveRunInputs), never from the client (CWE-345).
	if v, has := b["inputs"]; has && v != nil {
		inputs, isList := v.([]any)
		if !isList || out.nFiles+len(inputs) > runMaxFiles {
			return nil, badRun(fmt.Sprintf("files and inputs must be at most %d together", runMaxFiles))
		}
		seen := map[string]bool{}
		if fl, _ := out.body["files"].([]any); fl != nil {
			for _, x := range fl {
				seen[x.(Map)["name"].(string)] = true
			}
		}
		for _, x := range inputs {
			f, isMap := x.(Map)
			if !isMap {
				return nil, badRun("inputs[] must be {name, file_id} or {name, project_id, path}")
			}
			in := runInput{}
			name, hasName := f["name"].(string)
			if pid, isProject := f["project_id"]; isProject {
				// A file of a project: allowed keys are exactly project_id, path and (optionally) name.
				var ok bool
				in.projectID, ok = pid.(string)
				in.path, _ = f["path"].(string)
				if _, hasFile := f["file_id"]; hasFile || !ok || !runFileIDRe.MatchString(in.projectID) ||
					len(f) != 2+btoi(hasName) || in.path == "" || len(in.path) > maxWorkspacePathBytes {
					return nil, badRun("inputs[] of a project must be {project_id, path} and optionally name")
				}
				if !hasName {
					name = in.path // the file keeps its project path inside the job
				}
			} else {
				if len(f) != 2 || !hasName {
					return nil, badRun("inputs[] must be {name, file_id} or {name, project_id, path}")
				}
				in.fileID, _ = f["file_id"].(string)
				if !runFileIDRe.MatchString(in.fileID) {
					return nil, badRun("inputs[].file_id must be 32 lowercase hex characters")
				}
			}
			clean, good := cleanRunPath(name)
			if !good || clean == "" || seen[clean] {
				return nil, badRun("inputs[].name is invalid or repeats a file or input")
			}
			seen[clean] = true
			in.name = clean
			// SECURITY: one grant covers one owner's records, so a run takes all its inputs from the
			// caller's own files or all from one project, never a mix (CWE-639, NIST AC-4).
			if len(out.inputs) > 0 && (in.projectID != out.inputs[0].projectID || (in.projectID == "") != (out.inputs[0].projectID == "")) {
				return nil, badRun("inputs must all be your own files, or all files of one project")
			}
			out.inputs = append(out.inputs, in)
		}
		out.nFiles += len(out.inputs)
	}
	if v, has := b["env"]; has && v != nil {
		env, isMap := v.(Map)
		if !isMap || len(env) > runMaxEnv {
			return nil, badRun(fmt.Sprintf("env must be an object of at most %d strings", runMaxEnv))
		}
		for k, val := range env {
			s, isStr := val.(string)
			// SECURITY: no loader variables (LD_*, CWE-427) and no names the runner sets itself.
			if !runEnvNameRe.MatchString(k) || strings.HasPrefix(k, "LD_") || runReservedEnv[k] ||
				!isStr || len(s) > runMaxArgBytes || strings.IndexByte(s, 0) >= 0 {
				return nil, badRun("env has an invalid entry")
			}
		}
		out.body["env"] = env
	}
	if v, has := b["collect"]; has && v != nil {
		l, isList := v.([]any)
		if !isList || len(l) > runMaxCollect {
			return nil, badRun(fmt.Sprintf("collect must be a list of at most %d paths", runMaxCollect))
		}
		paths := make([]any, 0, len(l))
		for _, x := range l {
			s, isStr := x.(string)
			c, good := cleanRunPath(s)
			if !isStr || !good {
				return nil, badRun("collect has an invalid path")
			}
			paths = append(paths, c)
		}
		out.body["collect"] = paths
	}
	req, e := ParseRequirements(b["requirements"])
	if e == nil {
		e = req.withoutMinScore()
	}
	if e != nil {
		return nil, e
	}
	out.req = req
	return out, nil
}

// resolveRunInputs looks up every input of rr in the caller's own records and puts the signed
// references {path, sha256, bytes, file_id} into the run_job body.
//
// SECURITY: a record of another key is "not found", never "forbidden", so ids cannot be probed
// (CWE-639, CWE-204); a quarantined, rejected or unscanned record is refused (NIST SI-3); the
// total is bounded by the runners' largest input budget (CWE-770). Messages name the position,
// never the id (CWE-209).
func (g *Gateway) resolveRunInputs(key *APIKey, rr *runRequest) *apiErr {
	if len(rr.inputs) == 0 {
		return nil
	}
	if g.AttachmentStore == nil {
		return newErr(400, "inputs need the gateway's file store, which is not configured", "invalid_request")
	}
	refs := make([]any, 0, len(rr.inputs))
	rr.inputOwner = key.ID
	var proj *Project
	if rr.inputs[0].projectID != "" {
		// SECURITY: a project the caller cannot read is "not found", like an unknown one (OWASP API1,
		// CWE-639, CWE-204). Reading the project's files for a job needs at least the viewer role.
		if g.projects == nil {
			return newErr(400, "project inputs need the gateway's workspaces, which are not configured", "invalid_request")
		}
		p, role, err := g.projects.Get(key.ID, rr.inputs[0].projectID)
		if err != nil || p == nil || !roleAtLeast(role, roleViewer) {
			return newErr(404, "inputs[0] was not found", "not_found")
		}
		proj, rr.inputOwner, rr.inputProject = p, p.recordOwner(), p.ID
	}
	for i, in := range rr.inputs {
		fileID := in.fileID
		if proj != nil {
			// The record id comes from the project's manifest (the current version), never from the client.
			entry := proj.Files[in.path]
			if entry == nil {
				return newErr(404, fmt.Sprintf("inputs[%d] was not found", i), "not_found")
			}
			fileID = entry.FileID
			rr.inputPaths = append(rr.inputPaths, in.path)
		}
		_, rec, err := g.AttachmentStore.ContentPath(rr.inputOwner, fileID)
		switch {
		case errors.Is(err, ErrAttachmentNotReady):
			return newErr(409, fmt.Sprintf("inputs[%d] is not available (quarantined, rejected or not scanned yet)", i), "conflict")
		case err != nil || rec == nil:
			return newErr(404, fmt.Sprintf("inputs[%d] was not found", i), "not_found")
		}
		if rr.inputBytes += rec.Size; rr.inputBytes > runMaxUnzipBytes {
			return badRun(fmt.Sprintf("inputs are larger than %d bytes together", runMaxUnzipBytes))
		}
		ref := syncRef{Path: in.name, SHA256: rec.SHA256, Bytes: rec.Size, FileID: rec.ID}
		rr.refs = append(rr.refs, ref)
		refs = append(refs, Map{"path": ref.Path, "sha256": ref.SHA256, "bytes": ref.Bytes, "file_id": ref.FileID})
	}
	rr.body["inputs"] = refs
	return nil
}

// runOrigin is the origin a peer's mode is checked against (NODE-SPEC section 4): the gateway
// vouches for admin keys only; everything else is "public".
func runOrigin(k *APIKey) string {
	if k.Role == "admin" {
		return "admin"
	}
	return "public"
}

// peerServesOrigin mirrors the node's own rule (P2P-AI-Nodes policy.go), so the gateway does
// not send a job the peer is going to refuse. The node still checks.
func peerServesOrigin(caps Map, origin string) bool {
	switch mode, _ := caps["mode"].(string); mode {
	case "", "PUBLIC":
		return true
	case "ADMIN_ONLY":
		return origin == "admin"
	default: // PRIVATE and TRUSTED serve owner/trusted origins, which the gateway never sends; DISABLED serves none
		return false
	}
}

// errMsgRunnersBusy is startRun's message when every matching runner has a job (test_matrix reports it as busy).
const errMsgRunnersBusy = "every matching sandbox peer is busy"

// startRun picks a peer for rr and queues the signed run_job. need is the caller's required
// trust level (requiredTrust): only a peer whose node is at that level or higher may receive
// the run. On success the caller must call finishRun(peerID, cid). bind, when not nil, is
// called with the chosen peer right before the command is signed, under a.mu, and may add to
// body (the input grant). A caller that passes bind to create a grant must hold a.wsync.mu
// (lock order: wsync.mu before a.mu, node_workspace.go), so the grant exists before the node
// can receive the command.
//
// SECURITY: a run's argv, environment and files (inline or by reference) are request data, so
// they reach only a node the caller's level allows, as prompts do (gateway-trust-levels.md;
// NIST AC-4): a grant is never made for a lower peer. When only lower peers match, the answer
// is 503 no_eligible_node, never a lower peer. The level is read with Node.Trust(), an atomic,
// so no other lock is taken under a.mu.
func (a *nodeAttach) startRun(rr *runRequest, body Map, origin string, need Trust, bind func(peerID string)) (peerID, name, cid string, ch chan Map, e *apiErr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	offline := time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
	ids := make([]string, 0, len(a.peers))
	for id := range a.peers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var best *attachedPeer
	busy, waiting, noInputs, lower, otherOS := false, false, false, false, false
	for _, id := range ids {
		p := a.peers[id]
		// SECURITY: only approved, routed (p.node != nil), live peers with a no-network runner
		// that serves this origin (deny by default, NIST AC-3).
		if p.node == nil || p.sandbox == nil || a.now().Sub(p.lastSeen) > offline || !peerServesOrigin(p.caps, origin) ||
			!hostCodeAllowed(&a.g.Cfg, p, origin) {
			continue
		}
		if rr.wallS > p.sandbox.MaxWallS || rr.steps > p.sandbox.MaxSteps {
			continue
		}
		// SECURITY: offline labs and ordinary runs never share a runner (ADR-063, NIST CM-7/AC-4):
		// a lab run goes only to a lab runner in service that carries the engine; an ordinary run
		// never goes to a lab runner.
		if (p.sandbox.Lab != nil) != (rr.labEngine != "") {
			continue
		}
		if rr.labEngine != "" && (!p.sandbox.Lab.OK || !listHasStr(p.sandbox.Lab.Engines, rr.labEngine)) {
			continue
		}
		// Inputs by reference only to a peer whose node and runner both handle them, and within
		// the runner's input limits (it would refuse the job otherwise).
		if len(rr.refs) > 0 && (!p.sandbox.Inputs || rr.nFiles > p.sandbox.MaxFiles || rr.inputBytes > p.sandbox.MaxFilesBytes) {
			noInputs = true
			continue
		}
		// SECURITY: a peer below the caller's trust level is never chosen (see above). It is
		// read first so a lower peer still being probed is not reported as "waiting": the
		// caller could not use it anyway.
		meetsTrust := p.node.Trust().Meets(need)
		// SECURITY: with probing on, requirements match only what the runner's toolchain probe
		// confirmed (probe.go); a runner not probed yet matches none (deny by default, CWE-345).
		if plat, wait := a.routingPlatform(p, rr.req); rr.req != nil && !rr.req.Meets(plat) {
			waiting = waiting || (wait && meetsTrust)
			continue
		}
		if !meetsTrust {
			lower = true
			continue
		}
		// SECURITY: a run that names no OS never goes to a Windows runner. Its steps were written
		// for the POSIX commands every runner had before the Windows release (sh, python3, uname),
		// and a run's argv must reach only the environment it was written for (deny by default,
		// NIST AC-3). A run for Windows asks for it: requirements {"os": "windows"}.
		if (rr.req == nil || rr.req.OS == "") && runnerFamily(p) == "windows" {
			otherOS = true
			continue
		}
		if p.runs > 0 {
			busy = true // a runner takes one job at a time
			continue
		}
		if best == nil || p.active < best.active {
			best = p
		}
	}
	if best == nil {
		var err *apiErr
		switch {
		case busy:
			err = newErr(503, errMsgRunnersBusy, "no_capacity")
		case waiting:
			err = newErr(503, "the sandbox peers that claim the requirements ("+rr.req.Describe()+") are still being probed", "no_capacity")
		case lower:
			return "", "", "", nil, errNoEligibleNode()
		case otherOS:
			err = newErr(503, `no sandbox peer is available for this run: the matching peers run Windows, which takes only runs that ask for it (requirements {"os": "windows"})`, "no_capacity")
		case rr.req != nil:
			err = newErr(503, "no sandbox peer meets the requirements ("+rr.req.Describe()+")", "no_capacity")
		case noInputs:
			err = newErr(503, "no sandbox peer accepts these inputs by reference (feature or size)", "no_capacity")
		default:
			err = newErr(503, "no sandbox peer is available for this run", "no_capacity")
		}
		err.retry = 5
		return "", "", "", nil, err
	}
	body["origin"] = origin
	if bind != nil {
		bind(best.peerID)
	}
	cid, ch, ok := a.enqueueLocked(best, "run_job", body, true)
	if !ok {
		err := newErr(503, "peer command queue is full", "no_capacity")
		err.retry = 5
		return "", "", "", nil, err
	}
	best.runs++
	return best.peerID, registryName(best.nodeName, best.peerID), cid, ch, nil
}

// abandonRunLocked stops a job the gateway no longer waits for (its client left, the wait timed
// out, the peer went offline, or a probe was dropped). When the signed run_job is still in the
// peer's queue it is removed, so it is never delivered; otherwise a signed cancel_run {job_id} is
// queued and the peer's runner stops the job (NODE-SPEC section 3.2). Best effort: the answer is
// not awaited, and a job that cannot be reached still ends by its own wall clock. Caller holds a.mu.
//
// SECURITY: signed like every command (Ed25519, 60 s life, nonce); it names only the job id this
// gateway chose, so it can stop nothing else (CWE-284). Stopping abandoned jobs frees the runner
// and its CPU and memory for the next run (CWE-400, NIST SC-5).
func (a *nodeAttach) abandonRunLocked(peerID, cid, jobID string) {
	p := a.peers[peerID]
	if p == nil {
		return
	}
	for i, env := range p.queue {
		if env["command_id"] == cid {
			p.queue = append(p.queue[:i:i], p.queue[i+1:]...)
			log.Printf("run: job %s withdrawn before delivery to peer %s", jobID, registryName(p.nodeName, peerID))
			return
		}
	}
	if _, _, ok := a.enqueueLocked(p, "cancel_run", Map{"job_id": jobID}, false); !ok {
		log.Printf("run: cancel of job %s not queued for peer %s (queue full); it ends by its wall clock", jobID, registryName(p.nodeName, peerID))
		return
	}
	log.Printf("run: cancel of job %s sent to peer %s", jobID, registryName(p.nodeName, peerID))
}

// abandonRun is abandonRunLocked for callers that do not hold a.mu.
func (a *nodeAttach) abandonRun(peerID, cid, jobID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.abandonRunLocked(peerID, cid, jobID)
}

// finishRun releases the peer's run slot and drops a result channel that was never used.
func (a *nodeAttach) finishRun(peerID, cid string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := a.peers[peerID]; p != nil {
		delete(p.results, cid)
		if p.runs > 0 {
			p.runs--
		}
	}
}

// runs serves POST /v1/runs.
func (g *Gateway) runs(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.Cfg.Exec == "" || g.Cfg.Exec == "off" || g.attach == nil {
		// SECURITY: the route does not exist unless the operator turned it on (NIST CM-7).
		return newErr(404, "not found", "not_found")
	}
	key, e := g.auth(ip, r, g.Cfg.Exec == "admin")
	if e != nil {
		return e
	}
	if e := g.enforce(key); e != nil {
		return e
	}
	// SECURITY: the trust level this run needs (the key's min_trust, raised by X-P2P-Trust); a bad
	// or repeated header is a 400 before anything else happens (trust.go, CWE-20).
	need, e := g.requiredTrust(r, key)
	if e != nil {
		return e
	}
	// SECURITY: bounded before decoding (CWE-770); files make runs bigger than chat bodies.
	b, e := g.readBodyLimit(w, r, g.Cfg.RunMaxRequestBytes)
	if e != nil {
		return e
	}
	rr, e := parseRunRequest(b)
	if e != nil {
		return e
	}
	if e := g.resolveRunInputs(key, rr); e != nil {
		return e
	}
	release, e := g.acquireSlots(key, true)
	if e != nil {
		return e
	}
	defer release()
	jobID := "run-" + randHex(8)
	infoOf(r.Context()).update(func(x *reqInfo) { x.jobID = jobID })
	rr.body["job_id"] = jobID
	var peerID, name, cid string
	var ch chan Map
	if len(rr.refs) == 0 {
		peerID, name, cid, ch, e = g.attach.startRun(rr, rr.body, runOrigin(key), need, nil)
	} else {
		// SECURITY: a grant for exactly these files, this key's records and the chosen peer only,
		// for no longer than the run can last; revoked when the run ends (CWE-639, CWE-613).
		grantHash := ""
		ttl := time.Duration(rr.wallS+runResultMarginS) * time.Second
		g.attach.wsync.mu.Lock()
		peerID, name, cid, ch, e = g.attach.startRun(rr, rr.body, runOrigin(key), need, func(pid string) {
			tok, h := g.attach.grantFilesLocked(pid, rr.inputOwner, rr.refs, ttl)
			rr.body["input_grant"], grantHash = tok, h
		})
		g.attach.wsync.mu.Unlock()
		if grantHash != "" {
			defer g.attach.revokeGrant(grantHash)
		}
	}
	if e != nil {
		return e
	}
	defer g.attach.finishRun(peerID, cid)
	infoOf(r.Context()).update(func(x *reqInfo) { x.node = name })
	started := time.Now()
	res, e := g.attach.awaitRun(r, peerID, ch, time.Duration(rr.wallS+runResultMarginS)*time.Second)
	if e != nil {
		// The client left, the wait timed out or the peer went offline: stop the job there too.
		g.attach.abandonRun(peerID, cid, jobID)
	}
	if e == nil {
		var out Map
		var zip []byte
		out, zip, e = parseRunResult(res, jobID, rr.steps, g.Cfg.RunMaxResultBytes)
		if e == nil {
			out["peer"] = name
			if len(rr.refs) > 0 {
				// From the gateway's own records (what was signed), not from the peer.
				in := make([]any, 0, len(rr.refs))
				for i, ref := range rr.refs {
					entry := Map{"name": ref.Path, "file_id": ref.FileID, "sha256": ref.SHA256, "bytes": ref.Bytes}
					if rr.inputProject != "" && i < len(rr.inputPaths) {
						entry["project_id"], entry["path"] = rr.inputProject, rr.inputPaths[i]
					}
					in = append(in, entry)
				}
				out["inputs"] = in
			}
			ev, _ := out["evidence"].(Map)
			if art, _ := ev["artifact"].(Map); art != nil {
				g.storeRunArtifact(out, art, zip, ArtifactInfo{Owner: key.ID, JobID: jobID, PeerID: peerID,
					Filename: jobID + ".zip", TTL: time.Duration(g.Cfg.ExportTTLSec * float64(time.Second))})
			}
			if len(zip) > 0 {
				// Slice D (docs/features/job-artifacts.md): every collected file is also its own artifact of
				// this job, owned by the caller's key; the run answer carries id, sha256, bytes, download_url.
				if res, err := g.registerJobOutputs(key.ID, jobID, "", peerID, "", runOutputsFromZip(zip)); err != nil {
					log.Printf("run: job %s outputs not registered", jobID)
				} else if len(res.Artifacts)+len(res.Skipped) > 0 {
					out["outputs"] = res.Map()
				}
			}
			// AU-2/AU-3: who ran what where, and the outcome. No argv, env, files or output.
			log.Printf("run: job %s key %s peer %s status %v in %d ms", jobID, key.ID, name, ev["status"], time.Since(started).Milliseconds())
			return ok(w, out)
		}
	}
	log.Printf("run: job %s key %s peer %s refused: %s", jobID, key.ID, name, e.code)
	return e
}

// awaitRun waits for the run's command_result, the peer going offline, the deadline, or the
// client leaving. On any error the caller cancels the job on the peer (abandonRun).
func (a *nodeAttach) awaitRun(r *http.Request, peerID string, ch chan Map, wait time.Duration) (Map, *apiErr) {
	res, e := a.awaitRunCtx(r.Context(), peerID, ch, wait)
	if e != nil && e.code == "cancelled" {
		e.msg = "client closed the request"
	}
	return res, e
}

// storeRunArtifact keeps a run's verified archive in the artifact registry (artifacts_api.go),
// owned by the caller's key, and replaces the inline copy with its id and download path. When the
// registry is off or refuses the archive (quota, size, type), the archive stays inline and
// art["store_error"] says why, so the client still gets it.
//
// SECURITY: provenance (owner, job, peer) comes from the gateway's own run state, never from the
// peer's answer; the registry applies its type allow-list, size cap, quota and quarantine
// (CWE-434, CWE-770, NIST SI-3).
func (g *Gateway) storeRunArtifact(out, art Map, zip []byte, info ArtifactInfo) {
	rec, err := g.registerArtifact(info, bytes.NewReader(zip))
	if err != nil {
		code := "unavailable"
		switch {
		case errors.Is(err, uploads.ErrQuota):
			code = "quota"
		case errors.Is(err, uploads.ErrTooLarge):
			code = "too_large"
		case errors.Is(err, uploads.ErrType):
			code = "type" // for example an empty archive, which does not sniff as a zip
		}
		art["store_error"] = code
		return
	}
	art["id"], art["state"], art["download_path"] = rec.ID, rec.State, "/v1/artifacts/"+rec.ID+"/download"
	delete(out, "artifact_zip_b64")
}

// parseRunResult validates a peer's command_result for run jobID and rebuilds the answer from
// allow-listed fields only. It also returns the artifact's verified bytes (nil without one).
//
// SECURITY: the evidence must name this run's job id (CWE-345, a result cannot be replayed
// into another run); every string is bounded; the zip must match the reported size and SHA-256.
// Unknown fields from the peer are dropped, so nothing unexpected reaches the client.
func parseRunResult(res Map, jobID string, nSteps int, maxBytes int64) (Map, []byte, *apiErr) {
	bad := func() *apiErr { return newErr(502, "the peer returned an invalid run result", "node_failed") }
	if okv, _ := res["ok"].(bool); !okv {
		return nil, nil, peerRunError(res)
	}
	result, _ := res["result"].(Map)
	ev, _ := result["evidence"].(Map)
	if ev == nil || ev["job_id"] != jobID {
		return nil, nil, bad()
	}
	status, _ := ev["status"].(string)
	ver, _ := ev["runner_version"].(string)
	startedAt, _ := ev["started_at"].(string)
	if !runStatusValues[status] || !runVersionRe.MatchString(ver) {
		return nil, nil, bad()
	}
	if _, err := time.Parse(time.RFC3339Nano, startedAt); err != nil {
		return nil, nil, bad()
	}
	steps, isList := ev["steps"].([]any)
	if !isList || len(steps) > nSteps {
		return nil, nil, bad()
	}
	outSteps := make([]any, 0, len(steps))
	for i, x := range steps {
		s, isMap := x.(Map)
		st, good := runStepResult(s, i)
		if !isMap || !good {
			return nil, nil, bad()
		}
		outSteps = append(outSteps, st)
	}
	out := Map{"object": "run", "id": jobID, "status": status, "verification": "self_reported"}
	evidence := Map{"job_id": jobID, "runner_version": ver, "status": status, "started_at": startedAt,
		"duration_ms": clampNum(ev["duration_ms"], 1e9), "steps": outSteps}
	zipB64, _ := result["artifact_zip_b64"].(string)
	var zip []byte
	if av, has := ev["artifact"]; has && av != nil {
		var good bool
		var art Map
		if art, zip, good = runArtifact(av, zipB64, maxBytes); !good {
			return nil, nil, bad()
		}
		evidence["artifact"] = art
		out["artifact_zip_b64"] = zipB64
	} else if zipB64 != "" {
		return nil, nil, bad() // a zip the evidence does not describe
	}
	out["evidence"] = evidence
	return out, zip, nil
}

// runStepResult rebuilds one step result; i is its expected index.
func runStepResult(s Map, i int) (Map, bool) {
	if s == nil || s["index"] != float64(i) {
		return nil, false
	}
	argv, isList := s["argv"].([]any)
	if !isList || len(argv) > runMaxArgs {
		return nil, false
	}
	for _, a := range argv {
		if str, isStr := a.(string); !isStr || len(str) > runMaxArgBytes {
			return nil, false
		}
	}
	cwd, _ := s["cwd"].(string)
	if _, good := cleanRunPath(cwd); !good {
		return nil, false
	}
	code, isNum := s["exit_code"].(float64)
	if !isNum || code != math.Trunc(code) || code < -1 || code > 255 {
		return nil, false
	}
	out := Map{"index": i, "argv": argv, "cwd": cwd, "exit_code": int(code),
		"timed_out": s["timed_out"] == true, "truncated": s["truncated"] == true,
		"duration_ms": clampNum(s["duration_ms"], 1e9), "stdout_bytes": clampNum(s["stdout_bytes"], 1e15),
		"stderr_bytes": clampNum(s["stderr_bytes"], 1e15)}
	for _, k := range []string{"stdout", "stderr"} {
		v, isStr := s[k].(string)
		if !isStr || len(v) > runMaxStreamOut || !utf8.ValidString(v) {
			return nil, false
		}
		out[k] = v
	}
	if sig, _ := s["signal"].(string); sig != "" {
		if !runSignalRe.MatchString(sig) {
			return nil, false
		}
		out["signal"] = sig
	}
	if se, _ := s["start_error"].(string); se != "" {
		if !runStartErrRe.MatchString(se) {
			return nil, false
		}
		out["start_error"] = se
	}
	return out, true
}

// runArtifact validates the artifact record against the zip that came with it and returns the
// rebuilt record and the archive's bytes.
func runArtifact(av any, zipB64 string, maxBytes int64) (Map, []byte, bool) {
	a, _ := av.(Map)
	name, _ := a["name"].(string)
	sum, _ := a["sha256"].(string)
	size, isNum := a["bytes"].(float64)
	files, isList := a["files"].([]any)
	if a == nil || !runArtifactRe.MatchString(name) || !runSHA256Re.MatchString(sum) || !isNum ||
		size < 0 || size != math.Trunc(size) || size > float64(maxBytes) || !isList || len(files) > runMaxArtifactN {
		return nil, nil, false
	}
	// SECURITY: recompute what the peer claims about the archive (CWE-345, CWE-354).
	zipBytes, err := base64.StdEncoding.Strict().DecodeString(zipB64)
	if err != nil || int64(len(zipBytes)) != int64(size) {
		return nil, nil, false
	}
	got := sha256.Sum256(zipBytes)
	if hex.EncodeToString(got[:]) != sum {
		return nil, nil, false
	}
	listing, good := runZipListing(zipBytes, files)
	if !good {
		return nil, nil, false
	}
	return Map{"name": name, "bytes": int64(size), "sha256": sum, "files": listing,
		"skipped": clampNum(a["skipped"], 1e9), "truncated": a["truncated"] == true}, zipBytes, true
}

// runZipListing checks the peer's per-file list ({path, bytes, sha256}, sorted by path, one
// entry per member) against the archive itself and returns the rebuilt list.
//
// Security: the archive is untrusted. Every member must be a regular file with a clean
// relative name (no "..", absolute paths, backslashes or control bytes: CWE-22), listed exactly
// once (no extra, missing or duplicate members), and its content must have the listed size and
// SHA-256 (CWE-345, CWE-354). Decompression is bounded by the listed sizes, whose sum is capped
// by runMaxUnzipBytes, so a zip bomb stops at the limit (CWE-409). Unsupported compression
// methods and encrypted members fail to open and are refused.
func runZipListing(zipBytes []byte, files []any) ([]any, bool) {
	type entry struct {
		size int64
		sum  string
		seen bool
	}
	want := make(map[string]*entry, len(files))
	listing := make([]any, 0, len(files))
	var total int64
	prev := ""
	for i, f := range files {
		m, isMap := f.(Map)
		p, _ := m["path"].(string)
		h, _ := m["sha256"].(string)
		n, isNum := m["bytes"].(float64)
		clean, good := cleanRunPath(p)
		// Sorted and strictly increasing, so a path cannot appear twice.
		if !isMap || !good || clean != p || p == "" || (i > 0 && p <= prev) || !runSHA256Re.MatchString(h) ||
			!isNum || n < 0 || n != math.Trunc(n) || n > runMaxUnzipBytes {
			return nil, false
		}
		if total += int64(n); total > runMaxUnzipBytes {
			return nil, false
		}
		prev = p
		want[p] = &entry{size: int64(n), sum: h}
		listing = append(listing, Map{"path": p, "bytes": int64(n), "sha256": h})
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) != len(files) {
		return nil, false
	}
	for _, zf := range zr.File {
		e := want[zf.Name]
		if e == nil || e.seen || !zf.Mode().IsRegular() || zf.UncompressedSize64 != uint64(e.size) {
			return nil, false
		}
		e.seen = true
		rc, err := zf.Open()
		if err != nil {
			return nil, false
		}
		h := sha256.New()
		// SECURITY: read at most one byte more than listed (CWE-409); archive/zip also checks the
		// member's CRC-32 and declared size when it reaches the end.
		n, err := io.Copy(h, io.LimitReader(rc, e.size+1))
		_ = rc.Close()
		if err != nil || n != e.size || hex.EncodeToString(h.Sum(nil)) != e.sum {
			return nil, false
		}
	}
	return listing, true
}

// peerRunCodes maps the codes a node or runner may report to the client's status. Anything
// else becomes a 502 with a fixed text.
// "aborted" is a node that could not download an input by reference because the record changed
// or the grant was refused.
var peerRunCodes = map[string]int{"invalid_argument": 400, "aborted": 409, "resource_exhausted": 503, "unavailable": 503}

// peerRunError turns a refused run into the client's error. The peer's message is passed on
// only for invalid_argument (it names the bad field) and only when it matches runPeerMessage.
func peerRunError(res Map) *apiErr {
	em, _ := res["error"].(Map)
	code, _ := em["code"].(string)
	status, known := peerRunCodes[code]
	if !known {
		return newErr(502, "the peer refused the run", "node_failed")
	}
	if status == 400 {
		msg := "the sandbox refused the job"
		if m, _ := em["message"].(string); runPeerMessage.MatchString(m) {
			msg = "the sandbox refused the job: " + m
		}
		return newErr(400, msg, "invalid_request")
	}
	if status == 409 {
		return newErr(409, "an input changed on the gateway while the run started; retry", "conflict")
	}
	e := newErr(503, "the peer's sandbox is busy or unavailable", "no_capacity")
	e.retry = 5
	return e
}

// validRunConfig checks the GATEWAY_EXEC / GATEWAY_RUN_* settings (fail closed, CWE-636).
func validRunConfig(c *Config) error {
	switch c.Exec {
	case "off", "admin", "all":
	default:
		return errors.New("GATEWAY_EXEC must be off, admin or all")
	}
	if c.Exec != "off" && c.NodeListen == "" {
		return errors.New("GATEWAY_EXEC needs GATEWAY_NODE_LISTEN: runs go only to attached peers' sandboxes")
	}
	// The signed command is the request in base64 inside a heartbeat answer, which nodes read up
	// to 64 MiB; 32 MiB of request leaves room for that expansion.
	if c.RunMaxRequestBytes < 64<<10 || c.RunMaxRequestBytes > 32<<20 {
		return errors.New("GATEWAY_RUN_MAX_REQUEST_BYTES must be 65536-33554432")
	}
	if c.RunMaxResultBytes < 1<<20 || c.RunMaxResultBytes > 64<<20 {
		return errors.New("GATEWAY_RUN_MAX_RESULT_BYTES must be 1048576-67108864")
	}
	if c.RunMaxConcurrent < 1 || c.RunMaxConcurrent > 64 {
		return errors.New("GATEWAY_RUN_MAX_CONCURRENT must be 1-64")
	}
	if c.RunProbe != "on" && c.RunProbe != "off" {
		return errors.New("GATEWAY_RUN_PROBE must be on or off")
	}
	switch c.OfflineLab {
	case "", "off", "on":
	default:
		return errors.New("GATEWAY_OFFLINE_LAB must be off or on")
	}
	if c.OfflineLab == "on" {
		if c.Exec == "" || c.Exec == "off" {
			return errors.New("GATEWAY_OFFLINE_LAB=on needs GATEWAY_EXEC on")
		}
		for _, e := range c.OfflineLabEngines {
			if e != "native" && e != "artex" && e != "decepticon" {
				return errors.New("GATEWAY_OFFLINE_LAB_ENGINES must list native, artex and/or decepticon")
			}
		}
		if len(c.OfflineLabEngines) == 0 {
			return errors.New("GATEWAY_OFFLINE_LAB_ENGINES must list native, artex and/or decepticon")
		}
		if c.OfflineLabMaxWallS < 60 || c.OfflineLabMaxWallS > 3600 {
			return errors.New("GATEWAY_OFFLINE_LAB_MAX_WALL_S must be 60-3600")
		}
		if c.OfflineLabPerKeyDay < 1 || c.OfflineLabPerKeyDay > 1000 {
			return errors.New("GATEWAY_OFFLINE_LAB_PER_KEY_DAY must be 1-1000")
		}
	}
	// SECURITY: tool ids or "all" alone; anything else stops start-up (CWE-20, fail closed).
	if len(c.OfflineLabApprovable) > 64 {
		return errors.New("GATEWAY_OFFLINE_LAB_APPROVABLE lists at most 64 tools")
	}
	for _, id := range c.OfflineLabApprovable {
		if (id == "all" && len(c.OfflineLabApprovable) != 1) || (id != "all" && !labToolIDRe.MatchString(id)) {
			return errors.New(`GATEWAY_OFFLINE_LAB_APPROVABLE must be "all" or a list of lab tool ids`)
		}
	}
	// SECURITY: at most maxLabApprovals plain tool ids with no repeats, so the signed list fits the runner's own
	// cap (CWE-20, CWE-770); anything else stops start-up (fail closed).
	if len(c.OfflineLabRequireApproval) > maxLabApprovals {
		return fmt.Errorf("GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL lists at most %d tools", maxLabApprovals)
	}
	for i, id := range c.OfflineLabRequireApproval {
		// "all" is refused on purpose: it would need an approval for every tool, more than one request can give.
		if id == "all" || !labToolIDRe.MatchString(id) || (i > 0 && c.OfflineLabRequireApproval[i-1] == id) {
			return errors.New("GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL must be a list of lab tool ids, each once")
		}
	}
	return nil
}
