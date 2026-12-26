package composebroker

// run.go -- runs one compose test on the volunteer's engine and always cleans up (docs/features/compose-broker.md,
// section 2).
//
// Steps: plan (plan.go) -> pull every image anonymously and check it came from the named repository -> make the
// test's networks (internal, no host address; checked after creation) and volumes (tmpfs) -> create and start the
// services in dependency order -> one check (an exec in a running service, the exit code of a service, or "every
// service is up") -> states, exit codes and the end of each service's log -> remove everything with the test's
// label (and the images this test pulled, unless the volunteer keeps them).
//
// Inputs / trust boundary: a Request whose document a stranger wrote (the gateway signed the command; the server
// verified that). Containers of the test run the stranger's images and are hostile by assumption.
//
// SECURITY controls:
//   - The engine is asked only for what the plan holds, and each container gets fixed hardening: no capabilities,
//     no-new-privileges, no privileged mode, private namespaces, no published port, no device, json-file logs with
//     a size cap, limits for memory (no swap), CPU and processes (CIS Docker 5.3, 5.4, 5.10, 5.11, 5.12, 5.25, 5.28,
//     5.29; NIST AC-6, SC-6).
//   - Networks are internal and must have no host address (inhibit_ipv4; checked by inspection after creation,
//     the run stops when the engine did not honour it) (NIST SC-7, CWE-918).
//   - Images are pulled anonymously from allow-listed registries, checked against their repository digest, and
//     run by image ID, so a tag changed between pull and start cannot change what runs (CWE-494, SLSA).
//   - Every volume and every in-memory mount is tmpfs with a size, including the image's own VOLUME paths, so the
//     test writes nothing of its own to the volunteer's disk except its containers' layers, which a watchdog
//     measures against the disk budget (CWE-400).
//   - A time limit for the whole test, and clean-up by label in a fresh context, whatever happened (CWE-404,
//     CWE-459). A start-up sweep removes what a crash left (Sweep).
//   - Logs and outputs are bounded and returned as untrusted text; nothing of the document is logged here
//     (CWE-532, CWE-117).
//
// Dependencies: Go standard library only.

import (
	"context"
	"errors"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LabelKey marks every object a test makes; its value is the test id. Nothing else on the engine uses it: the
// allow-list removes labels from compose documents, so a test stack cannot set it either.
const LabelKey = "io.p2p-ai.compose-test"

// idRe is the shape of a test id (from the request id "ct_<hex>").
var idRe = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// Check is what decides the outcome.
type Check struct {
	Service string   // the service to check
	Command []string // run in Service once the stack is up; empty = wait for Service to exit and use its code
}

// Request is one compose test.
type Request struct {
	ID      string // 16-64 lower-case hex
	Doc     Map
	Check   *Check
	Timeout time.Duration
}

// ServiceResult is the report of one service.
type ServiceResult struct {
	Name          string `json:"name"`
	Image         string `json:"image"`
	ImageID       string `json:"image_id,omitempty"`
	State         string `json:"state"`
	Health        string `json:"health,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	OOMKilled     bool   `json:"oom_killed,omitempty"`
	Logs          string `json:"logs"`
	LogsTruncated bool   `json:"logs_truncated,omitempty"`
}

// CheckResult is the report of the check.
type CheckResult struct {
	Service         string `json:"service"`
	Mode            string `json:"mode"` // exec | exit | up
	ExitCode        *int   `json:"exit_code,omitempty"`
	Output          string `json:"output,omitempty"`
	OutputTruncated bool   `json:"output_truncated,omitempty"`
}

// Result is the answer of a test that ran (the outcome says whether it passed).
type Result struct {
	RequestID  string          `json:"request_id"`
	Outcome    string          `json:"outcome"` // passed | failed | unhealthy | timeout | start_failed | disk_budget
	Reason     string          `json:"reason,omitempty"`
	Services   []ServiceResult `json:"services"`
	Check      *CheckResult    `json:"check,omitempty"`
	Skipped    []string        `json:"skipped,omitempty"`
	Findings   []Map           `json:"findings,omitempty"`
	DurationMS int64           `json:"duration_ms"`
	Cleanup    string          `json:"cleanup"` // complete | partial
	Engine     string          `json:"engine"`
}

// Runner runs tests on one engine.
type Runner struct {
	Eng  *Engine
	Lim  Limits
	Logf func(format string, args ...any)
}

// NewRunner returns a runner for eng with lim.
func NewRunner(eng *Engine, lim Limits) *Runner {
	return &Runner{Eng: eng, Lim: lim, Logf: log.Printf}
}

// engineMajor returns the major version of the engine ("29.1.0" -> 29), 0 when unknown.
func engineMajor(v string) int {
	m, _, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(m)
	return n
}

// MinEngine is the oldest engine the broker runs tests on. SECURITY: CVE-2024-29018 (GHSA-mq39-4gv4-mvpx; checked
// on OSV 2026-11-12): containers on an internal network could resolve outside names through the engine's DNS, a way
// to send data out. Fixed in 23.0.11, 25.0.5 and 26.0.0; one bound of 26 keeps every older, unfixed or unsupported
// engine out without a list of patch levels.
const MinEngine = 26

// EngineOK reports whether the negotiated engine may run tests.
func (r *Runner) EngineOK() bool {
	return r.Eng.APIVersion() != "" && engineMajor(r.Eng.Server) >= MinEngine && r.Eng.ServerOS == "linux"
}

// test holds the objects of one running test.
type test struct {
	r        *Runner
	req      Request
	plan     *Plan
	label    string
	labels   map[string]string
	nets     map[string]string // logical -> engine id
	vols     map[string]string // logical -> engine name
	ids      map[string]string // service -> container id
	images   map[string]*ImageInfo
	pulled   []string // image IDs that were not on the engine before this test
	tty      map[string]bool
	diskOver chan struct{}
	mu       sync.Mutex // guards ids (the disk watchdog reads it while services start)
	// prefix starts every engine name of this test's objects ("p2pct-"; "p2psp-" for a space, space.go), so the two
	// kinds never take each other's objects.
	prefix string
	// adjust, when set, changes a container's HostConfig after containerBody filled it (space.go: the runtime of a
	// stronger isolation and the provider's read-only data volumes). SECURITY: only the broker's own code sets it.
	adjust func(s *ServicePlan, host map[string]any)
	// The next three are set for a space whose runtime has a network stack of its own (space_names.go): before a
	// container with networks (engine names) is created, after any container was created, and after one with networks
	// started.
	adjustNet func(host map[string]any, nets []string) error
	created   func(s *ServicePlan, id string)
	started   func(id string, nets []string) error
}

// Run runs req and returns its result. An *Error means the test did not start (refused or the engine failed
// before any service ran); everything made until then is removed as well.
func (r *Runner) Run(ctx context.Context, req Request) (*Result, *Error) {
	start := time.Now()
	if !idRe.MatchString(req.ID) {
		return nil, &Error{Code: "invalid_argument", Message: "the test id must be 16-64 lower-case hex characters"}
	}
	if req.Timeout <= 0 || req.Timeout > r.Lim.MaxTimeout {
		return nil, &Error{Code: "invalid_argument", Message: "timeout_s is out of range for this volunteer"}
	}
	plan, perr := BuildPlan(req.Doc, r.Lim)
	if perr != nil {
		return nil, perr
	}
	if c := req.Check; c != nil {
		found := false
		for _, s := range plan.Services {
			found = found || s.Name == c.Service
		}
		if !found {
			return nil, &Error{Code: "invalid_argument", Message: "check.service is not a service of the test"}
		}
	}
	if !r.EngineOK() {
		return nil, &Error{Code: "unavailable", Message: "the Docker engine is missing, not Linux containers, or older than 26.0", Reason: "engine"}
	}
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	t := &test{r: r, req: req, plan: plan, label: LabelKey + "=" + req.ID,
		labels: map[string]string{LabelKey: req.ID}, nets: map[string]string{}, vols: map[string]string{},
		ids: map[string]string{}, images: map[string]*ImageInfo{}, tty: map[string]bool{}, diskOver: make(chan struct{}),
		prefix: "p2pct-"}
	res := &Result{RequestID: "ct_" + req.ID, Skipped: plan.Skipped, Findings: plan.Findings, Engine: r.Eng.Server}
	// SECURITY: clean-up runs whatever happens, in its own context, so a timeout or a cancelled request cannot
	// leave the test's containers running on the volunteer's machine (CWE-404, CWE-459).
	defer func() {
		res.Cleanup = t.cleanup()
		res.DurationMS = time.Since(start).Milliseconds()
	}()
	// An error before any service runs is returned as an *Error; the deferred clean-up removes what was made.
	if err := t.pullAll(ctx); err != nil {
		return nil, err
	}
	if err := t.makeNetworks(ctx); err != nil {
		return nil, err
	}
	if err := t.makeVolumes(ctx); err != nil {
		return nil, err
	}
	wctx, wcancel := context.WithCancel(ctx)
	go t.watchDisk(wctx, cancel)
	res.Outcome, res.Reason, res.Check = t.runChecks(ctx)
	wcancel()
	select {
	case <-t.diskOver:
		res.Outcome, res.Reason = "disk_budget", "the containers wrote more than this volunteer allows to their own layers"
	default:
	}
	// Reports use a fresh short context: the test's own may have ended.
	rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer rcancel()
	res.Services = t.report(rctx)
	return res, nil
}

// pullAll pulls every image of the plan and checks it.
func (t *test) pullAll(ctx context.Context) *Error {
	var total int64
	for _, s := range t.plan.Services {
		key := s.Ref.String() + "|" + s.Platform
		if t.images[key] != nil {
			continue
		}
		local, before := t.r.Eng.InspectImage(ctx, s.Ref.String())
		// An image pinned by digest that is already here and carries that repository's digest is the same
		// content as the registry's (digests are content addresses), so it is not pulled again. Anything named
		// by a tag is always pulled: a tag can be moved, or point to an image only this engine has.
		pinnedHere := s.Ref.Digest != "" && before == nil && s.Platform == "" && repoDigestMatches(local.RepoDigests, s.Ref)
		if !pinnedHere {
			if err := t.r.Eng.Pull(ctx, s.Ref, s.Platform); err != nil {
				if ctx.Err() != nil {
					return &Error{Code: "timeout", Message: "the images were not pulled within the time limit"}
				}
				reason := "pull"
				var pe *PullError
				if errors.As(err, &pe) {
					reason = pe.Reason
				}
				return &Error{Code: "pull_failed", Message: "an image could not be pulled from its registry (see reason: rate_limited, not_found, denied or pull)", Reason: reason}
			}
		}
		info, err := t.r.Eng.InspectImage(ctx, s.Ref.String())
		if err != nil {
			return &Error{Code: "pull_failed", Message: "a pulled image could not be inspected", Reason: "inspect"}
		}
		if before != nil && IsStatus(before, 404) {
			t.pulled = append(t.pulled, info.ID)
		}
		// SECURITY: the image must carry a digest of the repository that was named, so an image that only exists
		// on this engine (built or tagged here) is never run under a public name (CWE-494).
		if !repoDigestMatches(info.RepoDigests, s.Ref) {
			return &Error{Code: "refused", Message: "an image does not come from the registry it names", Reason: "image_origin"}
		}
		total += info.Size
		if total > t.r.Lim.ImageBudget {
			return &Error{Code: "refused", Message: "the images are larger than this volunteer allows", Reason: "image_budget"}
		}
		t.images[key] = info
	}
	return nil
}

// repoDigestMatches reports whether one of digests ("name@sha256:...") names ref's repository (and ref's digest
// when it is pinned).
func repoDigestMatches(digests []string, ref ImageRef) bool {
	for _, d := range digests {
		r, ok := ParseImageRef(d)
		if !ok || r.Repo() != ref.Repo() {
			continue
		}
		if ref.Digest == "" || r.Digest == ref.Digest {
			return true
		}
	}
	return false
}

// objName is the engine name of a test object: <prefix><first 12 of id>-<logical name>.
func (t *test) objName(logical string) string {
	return t.prefix + t.req.ID[:12] + "-" + logical
}

// makeNetworks creates the test's networks and checks each has no host address.
//
// SECURITY: an internal network alone still gives the host an address on its bridge, through which a container
// reaches every host service that listens on all addresses. inhibit_ipv4 removes it; an engine that ignores the
// option (or a plugin that does not know it) is caught here and the test stops (NIST SC-7, fail closed).
func (t *test) makeNetworks(ctx context.Context) *Error {
	for _, n := range t.plan.Networks {
		id, err := t.r.Eng.CreateNetwork(ctx, t.objName(n), t.labels)
		if err != nil {
			return &Error{Code: "internal", Message: "the engine could not create a test network", Reason: "network"}
		}
		t.nets[n] = id
		info, err := t.r.Eng.InspectNetwork(ctx, id)
		if err != nil || !info.Internal || info.Options["com.docker.network.bridge.inhibit_ipv4"] != "true" {
			return &Error{Code: "refused", Message: "the engine made a test network that could reach the host", Reason: "network_unsafe"}
		}
		if engineMajor(t.r.Eng.Server) >= 28 {
			for _, c := range info.IPAM.Config {
				if c.Gateway != "" {
					return &Error{Code: "refused", Message: "the engine made a test network that could reach the host", Reason: "network_unsafe"}
				}
			}
		}
	}
	return nil
}

// makeVolumes creates the test's volumes, each a tmpfs of Lim.TmpfsBytes.
func (t *test) makeVolumes(ctx context.Context) *Error {
	for _, v := range t.plan.Volumes {
		name := t.objName("v-" + v)
		if err := t.r.Eng.CreateVolume(ctx, name, t.labels, t.r.Lim.TmpfsBytes); err != nil {
			return &Error{Code: "internal", Message: "the engine could not create a test volume", Reason: "volume"}
		}
		t.vols[v] = name
	}
	return nil
}

// containerBody builds the Engine API create body of service s.
//
// SECURITY: this is the whole of what the engine is asked for a container. Every key is set here from the plan or
// fixed; no part of the document is passed through (deny by default, CIS Docker 5.x, NIST AC-6).
func (t *test) containerBody(s *ServicePlan, img *ImageInfo) map[string]any {
	lim := t.r.Lim
	size := strconv.FormatInt(lim.TmpfsBytes, 10)
	var mounts []map[string]any
	covered := map[string]bool{}
	for _, m := range s.Mounts {
		covered[m.Target] = true
		if m.Type == "tmpfs" {
			mounts = append(mounts, map[string]any{"Type": "tmpfs", "Target": m.Target,
				"TmpfsOptions": map[string]any{"SizeBytes": lim.TmpfsBytes}})
			continue
		}
		mounts = append(mounts, map[string]any{"Type": "volume", "Source": t.vols[m.Source], "Target": m.Target,
			"ReadOnly": m.ReadOnly, "VolumeOptions": map[string]any{"NoCopy": false}})
	}
	tmpfs := map[string]string{}
	for _, p := range s.Tmpfs {
		covered[p] = true
		tmpfs[p] = "rw,nosuid,nodev,size=" + size
	}
	// SECURITY: an image's own VOLUME paths would become disk volumes the engine makes by itself; they get
	// in-memory mounts of the same bounded size instead (CWE-400).
	for p := range img.Config.Volumes {
		if !covered[p] && strings.HasPrefix(p, "/") && len(tmpfs) < lim.MaxVolumes {
			tmpfs[p] = "rw,nosuid,nodev,size=" + size
		}
	}
	host := map[string]any{
		"Mounts": mounts, "Tmpfs": tmpfs,
		"Memory": s.Memory, "MemorySwap": s.Memory, "NanoCpus": s.NanoCPUs, "PidsLimit": s.Pids,
		"CapDrop": []string{"ALL"}, "CapAdd": []string{}, "Privileged": false,
		"SecurityOpt":    []string{"no-new-privileges:true"},
		"ReadonlyRootfs": s.ReadOnly, "Init": s.Init,
		"RestartPolicy": map[string]any{"Name": "no"},
		"IpcMode":       "private", "CgroupnsMode": "private", "PidMode": "", "UTSMode": "", "UsernsMode": "",
		"PublishAllPorts": false, "PortBindings": map[string]any{}, "Devices": []any{}, "DeviceRequests": []any{},
		"Dns": []string{}, "DnsSearch": []string{}, "DnsOptions": []string{}, "ExtraHosts": []string{},
		"GroupAdd": []string{}, "Binds": []string{}, "VolumesFrom": []string{}, "Links": []string{},
		"OomScoreAdj": 500, "AutoRemove": false,
		"LogConfig": map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "1m", "max-file": "1"}},
		"Ulimits":   []map[string]any{{"Name": "nofile", "Soft": 4096, "Hard": 4096}},
	}
	net := map[string]any{}
	switch {
	case s.NetworkMode == "none":
		host["NetworkMode"] = "none"
	case strings.HasPrefix(s.NetworkMode, "service:"):
		host["NetworkMode"] = "container:" + t.ids[strings.TrimPrefix(s.NetworkMode, "service:")]
	default:
		first := s.Networks[0]
		host["NetworkMode"] = t.objName(first)
		net[t.objName(first)] = map[string]any{"Aliases": []string{s.Name}}
	}
	if t.adjust != nil {
		t.adjust(s, host)
	}
	// Every label key of this broker is set here, so a label that a stranger's image brings along cannot stand in
	// for one of ours.
	labels := map[string]string{}
	for k, v := range t.labels {
		labels[k] = v
	}
	key, _, _ := strings.Cut(t.label, "=")
	labels[key+".service"] = s.Name
	cfg := map[string]any{
		"Image": img.ID, "Env": s.Env, "WorkingDir": s.WorkingDir, "User": s.User,
		"Tty": s.Tty, "OpenStdin": false, "AttachStdin": false, "AttachStdout": false, "AttachStderr": false,
		"StopTimeout": s.StopTimeout, "HostConfig": host,
		"Labels":           labels,
		"NetworkingConfig": map[string]any{"EndpointsConfig": net},
	}
	if s.Hostname != "" && s.NetworkMode == "" {
		cfg["Hostname"] = s.Hostname
	}
	if s.StopSignal != "" {
		cfg["StopSignal"] = s.StopSignal
	}
	if s.CmdSet {
		cfg["Cmd"] = s.Cmd
	}
	if s.EntrySet {
		cfg["Entrypoint"] = s.Entrypoint
	}
	if h := s.Health; h != nil {
		hc := map[string]any{"Test": h.Test, "Interval": h.Interval.Nanoseconds(), "Timeout": h.Timeout.Nanoseconds(),
			"StartPeriod": h.StartPeriod.Nanoseconds(), "Retries": h.Retries}
		if !versionLess(t.r.Eng.APIVersion(), "1.44") {
			hc["StartInterval"] = h.StartInterval.Nanoseconds()
		}
		cfg["Healthcheck"] = hc
	}
	return cfg
}

// beforeCreate lets a space add the names of its neighbours to a container's body (space_names.go).
func (t *test) beforeCreate(body map[string]any, nets []string) *Error {
	if t.adjustNet == nil || len(nets) == 0 {
		return nil
	}
	if t.adjustNet(body["HostConfig"].(map[string]any), nets) != nil {
		return &Error{Code: "internal", Message: "the engine did not tell who is on the private network", Reason: "network"}
	}
	return nil
}

// afterStart lets a space tell the neighbours about a container that runs now.
func (t *test) afterStart(id string, nets []string) *Error {
	if t.started == nil || len(nets) == 0 {
		return nil
	}
	if t.started(id, nets) != nil {
		return &Error{Code: "internal", Message: "the names on the private network could not be set", Reason: "network"}
	}
	return nil
}

// startAll creates and starts every service in dependency order. It returns "" when all started, else an outcome and
// a reason.
func (t *test) startAll(ctx context.Context) (string, string) {
	for _, s := range t.plan.Services {
		if outcome, reason := t.waitDeps(ctx, s); outcome != "" {
			return outcome, reason
		}
		img := t.images[s.Ref.String()+"|"+s.Platform]
		var nets []string // engine names
		if s.NetworkMode == "" {
			for _, n := range s.Networks {
				nets = append(nets, t.objName(n))
			}
		}
		body := t.containerBody(s, img)
		if e := t.beforeCreate(body, nets); e != nil {
			return t.ended(ctx, "start_failed"), e.Message
		}
		id, err := t.r.Eng.CreateContainer(ctx, t.objName(s.Name), s.Platform, body)
		if err != nil {
			return t.ended(ctx, "start_failed"), "the engine could not create " + s.Name + " (check its settings)"
		}
		t.mu.Lock()
		t.ids[s.Name] = id
		t.mu.Unlock()
		t.tty[s.Name] = s.Tty
		if s.NetworkMode == "" {
			for _, n := range s.Networks[1:] {
				if err := t.r.Eng.ConnectNetwork(ctx, t.objName(n), id, []string{s.Name}); err != nil {
					return t.ended(ctx, "start_failed"), "the engine could not attach " + s.Name + " to its network"
				}
			}
		}
		if t.created != nil {
			t.created(s, id)
		}
		if err := t.r.Eng.StartContainer(ctx, id); err != nil {
			return t.ended(ctx, "start_failed"), s.Name + " did not start (a missing command or a wrong user, for example)"
		}
		if e := t.afterStart(id, nets); e != nil {
			return t.ended(ctx, "start_failed"), e.Message
		}
	}
	return "", ""
}

// runChecks starts the services in order and runs the check. It returns the outcome, a reason and the check's
// report.
func (t *test) runChecks(ctx context.Context) (string, string, *CheckResult) {
	if outcome, reason := t.startAll(ctx); outcome != "" {
		return outcome, reason, nil
	}
	c := t.req.Check
	if c != nil && len(c.Command) == 0 {
		code, err := t.r.Eng.WaitContainer(ctx, t.ids[c.Service])
		if err != nil {
			if ctx.Err() != nil {
				return "timeout", c.Service + " did not exit within the time limit", &CheckResult{Service: c.Service, Mode: "exit"}
			}
			return "failed", "the check service could not be waited for", &CheckResult{Service: c.Service, Mode: "exit"}
		}
		return passFail(code), "", &CheckResult{Service: c.Service, Mode: "exit", ExitCode: &code}
	}
	if outcome, reason := t.waitUp(ctx); outcome != "" {
		var cr *CheckResult
		if c != nil {
			cr = &CheckResult{Service: c.Service, Mode: "exec"}
		}
		return outcome, reason, cr
	}
	if c == nil {
		return "passed", "", &CheckResult{Mode: "up"}
	}
	out, cut, code, err := t.r.Eng.Exec(ctx, t.ids[c.Service], c.Command, t.r.Lim.OutputBytes)
	cr := &CheckResult{Service: c.Service, Mode: "exec", Output: out, OutputTruncated: cut}
	if err != nil {
		if ctx.Err() != nil {
			return "timeout", "", cr
		}
		return "failed", "the check command could not run in the service (is the service still running?)", cr
	}
	cr.ExitCode = &code
	return passFail(code), "", cr
}

// ended returns timeout when the test's time is up, else outcome.
func (t *test) ended(ctx context.Context, outcome string) string {
	if ctx.Err() != nil {
		return "timeout"
	}
	return outcome
}

func passFail(code int) string {
	if code == 0 {
		return "passed"
	}
	return "failed"
}

// waitDeps waits until s's dependencies meet their conditions; it returns an outcome when they never will.
func (t *test) waitDeps(ctx context.Context, s *ServicePlan) (string, string) {
	for _, d := range s.DependsOn {
		for {
			st, err := t.r.Eng.InspectContainer(ctx, t.ids[d.Service], false)
			if err != nil {
				return t.ended(ctx, "start_failed"), "a dependency could not be inspected"
			}
			done, failed := depMet(d.Condition, st.State)
			if failed != "" {
				return failed, "a dependency of " + s.Name + " did not meet its condition"
			}
			if done {
				break
			}
			if !t.sleep(ctx) {
				return "timeout", "a dependency of " + s.Name + " did not become ready in time"
			}
		}
	}
	return "", ""
}

// depMet reports whether a dependency in state st meets condition, or which outcome it failed with.
func depMet(condition string, st ContainerState) (bool, string) {
	switch condition {
	case "service_healthy":
		if st.Health != nil && st.Health.Status == "healthy" {
			return true, ""
		}
		if st.Health != nil && st.Health.Status == "unhealthy" {
			return false, "unhealthy"
		}
		if st.Status != "running" && st.Status != "created" {
			return false, "failed"
		}
		if st.Health == nil && st.Status == "running" {
			return false, "unhealthy" // compose refuses service_healthy for a service without a health check
		}
		return false, ""
	case "service_completed_successfully":
		if st.Status == "exited" || st.Status == "dead" {
			if st.ExitCode == 0 {
				return true, ""
			}
			return false, "failed"
		}
		return false, ""
	default: // service_started
		return st.Status != "created", ""
	}
}

// waitUp waits until every service is up: healthy when it has a health check, else running or exited with 0.
func (t *test) waitUp(ctx context.Context) (string, string) {
	for {
		up := true
		for _, s := range t.plan.Services {
			st, err := t.r.Eng.InspectContainer(ctx, t.ids[s.Name], false)
			if err != nil {
				return t.ended(ctx, "failed"), "a service could not be inspected"
			}
			switch {
			case st.State.Health != nil && st.State.Health.Status == "unhealthy":
				return "unhealthy", s.Name + " reported unhealthy"
			case st.State.Status == "exited" || st.State.Status == "dead":
				if st.State.ExitCode != 0 {
					return "failed", s.Name + " exited with a non-zero code"
				}
			case st.State.Health != nil && st.State.Health.Status != "healthy":
				up = false
			case st.State.Status != "running":
				up = false
			}
		}
		if up {
			return "", ""
		}
		if !t.sleep(ctx) {
			return "timeout", "the stack did not come up in time"
		}
	}
}

// sleep waits one poll interval; false when the test's time is up.
func (t *test) sleep(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(t.r.Lim.PollInterval):
		return true
	}
}

// watchDisk measures what the containers wrote to their own layers and ends the test when it passes the budget.
//
// SECURITY: a container's own layer is on the volunteer's disk and has no size limit on most engines; this bounds
// it to the budget plus what can be written between two checks (CWE-400, documented as a known risk).
func (t *test) watchDisk(ctx context.Context, stop context.CancelFunc) {
	tick := time.NewTicker(t.r.Lim.DiskCheckEach)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		var sum int64
		for _, id := range t.snapshotIDs() {
			if st, err := t.r.Eng.InspectContainer(ctx, id, true); err == nil {
				sum += st.SizeRw
			}
		}
		if sum > t.r.Lim.DiskBudget {
			close(t.diskOver)
			stop()
			return
		}
	}
}

// snapshotIDs copies the container IDs (the runner adds them while the watchdog reads).
func (t *test) snapshotIDs() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, 0, len(t.ids))
	for _, id := range t.ids {
		out = append(out, id)
	}
	return out
}

// report inspects every created service and reads the end of its log.
func (t *test) report(ctx context.Context) []ServiceResult {
	out := make([]ServiceResult, 0, len(t.plan.Services))
	for _, s := range t.plan.Services {
		sr := ServiceResult{Name: s.Name, Image: s.Ref.String(), State: "not_created"}
		if img := t.images[s.Ref.String()+"|"+s.Platform]; img != nil {
			sr.ImageID = img.ID
		}
		if id := t.ids[s.Name]; id != "" {
			if st, err := t.r.Eng.InspectContainer(ctx, id, false); err == nil {
				sr.State, sr.OOMKilled = st.State.Status, st.State.OOMKilled
				if st.State.Health != nil {
					sr.Health = st.State.Health.Status
				}
				if st.State.Status == "exited" || st.State.Status == "dead" {
					code := st.State.ExitCode
					sr.ExitCode = &code
				}
			}
			sr.Logs, sr.LogsTruncated, _ = t.r.Eng.Logs(ctx, id, t.tty[s.Name], t.r.Lim.LogBytes)
		}
		out = append(out, sr)
	}
	return out
}

// cleanup removes every container, network and volume with the test's label, and the images this test pulled
// (unless the volunteer keeps them). It returns "complete" or "partial".
func (t *test) cleanup() string {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ok := removeLabelled(ctx, t.r.Eng, t.label)
	if !t.r.Lim.KeepImages {
		for _, id := range t.pulled {
			if err := t.r.Eng.RemoveImage(ctx, id); err != nil {
				ok = false
			}
		}
	}
	t.pulled = nil
	if ok {
		return "complete"
	}
	return "partial"
}

// removeLabelled removes containers, then networks, then volumes with label; false when something stayed.
func removeLabelled(ctx context.Context, eng *Engine, label string) bool {
	ok := true
	if ids, err := eng.ListContainers(ctx, label); err == nil {
		for _, id := range ids {
			ok = eng.RemoveContainer(ctx, id) == nil && ok
		}
	} else {
		ok = false
	}
	if ids, err := eng.ListNetworks(ctx, label); err == nil {
		for _, id := range ids {
			ok = eng.RemoveNetwork(ctx, id) == nil && ok
		}
	} else {
		ok = false
	}
	if names, err := eng.ListVolumes(ctx, label); err == nil {
		for _, n := range names {
			ok = eng.RemoveVolume(ctx, n) == nil && ok
		}
	} else {
		ok = false
	}
	return ok
}

// Sweep removes every object of any test (label key LabelKey): what a crash or a killed broker left behind.
// cmd/p2pcompose runs it at start, before it serves.
func Sweep(ctx context.Context, eng *Engine) error {
	if !removeLabelled(ctx, eng, LabelKey) {
		return errors.New("some objects of earlier tests could not be removed")
	}
	return nil
}
