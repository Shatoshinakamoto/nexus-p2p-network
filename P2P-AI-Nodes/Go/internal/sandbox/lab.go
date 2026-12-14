package sandbox

// lab.go -- offline security lab mode of the sandbox runner (ADR-063,
// docs/features/offline-security-lab.md).
//
// Purpose: a lab runner takes only "lab" jobs: a person's own target (source, build output) and a
// pentest engine (p2plab) that attacks it inside the job. The lab must reach nothing but itself, so
// this file adds three things to the ordinary runner:
//
//  1. Lab-only service: a lab runner refuses every job without a signed "lab" object, every process
//     session and every step other than the fixed p2plab entry; an ordinary runner refuses lab jobs.
//  2. Egress canaries (lab_linux.go): before and after every lab the runner tries to reach the
//     internet, DNS, the LAN gateway and well-known host-loopback ports, and to open raw and VM
//     sockets. Any success stops the lab, withholds its output and takes the runner out of lab
//     service until it restarts (NIST SI-4, IR-4). A positive control (a loopback listener of the
//     lab itself must be reachable) proves the probe really ran.
//  3. A signed attestation: an Ed25519 signature by the runner's own lab key over the job id, the
//     input digests, the isolation profile and both canary results. The gateway pins the public key
//     from the runner's info record and publishes no report without a valid attestation (NIST SI-7,
//     AU-10, CWE-345).
//
// Inputs and trust boundaries: the job body is gateway-signed (verified in server.go before it
// gets here); the key file is operator configuration; canary results come from this process.
//
// Security controls: deny by default (lab runner = lab jobs only, NIST CM-7); fail closed on any
// canary or key error (NIST SC-24); fixed error codes that never echo input (CWE-209); the private
// key never leaves this process and is never logged (CWE-532, NIST SC-12).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/json).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/labattest"
)

// LabEngines is the allow-list of engines a lab job may name (ADR-063 L1/L2): "native" is
// P2P-AI's own engine; "artex" drives a separately installed ARTEX inside the lab image.
var LabEngines = []string{"native", "artex"}

// LabArtexModes is the allow-list of run modes for the "artex" engine (ADR-063 section 8.3.2).
// The mode is a property of how the operator built/configured the lab runner, not a per-job field
// (the strict job intake only names the engine), so it is reported in the lab capability record and
// attested, never chosen by the caller.
//
//	dynamic -- ARTEX and the person's own app run together in the one sealed, no-egress container;
//	           ARTEX drives HTTP at the app on loopback. The fuller pentest, and the default.
//	static  -- ARTEX reviews the target source only; its own network tooling stays off.
//
// SECURITY: either mode runs ARTEX only inside the no-network lab envelope; the pre/post egress
// canaries (lab_egress_detected) are the backstop that keeps it from becoming an attack platform
// (NIST SC-7, AC-4). Native-only labs are the third capability: an operator that does not build the
// artex engine into a runner image simply never offers it.
var LabArtexModes = []string{"dynamic", "static"}

// DefaultLabArtexMode is the mode used when a runner carries the artex engine but names no mode.
const DefaultLabArtexMode = "dynamic"

// LabEntry is the only program a lab job may run as a step (the lab driver, cmd/p2plab). It and the
// attestation format live in the shared labattest package, so the gateway (a separate module) can
// verify what this runner signs.
const LabEntry = labattest.Entry

// LabSpec is the validated "lab" object of a signed run_job.
type LabSpec struct {
	Engine string
	// ApprovedTools are catalogue tool ids the job's owner approved for this run (B5 part 2, 2026-12-12): tools
	// whose catalogue entry needs a per-run approval run only when named here. Sorted, unique, at most
	// MaxLabApprovedTools, each matching labToolIDRe. The gateway checked them against its operator allow-list.
	ApprovedTools []string
	// RequireApproval are catalogue tool ids the gateway operator made per-run on top of the catalogue's own
	// per-run tools (GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL, 2026-12-12; e.g. rea). Same shape and limits as
	// ApprovedTools. It can only add an approval gate: the lab engine never lets it lift one.
	RequireApproval []string
}

// MaxLabApprovedTools caps the per-run approvals of one lab job, and the operator's required list (CWE-770).
const MaxLabApprovedTools = 16

// labToolIDRe is the catalogue's tool id pattern (internal/lab catalog.go), repeated here because the runner
// does not load the catalogue: an id is only a name the lab engine looks up (CWE-20).
var labToolIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// parseLabSpec validates run_job.lab. SECURITY: allow-list, unknown keys refused (CWE-20).
func parseLabSpec(v any) (*LabSpec, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, invalid("lab must be an object")
	}
	for k := range m {
		if k != "engine" && k != "approve_tools" && k != "require_approval" {
			return nil, invalid("lab has an unknown field")
		}
	}
	e, _ := m["engine"].(string)
	known := false
	for _, ok := range LabEngines {
		known = known || e == ok
	}
	if !known {
		return nil, invalid("lab.engine is invalid")
	}
	spec := &LabSpec{Engine: e}
	var err error
	if spec.ApprovedTools, err = parseLabToolIDs(m, "approve_tools"); err != nil {
		return nil, err
	}
	if spec.RequireApproval, err = parseLabToolIDs(m, "require_approval"); err != nil {
		return nil, err
	}
	return spec, nil
}

// parseLabToolIDs reads one optional tool id list of the lab spec (approve_tools or require_approval) and returns
// it sorted, or nil when the key is absent.
//
// Security: a bounded list of plain tool ids, no duplicates; anything else refuses the job (CWE-20, CWE-770). An
// id is a name only: the lab engine looks it up in its own catalogue and still applies every other gate.
func parseLabToolIDs(m map[string]any, key string) ([]string, error) {
	raw, present := m[key]
	if !present {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > MaxLabApprovedTools {
		return nil, invalid("lab." + key + " must be a list of at most 16 tool ids")
	}
	seen := map[string]bool{}
	var out []string
	for _, x := range list {
		id, ok := x.(string)
		if !ok || !labToolIDRe.MatchString(id) || seen[id] {
			return nil, invalid("lab." + key + " holds an invalid or repeated tool id")
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// Lab is the lab mode of one runner. Nil on an ordinary runner.
type Lab struct {
	Key ed25519.PrivateKey
	// Engines this runner's image carries (a subset of LabEngines), reported in info.
	Engines []string
	// ArtexMode is the run mode for the "artex" engine on this runner (one of LabArtexModes), set
	// only when Engines carries "artex". Reported in info and attested; never chosen by a job.
	ArtexMode string
	// ArtexNativeTools turns on native tool-calling for the "artex" engine: the in-lab bridge forwards
	// ARTEX's tools to the (bounded) broker natively instead of the prompted-JSON protocol. A runner
	// setting, never a job field; reported in info and attested.
	ArtexNativeTools bool
	// ArtexIdleGraceS, when > 0, overrides the ARTEX driver's idle-settle grace (seconds): how long a
	// static review may go with no model-call activity before the driver exports what was found and
	// stops, instead of idling to the wall budget. 0 leaves the driver's built-in default (300 s). An
	// operational tuning knob, never a job field; it only trades an early export for running to budget,
	// and the run is bounded by the budget either way (CWE-400), so it is not part of the attestation.
	ArtexIdleGraceS int
	// InferSocket is the path of the node's chat-only model broker inside the container, or "".
	InferSocket string
	// CanaryPorts are host-loopback ports that must be closed before a lab starts.
	CanaryPorts []int
	// ImageDigest is the runner image digest (P2P_SANDBOX_IMAGE_DIGEST) or "".
	ImageDigest string
	// Profile is the SHA-256 of the runner's isolation profile (backend, confinement, limits).
	Profile string
	// Probe runs the canary set; replaced in tests. Defaults to RunCanaries.
	Probe func(ports []int) CanaryReport
	// refused is set once a canary failed: no more labs until the runner restarts.
	refused atomic.Bool
	// checkedAt is the Unix time of the last passing canary run.
	checkedAt atomic.Int64
	Now       func() time.Time
}

// Canary is one probe of the canary set.
type Canary struct {
	Name string `json:"name"`
	// OK is true when the probe got the expected answer (blocked, or for the control: reachable).
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// CanaryReport is the result of one canary run.
type CanaryReport struct {
	OK      bool     `json:"ok"`
	Canary  []Canary `json:"canaries"`
	Elapsed int64    `json:"elapsed_ms"`
}

// SHA256 is the digest of the report's canonical JSON, which goes into the attestation.
func (r CanaryReport) SHA256() string {
	b, _ := json.Marshal(r)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// LabKeyFromFile reads a 64-hex-character Ed25519 seed. SECURITY: the file must be a regular file
// not readable by group or others (CWE-732); the seed is never logged (CWE-532).
func LabKeyFromFile(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("P2P_SANDBOX_LAB_KEY_FILE must name a regular file (create it with p2psandbox --lab-keygen FILE)")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("P2P_SANDBOX_LAB_KEY_FILE must not be readable by group or others (chmod 600)")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("P2P_SANDBOX_LAB_KEY_FILE cannot be read")
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("P2P_SANDBOX_LAB_KEY_FILE must hold 64 hex characters")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LabKeygen writes a new random seed to path (0600, must not exist). SECURITY: crypto/rand via
// ed25519.GenerateKey (CSPRNG, NIST SC-13); O_EXCL so an existing key is never overwritten.
func LabKeygen(path string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(hex.EncodeToString(priv.Seed()) + "\n"); err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

// PublicKeyHex is the lab key's public half, as the gateway pins it.
func (l *Lab) PublicKeyHex() string { return hex.EncodeToString(l.Key.Public().(ed25519.PublicKey)) }

func (l *Lab) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Check runs the canary set and records the result. A failure takes the runner out of lab service
// for good (until restart). SECURITY: fail closed (NIST SC-24, IR-4).
func (l *Lab) Check() CanaryReport {
	probe := l.Probe
	if probe == nil {
		probe = RunCanaries
	}
	r := probe(l.CanaryPorts)
	if !r.OK {
		l.refused.Store(true)
	} else {
		l.checkedAt.Store(l.now().Unix())
	}
	return r
}

// Refused reports whether a canary failed since start.
func (l *Lab) Refused() bool { return l.refused.Load() }

// Info is the "lab" part of the runner's info record.
func (l *Lab) Info() map[string]any {
	engines := append([]string{}, l.Engines...)
	sort.Strings(engines)
	info := map[string]any{"version": 1, "pubkey": l.PublicKeyHex(), "engines": engines,
		"infer": l.InferSocket != "", "ok": !l.Refused(), "checked_at": l.checkedAt.Load(), "profile": l.Profile}
	// The artex engine's run mode is visible to the gateway and to whoever reads the attestation,
	// so a user can tell from the result whether a dynamic or static ARTEX run produced it.
	if l.ArtexMode != "" {
		info["artex_mode"] = l.ArtexMode
	}
	if l.ArtexNativeTools {
		info["artex_native_tools"] = true
	}
	return info
}

// Sign signs an attestation with this runner's lab key (labattest).
func (l *Lab) Sign(a labattest.Attestation) map[string]any { return labattest.Sign(l.Key, a) }

// VerifyAttestation checks a signed attestation against a pinned public key (hex). Used by tests;
// the gateway uses labattest.Verify directly.
func VerifyAttestation(pubHex string, signed map[string]any) (*labattest.Attestation, error) {
	return labattest.Verify(pubHex, signed)
}

// checkLabJob enforces lab-only service on this runner. SECURITY: a lab runner runs only the lab
// driver, and an ordinary runner never runs a lab (NIST CM-7, AC-4).
func (s *Server) checkLabJob(job *Job) (code, msg string) {
	if s.Lab == nil {
		if job.Lab != nil {
			return "failed_precondition", "this runner is not a lab runner"
		}
		return "", ""
	}
	if job.Lab == nil {
		return "failed_precondition", "this runner runs offline labs only"
	}
	if s.Lab.Refused() {
		return "failed_precondition", "lab service is off on this runner: an egress canary failed"
	}
	ok := false
	for _, e := range s.Lab.Engines {
		ok = ok || e == job.Lab.Engine
	}
	if !ok {
		return "failed_precondition", "this lab runner does not carry that engine"
	}
	for _, st := range job.Steps {
		if len(st.Argv) == 0 || st.Argv[0] != LabEntry {
			return "invalid_argument", "a lab job runs the lab driver only"
		}
	}
	if job.Workspace != nil {
		return "invalid_argument", "a lab takes its target as inputs, not a project copy"
	}
	return "", ""
}

// runLab wraps one lab job: pre-flight canaries, the job, post-flight canaries, attestation. A
// failed canary returns code lab_egress_detected and no evidence (the output is withheld).
func (s *Server) runLab(job *Job, run func() (*Evidence, error)) (*Evidence, map[string]any, string, error) {
	l := s.Lab
	start := l.now().UTC()
	pre := l.Check()
	if !pre.OK {
		return nil, nil, "lab_egress_detected", errors.New("pre-flight canary failed")
	}
	// The runner, not the gateway, tells the driver where the model broker is and which engine
	// runs: these overwrite anything the job set (the names are not reserved for jobs otherwise).
	job.Env["P2P_LAB_ENGINE"] = job.Lab.Engine
	// SECURITY: per-run approvals come only from the signed lab spec, never from a job env value (AC-3).
	if len(job.Lab.ApprovedTools) > 0 {
		job.Env["P2P_LAB_APPROVED_TOOLS"] = strings.Join(job.Lab.ApprovedTools, ",")
	} else {
		delete(job.Env, "P2P_LAB_APPROVED_TOOLS")
	}
	// SECURITY: the operator's extra approval gates also come only from the signed spec; a job env value is
	// dropped, so a job can neither add nor remove them (AC-3, AC-6).
	if len(job.Lab.RequireApproval) > 0 {
		job.Env["P2P_LAB_REQUIRE_APPROVAL"] = strings.Join(job.Lab.RequireApproval, ",")
	} else {
		delete(job.Env, "P2P_LAB_REQUIRE_APPROVAL")
	}
	// The artex engine's mode comes from the runner, never the job. For any other engine the name is
	// not reserved, so it is cleared to avoid a job smuggling it in.
	if job.Lab.Engine == "artex" && l.ArtexMode != "" {
		job.Env["P2P_LAB_ARTEX_MODE"] = l.ArtexMode
	} else {
		delete(job.Env, "P2P_LAB_ARTEX_MODE")
	}
	// Native tool-calling for the artex engine is a runner setting too (never a job field): it only
	// turns on the native tool path in the in-lab bridge, which still talks only to the bounded broker.
	if job.Lab.Engine == "artex" && l.ArtexNativeTools {
		job.Env["P2P_LAB_ARTEX_NATIVE_TOOLS"] = "1"
	} else {
		delete(job.Env, "P2P_LAB_ARTEX_NATIVE_TOOLS")
	}
	// The ARTEX idle-settle grace is a runner tuning knob, never a job field: clear any job-supplied
	// value and set it only from the runner config so a job cannot change how long a scan may run.
	if job.Lab.Engine == "artex" && l.ArtexIdleGraceS > 0 {
		job.Env["P2P_LAB_ARTEX_IDLE_GRACE_S"] = strconv.Itoa(l.ArtexIdleGraceS)
	} else {
		delete(job.Env, "P2P_LAB_ARTEX_IDLE_GRACE_S")
	}
	if l.InferSocket != "" {
		job.Env["P2P_LAB_INFER_SOCKET"] = l.InferSocket
	} else {
		delete(job.Env, "P2P_LAB_INFER_SOCKET")
	}
	ev, err := run()
	post := l.Check()
	if !post.OK {
		// SECURITY: something in the lab reached out (or the lab changed the network): the output
		// is withheld and the runner leaves lab service (NIST IR-4, SI-4).
		return nil, nil, "lab_egress_detected", errors.New("post-flight canary failed")
	}
	if err != nil {
		return nil, nil, "", err
	}
	inputs := make([]string, 0, len(job.Inputs)+len(job.Files))
	for _, in := range job.Inputs {
		inputs = append(inputs, in.SHA256)
	}
	for _, f := range job.Files {
		sum := sha256.Sum256(f.Data)
		inputs = append(inputs, hex.EncodeToString(sum[:]))
	}
	sort.Strings(inputs)
	a := labattest.Attestation{V: 1, JobID: job.JobID, Pubkey: l.PublicKeyHex(), Backend: "container", Image: l.ImageDigest,
		Engine: job.Lab.Engine, Inputs: inputs, Profile: l.Profile, PreOK: pre.OK, PreCanaries: pre.SHA256(),
		PostOK: post.OK, PostCanaries: post.SHA256(), Status: ev.Status, ApprovedTools: job.Lab.ApprovedTools,
		RequireApproval: job.Lab.RequireApproval,
		Started:         start.Format(time.RFC3339), Ended: l.now().UTC().Format(time.RFC3339)}
	att := l.Sign(a)
	att["preflight"], att["postflight"] = pre, post
	return ev, att, "", nil
}

// LabProfile is the SHA-256 of the isolation facts an attestation vouches for.
func LabProfile(fields map[string]any) string {
	b, _ := json.Marshal(fields) // map keys are sorted by encoding/json: canonical
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ParseCanaryPorts reads a ','-separated list of 1-65535 ports (at most 32).
func ParseCanaryPorts(v string) ([]int, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	parts := strings.Split(v, ",")
	if len(parts) > 32 {
		return nil, errors.New("at most 32 canary ports")
	}
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &n); err != nil || n < 1 || n > 65535 || fmt.Sprint(n) != strings.TrimSpace(p) {
			return nil, errors.New("canary ports must be numbers from 1 to 65535")
		}
		out = append(out, n)
	}
	return out, nil
}
