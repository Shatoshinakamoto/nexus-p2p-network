package gateway

// labs.go -- POST /v1/labs: start an offline security lab (ADR-063, docs/features/offline-security-lab.md).
//
// A lab is sandbox-only pentesting of the caller's OWN code: the target comes in as uploaded files
// (file ids) or a project version the caller can read, never as a URL or IP; the gateway builds a
// run_job with a signed "lab" object and the single p2plab step, places it on a no-network lab
// runner, verifies the runner's signed attestation against the public key it pinned from the
// runner's capabilities, and returns the report archive. Off unless GATEWAY_OFFLINE_LAB=on.
//
// Flow: this file (auth, allow-list, per-day cap, authorization statement) -> resolveRunInputs (the
// same signed file references as a run) -> startRun with labEngine set (lab runner only) ->
// attestation check -> report artifact. It reuses runs.go for inputs, grants, placement and the
// artifact store; the lab-specific parts are the schema (no address fields), engine routing and
// the attestation.
//
// Inputs and trust boundaries: the request body is caller data checked against an allow-list with
// no field that can hold a host, URL, IP or registry reference (CWE-918, OWASP API7). The
// attestation is the runner's signed claim; the gateway verifies the signature against the pinned
// key and refuses to return a report without a valid one (NIST SI-7, AU-10, CWE-345).
//
// Security controls: deny by default (404 unless on; the caller's own files or readable project
// only); per-key per-day cap (CWE-770); authorization statement recorded (NIST AU-2); the report is
// the lab owner's artifact only (AC-3); fixed error codes (CWE-209).
//
// Dependencies: Go standard library; the node module's labattest package for the attestation verifier.

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/labattest"
)

// labStore holds the per-key per-day counter only; lab runs are synchronous like ordinary runs.
type labStore struct {
	mu  sync.Mutex
	day map[string]labDay
}

type labDay struct {
	day string
	n   int
}

func newLabStore() *labStore { return &labStore{day: map[string]labDay{}} }

// labRequestKeys is the exact allow-list of the POST /v1/labs body. There is deliberately no url,
// host, ip, target_url or registry field: a target is files or a project version only.
var labRequestKeys = map[string]bool{"engine": true, "inputs": true, "wall_s": true, "authorization": true, "max_findings": true}

// labDriverWallMarginS is how many seconds under the runner's hard wall-clock kill the engine driver's
// own budget (P2P_LAB_MAX_WALL_S) is set, so the driver can export its report before the kill. Capped
// to half the budget by the caller so a small wall_s still leaves the driver room to work.
const labDriverWallMarginS = 60

// labInput is one target input: {name, file_id} (the caller's own upload) or
// {name?, project_id, path} (a file of a project the caller can read).
type labAuth struct {
	Statement string
	Note      string
}

// handleLabs serves POST /v1/labs.
func (g *Gateway) handleLabs(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.labs == nil || g.Cfg.Exec == "" || g.Cfg.Exec == "off" || g.attach == nil {
		// SECURITY: the route does not exist unless the operator turned labs and exec on (CM-7).
		return newErr(404, "not found", "not_found")
	}
	key, e := g.auth(ip, r, g.Cfg.Exec == "admin")
	if e != nil {
		return e
	}
	if e := g.enforce(key); e != nil {
		return e
	}
	b, e := g.readBodyLimit(w, r, g.Cfg.RunMaxRequestBytes)
	if e != nil {
		return e
	}
	rr, engine, auth, e := g.parseLabRequest(b)
	if e != nil {
		return e
	}
	// SECURITY: the target's files reach a lab runner only; a lab runner is always a container with
	// no network (parseSandboxCaps), so the trust level is the key's own default. Labs never go to a
	// lower peer than the caller (startRun's need check).
	need, e := g.requiredTrust(r, key)
	if e != nil {
		return e
	}
	if e := g.resolveRunInputs(key, rr); e != nil {
		return e
	}
	if len(rr.refs) == 0 {
		return newErr(400, "a lab needs at least one target input (file_id or project path)", "invalid_request")
	}

	// Per-key per-day cap (CWE-770).
	today := time.Now().UTC().Format("2006-01-02")
	g.labs.mu.Lock()
	d := g.labs.day[key.ID]
	if d.day != today {
		d = labDay{day: today}
	}
	if d.n >= g.Cfg.OfflineLabPerKeyDay {
		g.labs.mu.Unlock()
		return newErr(429, "this key reached its offline labs for today", "lab_daily_limit")
	}
	d.n++
	g.labs.day[key.ID] = d
	g.labs.mu.Unlock()

	release, e := g.acquireSlots(key, true)
	if e != nil {
		return e
	}
	defer release()

	jobID := "lab-" + randHex(8)
	rr.body["job_id"] = jobID
	rr.body["lab"] = Map{"engine": engine}
	// The one step: the lab driver. The engine and broker are set by the runner, not here.
	rr.body["steps"] = []any{Map{"argv": []any{labattest.Entry, "scan"}, "timeout_s": rr.wallS}}
	rr.body["wall_s"] = rr.wallS
	// p2plab reads the target from the workspace; inputs are placed under the workspace root. The
	// engine writes its report under "out/" IN the workspace (both the native and ARTEX engines honour
	// P2P_LAB_OUT) and the runner collects it from there. SECURITY: the lab runner confines a job with
	// Landlock to its own workspace (NIST AC-6), so the report MUST be written inside it, never at a
	// fixed absolute path; "out" is a clean workspace-relative path the runner validates (CWE-22).
	// The engine driver must FINISH (export its report) strictly BEFORE the runner's hard wall-clock
	// kill at rr.wallS, or the report is lost. Give the driver a budget a margin under the runner's
	// kill so it can wind down and write the report; the runner still enforces the true ceiling. PC
	// e2e fault: with no P2P_LAB_MAX_WALL_S the ARTEX driver planned for its own 1800s default while
	// the runner killed the job at wall_s, so the finished report never came back. The margin is at
	// least 60s and never more than half the budget (wall_s is >= 60), so the driver always gets at
	// least half of the job budget to work in.
	driverWallS := rr.wallS - labDriverWallMarginS
	if driverWallS < rr.wallS/2 {
		driverWallS = rr.wallS / 2
	}
	rr.body["env"] = Map{
		"P2P_LAB_MAX_FINDINGS": fmt.Sprint(rr.maxFindings),
		"P2P_LAB_OUT":          "out",
		"P2P_LAB_MAX_WALL_S":   fmt.Sprint(driverWallS),
	}
	// Collect the report folder; a missing file is skipped, so a crashed run that wrote only a partial
	// (incomplete) report still returns what there is (fail-closed on the reader's side).
	rr.body["collect"] = []any{"out"}

	// Placement on a lab runner carrying the engine (startRun honours rr.labEngine).
	var peerID, name, cid string
	var ch chan Map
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
	if e != nil {
		if e.code == "no_capacity" {
			return newErr(503, "no offline-lab runner is available (needs a lab runner carrying the "+engine+" engine)", "no_lab_runner")
		}
		return e
	}
	defer g.attach.finishRun(peerID, cid)

	started := time.Now()
	res, e := g.attach.awaitRun(r, peerID, ch, ttl)
	if e != nil {
		g.attach.abandonRun(peerID, cid, jobID)
		return e
	}
	out, zip, e := parseRunResult(res, jobID, 1, g.Cfg.RunMaxResultBytes)
	if e != nil {
		return e
	}
	// SECURITY: verify the runner's signed attestation against the key pinned from its
	// capabilities (ADR-063). No report is returned without a valid one (SI-7, AU-10).
	att, e := g.verifyLabAttestation(peerID, jobID, engine, res)
	if e != nil {
		log.Printf("lab: job %s key %s peer %s attestation refused: %s", jobID, key.ID, name, e.code)
		return e
	}
	out["peer"] = name
	out["engine"] = engine
	out["authorization"] = auth.Statement
	out["attestation"] = att
	ev, _ := out["evidence"].(Map)
	if art, _ := ev["artifact"].(Map); art != nil {
		g.storeRunArtifact(out, art, zip, ArtifactInfo{Owner: key.ID, JobID: jobID, PeerID: peerID,
			Filename: jobID + ".zip", TTL: time.Duration(g.Cfg.ExportTTLSec * float64(time.Second))})
	}
	log.Printf("lab: job %s key %s peer %s engine %s status %v in %d ms", jobID, key.ID, name, engine, ev["status"], time.Since(started).Milliseconds())
	return ok(w, out)
}

// parseLabRequest validates the lab body and returns a runRequest (inputs only), the engine and
// the authorization statement. SECURITY: allow-list; no field can hold an address (CWE-918).
func (g *Gateway) parseLabRequest(b Map) (*runRequest, string, labAuth, *apiErr) {
	for k := range b {
		if !labRequestKeys[k] {
			return nil, "", labAuth{}, newErr(400, "lab_field_not_allowed: a lab takes engine, inputs, wall_s, max_findings and authorization only (no url, host or ip)", "invalid_request")
		}
	}
	engine, _ := b["engine"].(string)
	if engine == "" {
		engine = "native"
	}
	if !listHasStr(g.Cfg.OfflineLabEngines, engine) {
		return nil, "", labAuth{}, newErr(403, "lab_engine_not_allowed: this gateway allows engines "+strings.Join(g.Cfg.OfflineLabEngines, ", "), "forbidden")
	}
	rr := &runRequest{body: Map{}, labEngine: engine}
	var ok2 bool
	maxWall := g.Cfg.OfflineLabMaxWallS
	if rr.wallS, ok2 = wholeIn(b, "wall_s", 60, maxWall, min(maxWall, 900)); !ok2 {
		return nil, "", labAuth{}, newErr(400, fmt.Sprintf("wall_s must be a whole number in 60-%d", maxWall), "invalid_request")
	}
	if rr.maxFindings, ok2 = wholeIn(b, "max_findings", 1, 10000, 2000); !ok2 {
		return nil, "", labAuth{}, newErr(400, "max_findings must be a whole number in 1-10000", "invalid_request")
	}
	// Authorization statement (ADR-063 section 6.3): own_code or authorized, with an optional note.
	am, _ := b["authorization"].(Map)
	stmt, _ := am["statement"].(string)
	if stmt != "own_code" && stmt != "authorized" {
		return nil, "", labAuth{}, newErr(400, `authorization.statement must be "own_code" or "authorized" (you confirm you own the target or are authorized to test it)`, "invalid_request")
	}
	note, _ := am["note"].(string)
	if len(note) > 500 {
		return nil, "", labAuth{}, newErr(400, "authorization.note is too long", "invalid_request")
	}
	// Inputs: the same shape as a run's inputs (file_id or project path). parseRunInputs builds them.
	in, e := parseLabInputs(b)
	if e != nil {
		return nil, "", labAuth{}, e
	}
	rr.inputs = in
	rr.nFiles = len(in)
	return rr, engine, labAuth{Statement: stmt, Note: note}, nil
}

// parseLabInputs reuses the run input shape (runs.go parseRunRequest builds runInput there, but a
// lab body is smaller). SECURITY: each entry is {name, file_id} or {name?, project_id, path}; a URL
// or host is impossible because only these keys are read (CWE-918).
func parseLabInputs(b Map) ([]runInput, *apiErr) {
	raw, _ := b["inputs"].([]any)
	if len(raw) == 0 || len(raw) > runMaxFiles {
		return nil, newErr(400, fmt.Sprintf("inputs must be a list of 1-%d objects", runMaxFiles), "invalid_request")
	}
	out := make([]runInput, 0, len(raw))
	for i, x := range raw {
		m, ok := x.(Map)
		if !ok {
			return nil, newErr(400, "inputs[] must be objects", "invalid_request")
		}
		for k := range m {
			if k != "name" && k != "file_id" && k != "project_id" && k != "path" {
				return nil, newErr(400, "inputs[] takes name, file_id, project_id and path only", "invalid_request")
			}
		}
		var in runInput
		in.name, _ = m["name"].(string)
		in.fileID, _ = m["file_id"].(string)
		in.projectID, _ = m["project_id"].(string)
		in.path, _ = m["path"].(string)
		if (in.fileID == "") == (in.projectID == "") {
			return nil, newErr(400, fmt.Sprintf("inputs[%d] needs file_id OR project_id+path, not both", i), "invalid_request")
		}
		out = append(out, in)
	}
	return out, nil
}

// verifyLabAttestation pins the lab runner's public key from its capabilities and checks the
// result's lab_attestation against it. SECURITY: the node relays the attestation unchanged; only a
// signature by the key the gateway pinned is accepted, so neither the node nor a job can forge it
// (CWE-345). The job id and engine must match this run.
func (g *Gateway) verifyLabAttestation(peerID, jobID, engine string, res Map) (Map, *apiErr) {
	pub := g.attach.labPubkey(peerID)
	if pub == "" {
		return nil, newErr(502, "lab_attestation_invalid: the runner reported no lab key", "bad_gateway")
	}
	result, _ := res["result"].(Map)
	signed, _ := result["lab_attestation"].(Map)
	if signed == nil {
		return nil, newErr(502, "lab_attestation_invalid: the lab returned no attestation", "bad_gateway")
	}
	conv := map[string]any{}
	for k, v := range signed {
		conv[k] = v
	}
	a, err := labattest.Verify(pub, conv)
	if err != nil {
		return nil, newErr(422, "lab_attestation_invalid: the signature did not verify", "unprocessable")
	}
	if a.JobID != jobID || a.Engine != engine || !a.PreOK || !a.PostOK {
		return nil, newErr(422, "lab_attestation_invalid: the attestation does not match this lab", "unprocessable")
	}
	return Map{"runner_pubkey": a.Pubkey, "preflight_ok": a.PreOK, "postflight_ok": a.PostOK,
		"isolation_profile": a.Profile, "preflight_canaries": a.PreCanaries, "postflight_canaries": a.PostCanaries,
		"target_inputs": a.Inputs, "started": a.Started, "ended": a.Ended}, nil
}

// labPubkey returns the pinned lab public key of an attached peer, or "".
func (a *nodeAttach) labPubkey(peerID string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	if p == nil || p.sandbox == nil || p.sandbox.Lab == nil {
		return ""
	}
	return p.sandbox.Lab.Pubkey
}
