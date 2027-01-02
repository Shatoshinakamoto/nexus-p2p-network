// media_jobs.go -- media generation jobs (ADR-062 MJ2; docs/features/media-jobs.md, design
// docs/features/chat-media-jobs-design.md).
//
// Purpose: a key holder asks for a picture, speech or a music clip; the gateway checks the request, runs its own
// prompt check, sends a signed `media_job` command to an attached node whose local NEXUS runtime offers that kind,
// checks the answer (file header, size, signed NEXUS provenance mark against the node's reported key) and stores it
// as an artifact of the key for 30 days.
//
// Routes (user API key; off unless GATEWAY_MEDIA=on):
//
//	GET  /v1/media/kinds              kinds offered now, their limits, the safeguards and today's count
//	POST /v1/media/jobs               start {kind, prompt, width?, height?, steps?, seed?, speed?, duration_s?,
//	                                  trust?, consent_id?}; 202 with the job
//	GET  /v1/media/jobs               the key's own jobs, newest first
//	GET  /v1/media/jobs/{id}          one job (owner only; others 404)
//	POST /v1/media/jobs/{id}/cancel   cancel (owner only)
//
// Choices (all answered 2026-12-07, design section 9):
//   - D1: image and speech by default; music (at most 30 s) when the operator lists it in GATEWAY_MEDIA_KINDS.
//     Video is refused at start: NEXUS has no video backend and no video mark yet.
//   - D2: trust "trusted" (trusted or private nodes, default), "own" (private nodes only), "any" (public nodes too)
//     only with GATEWAY_MEDIA_PUBLIC=on; the app shows a warning before it sends "any".
//   - D3: gateway prompt check + node NEXUS gate + signed mark by default; GATEWAY_MEDIA_GATE=node skips the gateway
//     prompt check for trusted and private nodes only. SECURITY-WARNING: the mark and file checks are never skipped,
//     and a request that may reach a public node always gets the gateway check.
//   - D4: voice cloning and likeness are not offered by default; GATEWAY_MEDIA_LIKENESS=own lets a request carry a
//     NEXUS consent id, only with trust "own" (the operator's private nodes, whose NEXUS install holds the record).
//
// Security controls:
//   - OWASP API1 / CWE-639: jobs are visible and cancellable by their key only; other ids answer 404.
//   - CWE-20: every field allow-listed with ranges; the prompt 1-4096 characters without control characters.
//   - NIST AC-4 / CWE-807: the node level comes from the gateway's registry, never from the node; the key's own
//     min_trust is the floor (stricterTrust).
//   - CWE-345 / CWE-347 / CWE-434: outputs are checked by media_mark.go before they are stored (fail closed).
//   - CWE-770 / CWE-400: GATEWAY_MEDIA_PER_DAY jobs per key per UTC day, one running job per key, 5 minute wall
//     time, size caps, a bounded job table; the node's larger result bound applies only while a media job is out.
//   - CWE-532: logs name the job id, the rule or the reason, never the prompt.
//
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	mediaJobTimeout = 5 * time.Minute
	// mediaVideoTimeout is longer: a short clip takes many diffusion steps for every frame.
	mediaVideoTimeout = 30 * time.Minute
	// mediaVideoLatent is NEXUS's bound on (width/8) x (height/8) x frames (video_zero.rs).
	mediaVideoLatent = 1 << 14
	mediaKeepJobs    = 24 * time.Hour
	mediaMaxJobs     = 5000
	mediaMaxResult   = 24 << 20 // a node's command_result with a 16 MiB WAV in base64, while a media job is out
	mediaArtifactTTL = 30 * 24 * time.Hour
	mediaMaxPrompt   = 4096
	mediaMaxTries    = 3
	mediaListMax     = 100
)

// mediaKnownKinds are the kinds this gateway knows; mediaFormat is the file each one produces.
var (
	mediaKnownKinds = []string{"image", "speech", "music", "video", "flow"}
	mediaFormat     = map[string]string{"image": "png", "speech": "wav", "music": "wav", "video": "gif", "flow": "files"}
	mediaJobIDRe    = regexp.MustCompile(`^mj_[0-9a-f]{16}$`)
	mediaConsentRe  = regexp.MustCompile(`^consent-[0-9a-f]{32}$`)
	mediaReasonRe   = regexp.MustCompile(`^[a-z0-9_:.-]{1,64}$`)
)

// validMediaConfig checks the GATEWAY_MEDIA_* settings (config.go chain).
func validMediaConfig(c *Config) error {
	if c.MediaPerDay < 1 || c.MediaPerDay > 10000 {
		return errors.New("GATEWAY_MEDIA_PER_DAY must be 1-10000")
	}
	if c.MediaGate != "gateway" && c.MediaGate != "node" {
		return errors.New(`GATEWAY_MEDIA_GATE must be "gateway" or "node"`)
	}
	if c.MediaLikeness != "off" && c.MediaLikeness != "own" {
		return errors.New(`GATEWAY_MEDIA_LIKENESS must be "off" or "own"`)
	}
	seen := map[string]bool{}
	for _, k := range c.MediaKinds {
		if !contains(mediaKnownKinds, k) || seen[k] {
			return fmt.Errorf("GATEWAY_MEDIA_KINDS: unknown or repeated kind %q (image, speech, music, video, flow)", k)
		}
		seen[k] = true
	}
	if c.Media && len(c.MediaKinds) == 0 {
		return errors.New("GATEWAY_MEDIA=on needs at least one kind in GATEWAY_MEDIA_KINDS")
	}
	return nil
}

// mediaReq is one checked job request.
type mediaReq struct {
	Kind, Prompt, Trust, ConsentID string
	Width, Height, Steps, Duration int
	Frames, FPS                    int
	Speed                          float64
	Seed                           int64
	HasSeed                        bool
	Flow                           *mediaFlowReq // kind "flow" only (media_flow.go)
}

// mediaTimeout is the wall time of one job of a kind.
func mediaTimeout(kind string) time.Duration {
	switch kind {
	case "flow":
		return mediaFlowTimeout
	case "video":
		return mediaVideoTimeout
	}
	return mediaJobTimeout
}

// withMediaTools keeps the nodes that report every tool.
func withMediaTools(nodes []*Node, tools []string) []*Node {
	return slices.DeleteFunc(nodes, func(n *Node) bool {
		return slices.ContainsFunc(tools, func(t string) bool { return !slices.Contains(n.MediaTools, t) })
	})
}

// mediaTools lists the tools that usable nodes offer now.
func (r *Registry) mediaTools(minTrust Trust) []string {
	var out []string
	for _, n := range r.mediaNodes("flow", minTrust) {
		for _, t := range n.MediaTools {
			if !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	slices.Sort(out)
	return out
}

// mediaInt reads an optional whole number in [lo, hi]; d when absent.
func mediaInt(b Map, k string, lo, hi, d int) (int, bool) {
	v, has := b[k]
	if !has || v == nil {
		return d, true
	}
	f, isNum := v.(float64)
	if !isNum || f != math.Trunc(f) || f < float64(lo) || f > float64(hi) {
		return 0, false
	}
	return int(f), true
}

// parseMediaReq checks a start body against the allow-lists and the kind's ranges.
func parseMediaReq(b Map, c *Config) (*mediaReq, *apiErr) {
	bad := func(msg string) (*mediaReq, *apiErr) { return nil, newErr(400, msg, "invalid_request") }
	for k := range b {
		switch k {
		case "kind", "prompt", "width", "height", "steps", "seed", "speed", "duration_s", "frames", "fps", "trust", "consent_id", "flow", "inputs":
		default:
			return bad("unknown field " + strings.ToValidUTF8(clipRunes(k, 40), ""))
		}
	}
	q := &mediaReq{}
	q.Kind, _ = b["kind"].(string)
	if !contains(c.MediaKinds, q.Kind) {
		return nil, newErr(400, "this gateway does not offer that kind of media", "media_kind_off")
	}
	q.Prompt, _ = b["prompt"].(string)
	q.Prompt = strings.TrimSpace(q.Prompt)
	n := utf8.RuneCountInString(q.Prompt)
	if q.Kind == "flow" {
		// A tool job has a flow and files instead of a prompt and picture settings.
		for k := range b {
			if k != "kind" && k != "flow" && k != "inputs" && k != "trust" {
				return bad("a flow job takes kind, flow, inputs and trust")
			}
		}
		var why string
		if q.Flow, why = parseMediaFlow(b["flow"], b["inputs"]); why != "" {
			return bad(why)
		}
	} else if b["flow"] != nil || b["inputs"] != nil {
		return bad(`flow and inputs need kind "flow"`)
	} else if n == 0 || n > mediaMaxPrompt || !utf8.ValidString(q.Prompt) {
		return bad("prompt must be 1-4096 characters")
	}
	// SECURITY: control characters other than newline and tab are refused (CWE-20, log and header safety).
	for _, r := range q.Prompt {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return bad("prompt has control characters")
		}
	}
	var okW, okH, okS, okD bool
	q.Width, okW = mediaInt(b, "width", 64, 768, 512)
	q.Height, okH = mediaInt(b, "height", 64, 768, 512)
	maxSteps := 8
	if q.Kind == "video" {
		maxSteps = 30
	}
	q.Steps, okS = mediaInt(b, "steps", 1, maxSteps, 1)
	q.Duration, okD = mediaInt(b, "duration_s", 1, 30, 10)
	if !okW || !okH || !okS || !okD || q.Width%64 != 0 || q.Height%64 != 0 {
		return bad("width and height must be multiples of 64 from 64 to 768, steps 1-8, duration_s 1-30")
	}
	if q.Kind == "video" {
		var okF, okR bool
		q.Width, okW = mediaInt(b, "width", 64, 512, 256)
		q.Height, okH = mediaInt(b, "height", 64, 512, 256)
		q.Steps, okS = mediaInt(b, "steps", 4, 30, 8)
		q.Frames, okF = mediaInt(b, "frames", 2, 16, 8)
		q.FPS, okR = mediaInt(b, "fps", 1, 12, 4)
		if !okW || !okH || !okS || !okF || !okR || q.Width%64 != 0 || q.Height%64 != 0 || q.Width/8*q.Height/8*q.Frames > mediaVideoLatent {
			return bad("video: width and height 64-512 in steps of 64, steps 4-30, frames 2-16, fps 1-12, and width/8 x height/8 x frames at most 16384")
		}
	} else if b["frames"] != nil || b["fps"] != nil {
		return bad(`frames and fps need kind "video"`)
	}
	q.Speed = 1
	if v, has := b["speed"]; has && v != nil {
		f, isNum := v.(float64)
		if !isNum || f < 0.5 || f > 2 {
			return bad("speed must be 0.5-2")
		}
		q.Speed = f
	}
	if v, has := b["seed"]; has && v != nil {
		f, isNum := v.(float64)
		if !isNum || f != math.Trunc(f) || f < 0 || f > 1<<53 {
			return bad("seed must be a whole number from 0 to 2^53")
		}
		q.Seed, q.HasSeed = int64(f), true
	}
	q.Trust, _ = b["trust"].(string)
	switch q.Trust {
	case "":
		q.Trust = "trusted"
	case "trusted", "own":
	case "any":
		if !c.MediaPublic {
			return nil, newErr(403, "media on public volunteer computers is off on this gateway (GATEWAY_MEDIA_PUBLIC)", "media_public_off")
		}
	default:
		return bad(`trust must be "trusted", "own" or "any"`)
	}
	if v, has := b["consent_id"]; has && v != nil {
		s, _ := v.(string)
		if !mediaConsentRe.MatchString(s) {
			return bad("consent_id must be consent- and 32 lower-case hex")
		}
		// SECURITY: D4 option B only: the operator's switch and the key's private nodes (UNX-SEC-18, CWE-359).
		if c.MediaLikeness != "own" || q.Trust != "own" {
			return nil, newErr(403, "voice and likeness with a consent record need GATEWAY_MEDIA_LIKENESS=own and trust \"own\"", "media_likeness_off")
		}
		q.ConsentID = s
	}
	return q, nil
}

// mediaJob is one job record. Guarded by mediaJobs.mu.
type mediaJob struct {
	ID, Owner, Kind, Trust, State, Error, Reason, Rule, ArtifactID, Format string
	Created, Updated                                                       int64
	Width, Height, Bytes                                                   int
	Mark                                                                   Map
	Results                                                                []Map // kind "flow"
	held                                                                   int   // input bytes counted in mediaJobs.held
	cancel                                                                 context.CancelFunc
}

// view is the owner's view of a job (no node id, no prompt).
func (j *mediaJob) view() Map {
	m := Map{"object": "media.job", "id": j.ID, "kind": j.Kind, "trust": j.Trust, "state": j.State,
		"created_at": j.Created, "updated_at": j.Updated}
	if j.ArtifactID != "" {
		m["artifact_id"], m["format"], m["bytes"] = j.ArtifactID, j.Format, j.Bytes
		m["download_url"] = "/v1/artifacts/" + j.ArtifactID + "/download"
	}
	if j.Kind == "image" || j.Kind == "video" {
		m["width"], m["height"] = j.Width, j.Height
	}
	if j.Mark != nil {
		m["mark"] = j.Mark
	}
	if j.Results != nil {
		m["results"] = j.Results
	}
	if j.Error != "" {
		e := Map{"code": j.Error}
		if j.Reason != "" {
			e["reason"] = j.Reason
		}
		m["error"] = e
	}
	return m
}

// mediaJobs is the in-memory job table of this replica, the per-key daily counts and the running job per key.
type mediaJobs struct {
	mu      sync.Mutex
	jobs    map[string]*mediaJob
	day     map[string]mediaDay
	running map[string]string
	held    int // bytes of tool job inputs of running jobs
}

type mediaDay struct {
	day string
	n   int
}

func newMediaJobs() *mediaJobs {
	return &mediaJobs{jobs: map[string]*mediaJob{}, day: map[string]mediaDay{}, running: map[string]string{}}
}

// pruneLocked drops finished jobs older than mediaKeepJobs, and the oldest finished ones above mediaMaxJobs.
func (s *mediaJobs) pruneLocked(now time.Time) {
	var done []*mediaJob
	for id, j := range s.jobs {
		if j.cancel != nil {
			continue
		}
		if now.Unix()-j.Updated > int64(mediaKeepJobs/time.Second) {
			delete(s.jobs, id)
			continue
		}
		done = append(done, j)
	}
	if len(s.jobs) > mediaMaxJobs {
		sort.Slice(done, func(a, b int) bool { return done[a].Updated < done[b].Updated })
		for _, j := range done {
			if len(s.jobs) <= mediaMaxJobs {
				break
			}
			delete(s.jobs, j.ID)
		}
	}
}

// mediaRoute serves /v1/media/... Returns handled=false for other paths.
func (g *Gateway) mediaRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	if p != "/v1/media/kinds" && p != "/v1/media/jobs" && !strings.HasPrefix(p, "/v1/media/jobs/") {
		return false, nil
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if !g.Cfg.Media || g.media == nil {
		return true, newErr(404, "media generation is off on this gateway (GATEWAY_MEDIA)", "media_off")
	}
	switch {
	case p == "/v1/media/kinds" && r.Method == http.MethodGet:
		return true, ok(w, g.mediaKinds(k))
	case p == "/v1/media/jobs" && r.Method == http.MethodGet:
		return true, ok(w, g.mediaList(k.ID))
	case p == "/v1/media/jobs" && r.Method == http.MethodPost:
		return true, g.startMediaJob(w, r, k)
	}
	rest := strings.TrimPrefix(p, "/v1/media/jobs/")
	id, action, _ := strings.Cut(rest, "/")
	if !mediaJobIDRe.MatchString(id) {
		return true, newErr(404, "media job not found", "not_found")
	}
	g.media.mu.Lock()
	j := g.media.jobs[id]
	// SECURITY: object-level authorization: another key's job is "not found" (OWASP API1, CWE-639).
	if j == nil || j.Owner != k.ID {
		g.media.mu.Unlock()
		return true, newErr(404, "media job not found", "not_found")
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		v := j.view()
		g.media.mu.Unlock()
		return true, ok(w, v)
	case action == "cancel" && r.Method == http.MethodPost:
		if j.cancel != nil {
			j.cancel()
			j.State, j.Updated = "cancelled", time.Now().Unix()
		}
		v := j.view()
		g.media.mu.Unlock()
		return true, ok(w, v)
	}
	g.media.mu.Unlock()
	return true, newErr(405, "method not allowed", "method_not_allowed")
}

// mediaKinds is the GET /v1/media/kinds answer for key k.
func (g *Gateway) mediaKinds(k *APIKey) Map {
	floor := g.Keys.TrustOf(k)
	data := make([]Map, 0, len(g.Cfg.MediaKinds))
	for _, kind := range g.Cfg.MediaKinds {
		lim := Map{}
		switch kind {
		case "image":
			lim = Map{"width": Map{"min": 64, "max": 768, "step": 64, "default": 512}, "height": Map{"min": 64, "max": 768, "step": 64, "default": 512}, "steps": Map{"min": 1, "max": 8, "default": 1}}
		case "video":
			lim = Map{"width": Map{"min": 64, "max": 512, "step": 64, "default": 256}, "height": Map{"min": 64, "max": 512, "step": 64, "default": 256},
				"steps": Map{"min": 4, "max": 30, "default": 8}, "frames": Map{"min": 2, "max": 16, "default": 8}, "fps": Map{"min": 1, "max": 12, "default": 4}}
		case "speech":
			lim = Map{"speed": Map{"min": 0.5, "max": 2, "default": 1}}
		case "music":
			lim = Map{"duration_s": Map{"min": 1, "max": 30, "default": 10}}
		case "flow":
			lim = Map{"format": mediaFlowFormat, "max_steps": mediaFlowMaxSteps, "max_inputs": mediaFlowMaxInputs,
				"max_input_bytes": mediaFlowMaxBytes, "tools": g.Reg.mediaTools(floor)}
		}
		item := Map{"kind": kind, "format": mediaFormat[kind], "limits": lim, "max_prompt_chars": mediaMaxPrompt,
			"available": Map{"trusted": len(g.Reg.mediaNodes(kind, stricterTrust(TrustTrusted, floor))) > 0,
				"own": len(g.Reg.mediaNodes(kind, TrustPrivate)) > 0}}
		if g.Cfg.MediaPublic {
			item["available"].(Map)["any"] = len(g.Reg.mediaNodes(kind, floor)) > 0
		}
		data = append(data, item)
	}
	trust := []string{"trusted", "own"}
	if g.Cfg.MediaPublic {
		trust = append(trust, "any")
	}
	g.media.mu.Lock()
	used := 0
	if d := g.media.day[k.ID]; d.day == time.Now().UTC().Format("2006-01-02") {
		used = d.n
	}
	g.media.mu.Unlock()
	return Map{"object": "media.kinds", "data": data, "trust": trust, "per_day": g.Cfg.MediaPerDay, "used_today": used,
		"likeness": g.Cfg.MediaLikeness == "own", "gate": g.Cfg.MediaGate, "retention_days": int(mediaArtifactTTL / (24 * time.Hour)),
		"safeguards": Map{"child_safety": "always on", "intimate": g.Cfg.MediaIntimateRule, "mark": "signed NEXUS provenance mark required",
			"stored": "kept as your artifact for 30 days"}}
}

// mediaList is the key's own jobs, newest first.
func (g *Gateway) mediaList(owner string) Map {
	g.media.mu.Lock()
	var list []*mediaJob
	for _, j := range g.media.jobs {
		if j.Owner == owner {
			list = append(list, j)
		}
	}
	sort.Slice(list, func(a, b int) bool {
		if list[a].Created != list[b].Created {
			return list[a].Created > list[b].Created
		}
		return list[a].ID > list[b].ID
	})
	if len(list) > mediaListMax {
		list = list[:mediaListMax]
	}
	data := make([]Map, 0, len(list))
	for _, j := range list {
		data = append(data, j.view())
	}
	g.media.mu.Unlock()
	return Map{"object": "list", "data": data}
}

// startMediaJob checks a request, runs the prompt gate, takes the key's daily and running slot and starts the job.
func (g *Gateway) startMediaJob(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	b, e := g.readBodyLimit(w, r, mediaFlowBodyMax)
	if e != nil {
		return e
	}
	q, e := parseMediaReq(b, &g.Cfg)
	if e != nil {
		return e
	}
	need := map[string]Trust{"trusted": TrustTrusted, "own": TrustPrivate, "any": TrustPublic}[q.Trust]
	// SECURITY: the key's own min_trust is the floor; a request can only raise it (NIST AC-4).
	need = stricterTrust(need, g.Keys.TrustOf(k))
	// SECURITY: D3: the gateway check is skipped only by the operator, and only when no public node can be used.
	if g.Cfg.MediaGate != "node" || need < TrustTrusted {
		text := q.Prompt
		if q.Flow != nil {
			text = q.Flow.Text
		}
		if rule := mediaGateCheck(text, q.Kind, g.Cfg.MediaIntimateRule); rule != "" {
			log.Printf("media: key %s: prompt refused by %s", k.ID, rule) // CWE-532: the rule, never the prompt
			return newErr(422, "the prompt was refused by a safety rule ("+rule+"); change the prompt", "content_blocked")
		}
	}
	// SECURITY: a licence rule of the key or the request holds here too (CWE-863, NIST AC-3). A media node does not say
	// which model it uses, so the licence is unknown: refused, unless the rule accepts models with an unknown licence.
	lc := &Canon{Model: "media/" + q.Kind}
	if e := g.applyRequestLicence(r, k, nil, parsedLicencePolicy{}, lc); e != nil {
		return e
	}
	if lc.Licence != nil {
		if e := g.checkModelLicence(lc, lc.Model); e != nil {
			return e
		}
	}
	nodes := g.Reg.mediaNodes(q.Kind, need)
	held := 0
	if q.Flow != nil {
		nodes = withMediaTools(nodes, q.Flow.Tools)
		if held, e = g.mediaFlowSizes(k.ID, q.Flow); e != nil {
			return e
		}
	}
	if len(nodes) == 0 {
		return newErr(503, "no computer offers "+q.Kind+" generation right now", "no_media_node")
	}
	now := time.Now()
	today := now.UTC().Format("2006-01-02")
	g.media.mu.Lock()
	g.media.pruneLocked(now)
	d := g.media.day[k.ID]
	if d.day != today {
		d = mediaDay{day: today}
	}
	if d.n >= g.Cfg.MediaPerDay {
		g.media.mu.Unlock()
		return newErr(429, "this key reached its media jobs for today", "media_daily_limit")
	}
	if id := g.media.running[k.ID]; id != "" {
		g.media.mu.Unlock()
		return newErr(429, "one media job at a time: wait for "+id+" or cancel it", "media_busy")
	}
	if len(g.media.jobs) >= mediaMaxJobs || g.media.held+held > mediaFlowHeldBytes {
		g.media.mu.Unlock()
		return newErr(503, "the gateway is busy with media jobs; try later", "media_full")
	}
	ctx, cancel := context.WithTimeout(context.Background(), mediaTimeout(q.Kind))
	g.media.held += held
	j := &mediaJob{ID: "mj_" + randHex(8), Owner: k.ID, Kind: q.Kind, Trust: q.Trust, State: "running",
		Created: now.Unix(), Updated: now.Unix(), Width: q.Width, Height: q.Height, held: held, cancel: cancel}
	g.media.jobs[j.ID] = j
	g.media.running[k.ID] = j.ID
	d.n++
	g.media.day[k.ID] = d
	v := j.view()
	g.media.mu.Unlock()
	go g.runMediaJob(ctx, j, q, nodes)
	send(w, 202, v, nil)
	return nil
}

// finishMedia records a job's end and frees the key's running slot.
func (g *Gateway) finishMedia(j *mediaJob, state, code, reason string, set func(*mediaJob)) {
	g.media.mu.Lock()
	defer g.media.mu.Unlock()
	if j.cancel != nil {
		j.cancel()
		j.cancel = nil
	}
	g.media.held -= j.held
	j.held = 0
	if g.media.running[j.Owner] == j.ID {
		delete(g.media.running, j.Owner)
	}
	if j.State == "cancelled" {
		j.Updated = time.Now().Unix()
		return // a cancel wins over a late result
	}
	j.State, j.Error, j.Reason, j.Updated = state, code, reason, time.Now().Unix()
	if set != nil {
		set(j)
	}
}

// runMediaJob tries the nodes in order (at most mediaMaxTries) and stores the first answer that passes the checks.
func (g *Gateway) runMediaJob(ctx context.Context, j *mediaJob, q *mediaReq, nodes []*Node) {
	cmd := Map{"job_id": j.ID, "kind": q.Kind, "prompt": q.Prompt, "origin": "public"}
	switch q.Kind {
	case "image":
		cmd["width"], cmd["height"], cmd["steps"] = q.Width, q.Height, q.Steps
	case "video":
		cmd["width"], cmd["height"], cmd["steps"], cmd["frames"], cmd["fps"] = q.Width, q.Height, q.Steps, q.Frames, q.FPS
	case "speech":
		cmd["speed"] = q.Speed
	case "music":
		cmd["duration_s"] = q.Duration
	}
	if q.HasSeed {
		cmd["seed"] = q.Seed
	}
	if q.ConsentID != "" {
		cmd["consent_id"] = q.ConsentID
	}
	if q.Flow != nil {
		flow, read := g.mediaFlowCommand(j.Owner, q.Flow)
		if !read {
			g.finishMedia(j, "failed", "input_unreadable", "", nil)
			return
		}
		cmd = Map{"job_id": j.ID, "kind": q.Kind, "flow": flow["flow"], "inputs": flow["inputs"], "origin": "public"}
	}
	code, reason := "no_media_node", ""
	for i, n := range nodes {
		if i >= mediaMaxTries || ctx.Err() != nil {
			break
		}
		res, status, err := g.attach.mediaOnAttached(ctx, n, cmd)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				code = "cancelled"
				break
			}
			code, reason = "node_failed", ""
			if status == 400 {
				// The node (or its NEXUS gate) refused the request itself: another node would refuse it too.
				code, reason = "node_refused", nodeReason(res)
				break
			}
			if status == 403 {
				code, reason = "node_refused", nodeReason(res) // this node's own policy; the next may take it
				continue
			}
			if status == 0 {
				g.Reg.AddFailure(n)
			}
			continue
		}
		if q.Flow != nil {
			results, why := checkMediaFlowResult(res, n)
			if why != "" {
				log.Printf("media: job %s: node output refused: %s", j.ID, why)
				g.Reg.AddFailure(n)
				code, reason = "output_refused", why
				continue
			}
			views, err := g.storeMediaFlow(j, results)
			if err != nil {
				log.Printf("media: job %s: store failed: %v", j.ID, err)
				g.finishMedia(j, "failed", "store_failed", "", nil)
				return
			}
			g.finishMedia(j, "done", "", "", func(j *mediaJob) { j.Results = views })
			return
		}
		data, format, mark, why := g.checkMediaResult(res, q, n)
		if why != "" {
			// SECURITY: a node that sends a bad or unmarked file is a fault, never a stored output (CWE-345).
			log.Printf("media: job %s: node output refused: %s", j.ID, why)
			g.Reg.AddFailure(n)
			code, reason = "output_refused", why
			continue
		}
		rec, err := g.registerArtifact(ArtifactInfo{Owner: j.Owner, JobID: j.ID, Filename: j.ID + "." + format,
			TTL: mediaArtifactTTL, MediaType: map[string]string{"png": "image/png", "wav": "audio/wav", "gif": "image/gif"}[format]}, bytes.NewReader(data))
		if err != nil {
			log.Printf("media: job %s: store failed: %v", j.ID, err)
			g.finishMedia(j, "failed", "store_failed", "", nil)
			return
		}
		g.finishMedia(j, "done", "", "", func(j *mediaJob) {
			j.ArtifactID, j.Format, j.Bytes, j.Mark = rec.ID, format, len(data), markView(mark)
		})
		return
	}
	if code == "cancelled" || ctx.Err() == context.Canceled {
		g.finishMedia(j, "cancelled", "", "", nil)
		return
	}
	if ctx.Err() == context.DeadlineExceeded {
		code, reason = "timeout", ""
	}
	g.finishMedia(j, "failed", code, reason, nil)
}

// nodeReason is the node's error message when it is a short allow-listed word (else "").
func nodeReason(res Map) string {
	if e, _ := res["error"].(Map); e != nil {
		if m, _ := e["message"].(string); mediaReasonRe.MatchString(m) {
			return m
		}
	}
	return ""
}

// checkMediaResult decodes and checks a node's media answer. It returns the bytes, format and mark, or a reason.
// SECURITY: sizes are checked before decoding; the digest, header, picture size and signed mark after (CWE-400,
// CWE-434, CWE-345).
func (g *Gateway) checkMediaResult(res Map, q *mediaReq, n *Node) ([]byte, string, *mediaMark, string) {
	m, _ := res["media"].(Map)
	format, _ := m["format"].(string)
	want := mediaFormat[q.Kind]
	if format != want {
		return nil, "", nil, errMediaFormat.Error()
	}
	limit := mediaMaxAudioBytes
	if want == "png" || want == "gif" {
		limit = mediaMaxImageBytes
	}
	s, _ := m["data_b64"].(string)
	if s == "" || len(s) > base64.StdEncoding.EncodedLen(limit) {
		return nil, "", nil, errMediaFormat.Error()
	}
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, "", nil, errMediaFormat.Error()
	}
	sum := sha256.Sum256(data)
	if d, _ := m["sha256"].(string); d != hex.EncodeToString(sum[:]) {
		return nil, "", nil, "output_digest_mismatch"
	}
	mark, err := checkMediaOutput(data, want, n.MediaKey)
	if err != nil {
		return nil, "", nil, err.Error()
	}
	if want == "png" {
		if w, h := pngSize(data); w != q.Width || h != q.Height {
			return nil, "", nil, "output_size_mismatch"
		}
	}
	if want == "gif" {
		if w, h := gifSize(data); w != q.Width || h != q.Height {
			return nil, "", nil, "output_size_mismatch"
		}
	}
	return data, format, mark, ""
}

// mediaNodes lists the attached nodes that offer kind with a signing key, at or above minTrust, that are usable now,
// least busy first.
func (r *Registry) mediaNodes(kind string, minTrust Trust) []*Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	var out []*Node
	for _, n := range r.Nodes {
		if !n.Attached || n.relayHome != "" || len(n.MediaKey) != ed25519.PublicKeySize || !contains(n.MediaKinds, kind) {
			continue
		}
		// SECURITY: the level is the registry's, never the node's claim (NIST AC-4, CWE-807).
		if !n.Trust().Meets(minTrust) {
			continue
		}
		switch r.stateLocked(n, now) {
		case StateOffline, StateAwaiting, StateQuarantined, StateDraining:
			continue
		}
		out = append(out, n)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Inflight != out[b].Inflight {
			return out[a].Inflight < out[b].Inflight
		}
		return out[a].Name < out[b].Name
	})
	return out
}

// mediaOnAttached sends one media_job to attached node n and waits for its result. Status as for embeds: 404 not
// served here, 429 busy, 400/403 refused by the node itself, 0 a fault. A cancelled ctx also cancels the job on the
// node (cancel_job).
func (a *nodeAttach) mediaOnAttached(ctx context.Context, n *Node, cmd Map) (Map, int, error) {
	if a == nil {
		return nil, 404, errors.New("node attachment off")
	}
	offline := a.offlineAfter()
	if !a.approved(n.attachPeer) {
		return nil, 404, errors.New("node not approved")
	}
	a.mu.Lock()
	p := a.peers[n.attachPeer]
	if p == nil || p.departed || a.now().Sub(p.lastSeen) > offline {
		a.mu.Unlock()
		return nil, 404, errors.New("node offline")
	}
	kind, _ := cmd["kind"].(string)
	if kind == "flow" && p.medias > 0 {
		// SECURITY: a command with files is large; a node gets one at a time (CWE-400).
		a.mu.Unlock()
		return nil, 429, errors.New("node busy")
	}
	cid, ch, queued := a.enqueueLocked(p, "media_job", cmd, true)
	if !queued {
		a.mu.Unlock()
		return nil, 429, errors.New("node busy")
	}
	p.medias++
	peerID, sess := p.peerID, p.tokenHash
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if q := a.peers[peerID]; q != nil && q.tokenHash == sess && q.medias > 0 {
			q.medias--
		}
		a.mu.Unlock()
	}()
	res, reason := a.waitResultUntil(ctx, ch, peerID, sess, cid, offline, mediaTimeout(kind)+offline)
	switch reason {
	case "":
	case "client_gone":
		// SECURITY: a cancelled or timed-out job stops on the node too, so it does not keep computing (CWE-400).
		a.mu.Lock()
		if q := a.peers[peerID]; q != nil && q.tokenHash == sess {
			_, _, _ = a.enqueueLocked(q, "cancel_job", Map{"job_id": cmd["job_id"]}, false)
		}
		a.mu.Unlock()
		return nil, 0, context.Canceled
	case "timeout":
		return nil, 0, errors.New("node timeout")
	default:
		return nil, 404, errors.New("node offline")
	}
	if okv, _ := res["ok"].(bool); !okv {
		c := ""
		if e, _ := res["error"].(Map); e != nil {
			c, _ = e["code"].(string)
		}
		switch c {
		case "resource_exhausted", "unavailable":
			return res, 429, errors.New("node busy")
		case "permission_denied", "failed_precondition":
			return res, 403, errors.New("node refused the request")
		case "invalid_argument":
			return res, 400, errors.New("node refused the request")
		}
		return res, 0, errors.New("node error")
	}
	return res, 200, nil
}
