package node

// media_job.go — ADR-062 MJ1 (P2P-AI docs/features/media-jobs.md, design docs/features/chat-media-jobs-design.md):
// the Go node's media jobs. A gateway sends a signed `media_job` command (an image, speech or music request); the
// node checks it, asks its local NEXUS Engine runtime to make the file, checks the file and its signed provenance
// mark, and returns it in the command result.
//
// Inputs: config media_kinds and media_voice (owner-set); the gateway's media_job command (verified envelope, but the
// fields are still checked here); the NEXUS runtime's answers (untrusted: a local backend like Ollama) on
// POST /v1/nexus/image/generate, POST /v1/audio/speech, POST /v1/nexus/audio/generate and
// GET /v1/nexus/production/signing-key.
// Outputs: capabilities `media` {v:1, kinds, signing_key} while the native lane is up and the key is read; one
// command result {"media": {format, data_b64, sha256}} per job, or a fixed error code and reason.
// Trust boundaries: gateway -> node (signed command), node -> local NEXUS runtime (bearer token from
// nexus_runtime_token_file, same address policy and TLS options as the native lane).
//
// Security controls:
//   - Opt-in, default off: no media_kinds, no `media` capability and every media_job is refused (CWE-636, NIST CM-7).
//     A tools-only node never runs it (role.go modelCommand).
//   - Allow-listed fields and ranges (job id, kind, prompt length and control characters, picture size, steps, seed,
//     speed, length, consent id), the same as the gateway's (CWE-20).
//   - The locked child-safety rule runs on the node too (media_gate.go), so a gateway with GATEWAY_MEDIA_GATE=node, or
//     an out-of-date one, cannot send a refused prompt to the runtime (ADR-062 D3, defence in depth).
//   - Each job takes an executor slot (max_concurrent_jobs, rate limit) and is bounded by MediaJobTimeout; cancel_job
//     and shutdown end the runtime request (Executor.SetStop; CWE-400, CWE-770).
//   - Runtime answers are read through a 24 MiB limit and sizes are checked before decoding; the file must be a PNG
//     or WAV of the requested kind (and picture size) carrying a NEXUS mark signed by the key the node read from its
//     own runtime and reports to the gateway (media_mark.go; CWE-345, CWE-347, CWE-434). The gateway checks again.
//   - Runtime refusals are mapped to fixed codes and reason words; runtime text never reaches the gateway or logs
//     (CWE-209, CWE-117). Prompts are never logged (CWE-532).
//   - The signing key answer is allow-listed (alg ed25519, 64 hex, key id = first 16 hex of its SHA-256) (CWE-20).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/base64).

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MediaJobTimeout bounds one media job on the node (the gateway waits 5 minutes plus its offline window). A variable
// so tests can shorten it.
var MediaJobTimeout = 5 * time.Minute

// mediaVideoTimeout bounds a video job: many diffusion steps for every frame.
const mediaVideoTimeout = 30 * time.Minute

// mediaVideoLatent is NEXUS's bound on (width/8) x (height/8) x frames.
const mediaVideoLatent = 1 << 14

const (
	// mediaReadMax caps one runtime answer: a 16 MiB WAV in base64 plus JSON (CWE-400).
	mediaReadMax = 24 << 20
	// mediaMaxPrompt is the longest prompt in characters (the gateway's limit and NEXUS's speech limit).
	mediaMaxPrompt = 4096
	// mediaJobPrefix keeps media job keys apart from inference and embed ids in the executor.
	mediaJobPrefix = "media:"
	// mediaSpeechModel is the model name NEXUS's OpenAI-shaped speech route requires (it picks the installed voice
	// engine itself; the name is not used for routing).
	mediaSpeechModel = "tts-1"
)

var (
	// mediaNodeKinds are the kinds a node may offer, and the file each makes.
	mediaNodeKinds = map[string]string{"image": "png", "speech": "wav", "music": "wav", "video": "gif", "flow": "files"}
	mediaJobIDRe   = regexp.MustCompile(`^mj_[0-9a-f]{16}$`)
	mediaConsentRe = regexp.MustCompile(`^consent-[0-9a-f]{32}$`)
	mediaVoiceRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// errMediaOff is the refusal for a media_job on a node that does not offer media now.
	errMediaOff = errors.New("media_off")
)

// validateMediaConfig checks media_kinds and media_voice (called from ParseConfig) and fills the voice default.
//
// Security: known kinds only, no repeats; media needs the native runtime (the only place outputs are made and
// marked), so a list without nexus_runtime_url stops the start instead of advertising work it cannot do (CM-6).
func validateMediaConfig(c *Config) error {
	seen := map[string]bool{}
	for _, k := range c.MediaKinds {
		if _, ok := mediaNodeKinds[k]; !ok || seen[k] {
			return cfgErr("media_kinds: unknown or repeated kind %q (image, speech, music, video, flow)", k)
		}
		seen[k] = true
	}
	if len(c.MediaKinds) > 0 && c.NexusRuntimeURL == "" {
		return cfgErr("media_kinds needs nexus_runtime_url")
	}
	if c.MediaVoice == "" {
		c.MediaVoice = "default"
	}
	if !mediaVoiceRe.MatchString(c.MediaVoice) {
		return cfgErr("media_voice must be 1-64 of A-Z a-z 0-9 . _ -")
	}
	return nil
}

// mediaKey is the runtime's signing key as read and checked.
type mediaKey struct {
	pub ed25519.PublicKey
	id  string
}

// refreshMediaKey reads the runtime's signing key (called after a good handshake when media is on). A failed or odd
// answer keeps no key, so the node offers no media until the next good read (fail closed).
func (l *nativeLane) refreshMediaKey(ctx context.Context) {
	m, err := l.x.c.JSONCtx(ctx, "GET", "/v1/nexus/production/signing-key", nil, l.x.auth)
	if err != nil {
		l.mediaKey.Store(nil)
		return
	}
	l.mediaKey.Store(parseMediaKey(m))
}

// parseMediaKey allow-lists a signing-key answer: alg ed25519, public_key 64 lower-case hex, key_id the first 16 hex
// of its SHA-256. Anything else is nil. SECURITY: untrusted runtime output (CWE-20).
func parseMediaKey(m map[string]any) *mediaKey {
	pubHex, id := str(m, "public_key"), str(m, "key_id")
	if str(m, "alg") != "ed25519" || !hex64.MatchString(pubHex) || !mediaHex16.MatchString(id) {
		return nil
	}
	b, err := hex.DecodeString(pubHex)
	if err != nil || len(b) != ed25519.PublicKeySize || mediaKeyID(b) != id {
		return nil
	}
	return &mediaKey{pub: b, id: id}
}

// NativeMedia returns the media kinds and signing key while the native lane is up and the key is known; nil
// otherwise. The kinds slice is a copy.
func (o *Ollama) NativeMedia() ([]string, ed25519.PublicKey) {
	if o.nv == nil || len(o.nv.mediaKinds) == 0 || o.NativeInfo() == nil {
		return nil, nil
	}
	k := o.nv.mediaKey.Load()
	if k == nil {
		return nil, nil
	}
	kinds := append([]string(nil), o.nv.mediaKinds...)
	if len(o.nativeMediaTools()) == 0 {
		kinds = slices.DeleteFunc(kinds, func(s string) bool { return s == "flow" })
	}
	if len(kinds) == 0 {
		return nil, nil
	}
	return kinds, k.pub
}

// nativeMediaTools are the flow tools the runtime has ready; none unless media_kinds has "flow".
func (o *Ollama) nativeMediaTools() []string {
	if o.nv == nil {
		return nil
	}
	if t := o.nv.mediaTools.Load(); t != nil {
		return *t
	}
	return nil
}

// mediaWire is the capabilities `media` entry (or nil while media is off).
func (o *Ollama) mediaWire() map[string]any {
	kinds, pub := o.NativeMedia()
	if kinds == nil {
		return nil
	}
	// "flow" goes out as the list of ready tools, so that an older gateway still takes the other kinds.
	wire := map[string]any{"v": 1, "kinds": slices.DeleteFunc(slices.Clone(kinds), func(s string) bool { return s == "flow" }),
		"signing_key": map[string]any{"alg": "ed25519", "key_id": mediaKeyID(pub), "public_key": hex.EncodeToString(pub)}}
	if contains(kinds, "flow") {
		wire["tools"] = o.nativeMediaTools()
	}
	return wire
}

// mediaJobReq is a checked media_job command.
type mediaJobReq struct {
	JobID, Kind, Prompt, ConsentID string
	Width, Height, Steps, Duration int
	Frames, FPS                    int
	Speed                          float64
	Seed                           int64
	HasSeed                        bool
}

// mediaIntField reads an optional whole number in [lo, hi] (def when missing).
func mediaIntField(b map[string]any, k string, lo, hi, def int) (int, bool) {
	v, has := b[k]
	if !has || v == nil {
		return def, true
	}
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < float64(lo) || f > float64(hi) {
		return 0, false
	}
	return int(f), true
}

// parseMediaJob checks a media_job body against the allow-lists and the kinds this node offers. It returns the
// request or a short fixed reason.
//
// Security: every field is checked here even though the gateway checked it too (CWE-20, NIST SI-10).
func parseMediaJob(b map[string]any, kinds []string) (*mediaJobReq, string) {
	q := &mediaJobReq{JobID: str(b, "job_id"), Kind: str(b, "kind")}
	if !mediaJobIDRe.MatchString(q.JobID) {
		return nil, "bad_job_id"
	}
	if !contains(kinds, q.Kind) {
		return nil, "media_kind_off"
	}
	q.Prompt = strings.TrimSpace(str(b, "prompt"))
	if n := utf8.RuneCountInString(q.Prompt); n == 0 || n > mediaMaxPrompt || !utf8.ValidString(q.Prompt) {
		return nil, "bad_prompt"
	}
	for _, r := range q.Prompt {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return nil, "bad_prompt"
		}
	}
	var okW, okH, okS, okD bool
	q.Width, okW = mediaIntField(b, "width", 64, 768, 512)
	q.Height, okH = mediaIntField(b, "height", 64, 768, 512)
	maxSteps := 8
	if q.Kind == "video" {
		maxSteps = 30
	}
	q.Steps, okS = mediaIntField(b, "steps", 1, maxSteps, 1)
	q.Duration, okD = mediaIntField(b, "duration_s", 1, 30, 10)
	if !okW || !okH || !okS || !okD || q.Width%64 != 0 || q.Height%64 != 0 {
		return nil, "bad_size"
	}
	if q.Kind == "video" {
		var okF, okR bool
		q.Width, okW = mediaIntField(b, "width", 64, 512, 256)
		q.Height, okH = mediaIntField(b, "height", 64, 512, 256)
		q.Steps, okS = mediaIntField(b, "steps", 4, 30, 8)
		q.Frames, okF = mediaIntField(b, "frames", 2, 16, 8)
		q.FPS, okR = mediaIntField(b, "fps", 1, 12, 4)
		if !okW || !okH || !okS || !okF || !okR || q.Width%64 != 0 || q.Height%64 != 0 || q.Width/8*q.Height/8*q.Frames > mediaVideoLatent {
			return nil, "bad_size"
		}
	}
	q.Speed = 1
	if v, has := b["speed"]; has && v != nil {
		f, ok := v.(float64)
		if !ok || f < 0.5 || f > 2 {
			return nil, "bad_speed"
		}
		q.Speed = f
	}
	if v, has := b["seed"]; has && v != nil {
		f, ok := v.(float64)
		if !ok || f != math.Trunc(f) || f < 0 || f > 1<<53 {
			return nil, "bad_seed"
		}
		q.Seed, q.HasSeed = int64(f), true
	}
	if v, has := b["consent_id"]; has && v != nil {
		s, _ := v.(string)
		if !mediaConsentRe.MatchString(s) {
			return nil, "bad_consent_id"
		}
		q.ConsentID = s
	}
	return q, ""
}

// handleMediaJob runs one media_job: checks, admission, the runtime call, the node's own output check, the result.
//
// Preconditions: HandleEnvelope verified the envelope and applied the origin and role gates.
// Security: see the file header. Admission happens here on the command loop (like embeds), the work in a goroutine.
func (n *Node) handleMediaJob(cid string, body map[string]any) {
	kinds, pub := n.Ol.NativeMedia()
	if kinds == nil {
		n.result(cid, false, "failed_precondition", errMediaOff.Error(), nil)
		return
	}
	if str(body, "kind") == "flow" && contains(kinds, "flow") {
		n.handleMediaFlow(cid, body, pub) // media_flow_job.go
		return
	}
	q, why := parseMediaJob(body, kinds)
	if why != "" {
		code := "invalid_argument"
		if why == "media_kind_off" {
			code = "failed_precondition" // another node may offer the kind
		}
		n.result(cid, false, code, why, nil)
		return
	}
	// SECURITY: ADR-062 D3 node check: the locked child-safety rule, before anything reaches the runtime. Only the
	// rule name is reported, never the prompt (CWE-532).
	if rule := mediaGateCheck(q.Prompt, q.Kind, false); rule != "" {
		n.result(cid, false, "invalid_argument", rule, nil)
		return
	}
	wall := MediaJobTimeout
	if q.Kind == "video" {
		wall = mediaVideoTimeout
	}
	n.runMediaExec(cid, q.JobID, wall, func(ctx context.Context) (map[string]any, string, string) {
		data, code, reason := n.Ol.nativeMediaMake(ctx, q, n.Cfg.MediaVoice)
		if code != "" {
			return nil, code, reason
		}
		format := mediaNodeKinds[q.Kind]
		// SECURITY: the node's own output check: kind, size, signed mark by its runtime's key (CWE-345, CWE-347).
		if _, err := checkMediaOutput(data, format, pub); err != nil {
			return nil, "internal", "output_refused"
		}
		if format == "png" {
			if w, h := pngSize(data); w != q.Width || h != q.Height {
				return nil, "internal", "output_refused"
			}
		}
		if format == "gif" {
			if w, h := gifSize(data); w != q.Width || h != q.Height {
				return nil, "internal", "output_refused"
			}
		}
		sum := sha256.Sum256(data)
		return map[string]any{"media": map[string]any{"format": format,
			"data_b64": base64.StdEncoding.EncodeToString(data), "sha256": hex.EncodeToString(sum[:])}}, "", ""
	})
}

// runMediaExec takes an executor slot for a media job, runs work in a goroutine with a wall time and sends the
// command result.
//
// Security: cancel_job and shutdown end the work (Executor.SetStop; CWE-400, CWE-770).
func (n *Node) runMediaExec(cid, jobID string, wall time.Duration, work func(context.Context) (map[string]any, string, string)) {
	key, ok := execKey(n.Upstream(), mediaJobPrefix+jobID)
	if !ok {
		n.result(cid, false, "invalid_argument", "bad_job_id", nil)
		return
	}
	code := "unavailable"
	if !n.stopping() {
		code = n.Exec.AdmitFrom(n.Upstream(), key)
	}
	if code != "" {
		n.result(cid, false, code, "busy", nil)
		return
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer n.Exec.Release(key)
		ctx, cancel := context.WithTimeout(context.Background(), wall)
		defer cancel()
		// SECURITY: cancel_job (keyed by the gateway's job id) and shutdown end the runtime request (CWE-400).
		if !n.Exec.SetStop(key, cancel) {
			n.result(cid, false, "cancelled", stopMessages["cancelled"], nil)
			return
		}
		answer, code, reason := work(ctx)
		if code != "" {
			if c := n.Exec.stopCode(key); c != "" {
				code, reason = c, stopMessages[c]
			}
			n.result(cid, false, code, reason, nil)
			return
		}
		n.result(cid, true, "", "", answer)
	}()
}

// nativeMediaMake asks the runtime for one file. It returns the file bytes, or a node error code and reason word.
//
// Security: never falls back to another backend (CWE-436); answers are read through mediaReadMax and decoded with
// size checks first (CWE-400); runtime refusal text is replaced by fixed words (CWE-209).
func (o *Ollama) nativeMediaMake(ctx context.Context, q *mediaJobReq, voice string) ([]byte, string, string) {
	if o.nv == nil || o.NativeInfo() == nil {
		return nil, "failed_precondition", errMediaOff.Error()
	}
	l := o.nv
	if voice == "" {
		voice = "default"
	}
	var path string
	var body map[string]any
	switch q.Kind {
	case "image":
		path = "/v1/nexus/image/generate"
		body = map[string]any{"task": "text-to-image", "prompt": q.Prompt, "width": q.Width, "height": q.Height, "steps": q.Steps}
	case "video":
		path = "/v1/nexus/video/generate"
		body = map[string]any{"task": "text-to-video", "prompt": q.Prompt, "width": q.Width, "height": q.Height,
			"frames": q.Frames, "fps": q.FPS, "steps": q.Steps}
	case "speech":
		path = "/v1/audio/speech"
		body = map[string]any{"model": mediaSpeechModel, "input": q.Prompt, "voice": voice, "response_format": "wav", "speed": q.Speed}
	case "music":
		path = "/v1/nexus/audio/generate"
		body = map[string]any{"task": "text-to-audio", "prompt": q.Prompt, "duration_secs": q.Duration}
	default:
		return nil, "invalid_argument", "media_kind_off"
	}
	if q.HasSeed && q.Kind != "speech" {
		body["seed"] = q.Seed
	}
	if q.ConsentID != "" {
		body["consent_id"] = q.ConsentID
	}
	raw, release, err := l.x.admit(body)
	if err != nil {
		if errors.Is(err, errNexusBody) {
			return nil, "invalid_argument", "prompt_too_large"
		}
		return nil, "resource_exhausted", "nexus_busy"
	}
	defer release()
	res, err := l.x.c.doCtx(ctx, "POST", path, raw, l.x.auth)
	if err != nil {
		if ctx.Err() == nil && nexusTakesDown(err) {
			l.x.markDown(err)
			l.models.Store(nil)
		}
		if ctx.Err() == context.DeadlineExceeded {
			return nil, "unavailable", "timeout"
		}
		return nil, "unavailable", "runtime_unreachable"
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, mediaReadMax+1))
	if err != nil || len(data) > mediaReadMax {
		return nil, "unavailable", "bad_runtime_answer"
	}
	if res.StatusCode >= 300 {
		code, reason := mediaRuntimeCode(res.StatusCode)
		return nil, code, reason
	}
	if q.Kind == "speech" {
		// The OpenAI-shaped speech route answers with the marked WAV itself.
		return data, "", ""
	}
	var out struct {
		OK    bool   `json:"ok"`
		Image string `json:"image_base64"`
		Audio string `json:"audio_base64"`
		Video string `json:"video_base64"`
	}
	if json.Unmarshal(data, &out) != nil {
		return nil, "unavailable", "bad_runtime_answer"
	}
	if !out.OK {
		return nil, "invalid_argument", "nexus_refused"
	}
	s, limit := out.Audio, mediaMaxAudioBytes
	if q.Kind == "image" {
		s, limit = out.Image, mediaMaxImageBytes
	}
	if q.Kind == "video" {
		s, limit = out.Video, mediaMaxImageBytes
	}
	// SECURITY: size checked before decoding (CWE-400).
	if s == "" || len(s) > base64.StdEncoding.EncodedLen(limit) {
		return nil, "unavailable", "bad_runtime_answer"
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, "unavailable", "bad_runtime_answer"
	}
	return b, "", ""
}

// mediaRuntimeCode maps a runtime HTTP status to the node's code and reason word (fixed, CWE-209). The gateway stops
// on invalid_argument (another node's NEXUS would refuse too), and tries the next node on the others.
func mediaRuntimeCode(status int) (string, string) {
	switch status {
	case 400, 413, 422:
		return "invalid_argument", "nexus_refused"
	case 401, 403, 451:
		return "permission_denied", "nexus_refused"
	case 404, 501, 503:
		return "failed_precondition", "media_backend_missing"
	case 429:
		return "resource_exhausted", "nexus_busy"
	}
	return "unavailable", "runtime_error"
}
