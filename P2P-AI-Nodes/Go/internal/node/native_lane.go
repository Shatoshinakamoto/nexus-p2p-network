package node

// native_lane.go — NR-8 (P2P-AI docs/restructure/NEXUS-NODES-RESTRUCTURE.md, ADR-038 E4): the Go node's native NEXUS
// lane.
//
// Purpose: besides Ollama (and the optional NEXUS proxy in front of it, nexus_backend.go), a volunteer can run the
// NEXUS Engine native runtime (`nexus-runtime serve --profile p2p-ai`). Its models are NEXUS containers (.nexus,
// .nxm), not Ollama models, so they get their own namespace: the runtime's model `qwen-t` is served to the network as
// `nexus/qwen-t`. A request for a `nexus/` name goes only to the runtime; every other name never reaches it. The node
// then advertises the lane as `{"kind": "nexus-native"}` in `engines`, so the gateway's `nexus-native` engine policy
// finds it (engine_routing.go there).
//
// Inputs: config nexus_runtime_url, nexus_runtime_token_file, nexus_runtime_tls, nexus_parity_list, allowed_models;
// the runtime's handshake (GET /nexus/p2p/profile) and model list (GET /api/tags), both untrusted.
// Outputs: native models in capabilities `models` / `loaded`, the `nexus-native` lane, the `nexus_native` record, and
// streamed run_inference answers in the same Ollama NDJSON form as the other engines.
// Trust boundary: the runtime is a local backend like Ollama: its answers go through the same bounded readers and
// address policy (httpc.go). Its bearer token is a secret the node holds and sends only to nexus_runtime_url.
//
// Security controls:
//   - ADR-038 decision X1 ("native only if proven"): a runtime model is served only when the parity pass list has an
//     entry with the same runtime_model, runtime_digest (the container's own 64-hex digest from /api/tags) and engine
//     version as the runtime's handshake, not expired (nexus_parity.go). With no list, or an empty one, the lane
//     serves nothing, so no unproven runtime build or container takes network traffic (NIST SI-7, CM-7);
//   - when allowed_models is set, the exact `nexus/<name>` must be on it too (operator allow-list, NODE-SPEC 10);
//   - the handshake must name the p2p-ai profile, version 1 and the "nexus-runtime" service exactly, so a proxy or
//     any other service on the port is never used as the runtime (CWE-20, CWE-436);
//   - runtime model names and digests are allow-listed before they reach capabilities or logs; at most
//     maxNativeModels are kept (CWE-20, CWE-117, CWE-400);
//   - separate namespaces: Ollama names starting with `nexus/` are dropped from every Ollama list (loaded, models,
//     policy), so a model pulled into Ollama under that name cannot pose as a native one (CWE-436);
//   - no fallback: a native call that fails is reported as failed, never re-sent to Ollama, which has no such model;
//     transport errors, 401/403 and 5xx (other than 501/503) take the lane down until the next good handshake
//     (NIST SC-5);
//   - the profile's C8 limits apply exactly as for the proxy (token and body caps refuse locally, CWE-770);
//   - the token comes from a file only (ReadNexusToken: 32-4096 visible ASCII), is never logged or reported, and
//     redirects are off for every backend client (CWE-798, CWE-532, CWE-113);
//   - a licence pool is sent only when the runtime's handshake lists licence_pool_v1, otherwise the run is refused
//     (fail closed, CWE-863); ADR-039 inject relay flags never go to the runtime.
//
// Dependencies: standard library only.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// NativePrefix is the network namespace of native NEXUS models: runtime model `m` is `nexus/m` on the network.
const NativePrefix = "nexus/"

// maxNativeModels caps the runtime models the node keeps and reports (CWE-400).
const maxNativeModels = 64

// NativeListTimeout bounds one runtime model listing (on the heartbeat loop). A variable so tests can shorten it.
var NativeListTimeout = 5 * time.Second

// nativeNameRe is the allow-list for a runtime model name (without the prefix). No "/" so the namespace stays one
// level deep, no spaces or control characters (CWE-20, CWE-117).
var nativeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$`)

// errNativeUnavailable is the fixed refusal for a native model while the runtime is not in use.
var errNativeUnavailable = errors.New("NEXUS native runtime not in use")

// NativeModel is one runtime model the node serves: Name carries the `nexus/` prefix.
type NativeModel struct {
	Name, Digest string
	Size         int64
}

// IsNativeModel reports whether name is in the native namespace.
func IsNativeModel(name string) bool { return strings.HasPrefix(name, NativePrefix) }

// nativeLane is the runtime client plus the models it may serve now.
type nativeLane struct {
	x *nexusBackend
	// models is the last servable list (nexus/ names), replaced whole after each handshake; nil = none.
	models atomic.Pointer[[]NativeModel]
	// parity and allowed decide which runtime models are servable (see the file header). Set once at start.
	parity  *ParityList
	allowed []string
	now     func() time.Time
	// swarmOn is nexus_swarm_grants (ADR-038 E10 / E9d); swarm is the runtime's last swarm record (nexus_swarm.go).
	swarmOn bool
	swarm   swarmState
	// mediaKinds is media_kinds (ADR-062 MJ1, media_job.go); mediaKey the runtime's signing key while known.
	mediaKinds []string
	mediaKey   atomic.Pointer[mediaKey]
	mediaTools atomic.Pointer[[]string] // ready flow tools (media_flow_job.go)
}

// validateNativeLane checks the nexus_runtime_* keys of c (called from ParseConfig).
//
// Security: the runtime URL gets the NODE-SPEC 10.1 ollama_url policy (CWE-918) and its own TLS options are checked;
// a URL without a token file is refused at startup rather than failing every request later; the profile limits use
// the runtime's own ranges, so a typo cannot disable the local checks (CWE-1287).
func validateNativeLane(c Config) error {
	if c.NexusSwarmGrants && c.NexusRuntimeURL == "" {
		return cfgErr("nexus_swarm_grants needs nexus_runtime_url") // ADR-038 E10: grants go to the native runtime
	}
	if c.NexusRuntimeURL == "" {
		if c.NexusRuntimeTokenFile != "" {
			return cfgErr("nexus_runtime_token_file needs nexus_runtime_url")
		}
		return nil
	}
	if c.NexusRuntimeTokenFile == "" {
		return cfgErr("nexus_runtime_url needs nexus_runtime_token_file")
	}
	if !strings.HasPrefix(c.NexusRuntimeURL, "http://") && !strings.HasPrefix(c.NexusRuntimeURL, "https://") {
		return cfgErr("nexus_runtime_url must be http(s)")
	}
	if _, err := CheckOllamaURL(c.NexusRuntimeURL, c.OllamaAllowRemote); err != nil {
		return cfgErr("nexus_runtime_url: %v", err)
	}
	if c.NexusRuntimeURL == c.NexusURL && c.ModelEngine != ModelEngineOllama {
		// SECURITY: one port cannot be both the proxy and the runtime; the handshakes would disagree (CWE-436).
		return cfgErr("nexus_runtime_url must differ from nexus_url")
	}
	if err := validateTLSConfig(c.NexusRuntimeURL, c.NexusRuntimeTLS); err != nil {
		return cfgErr("nexus_runtime_tls: %v", err)
	}
	if c.NexusMaxTokens < 1 || c.NexusMaxTokens > nexusMaxTokensCap ||
		c.NexusMaxBodyBytes < nexusMinBodyBytes || c.NexusMaxBodyBytes > nexusMaxBodyBytesCap ||
		c.NexusMaxConcurrent < 1 || c.NexusMaxConcurrent > nexusMaxConcurrentCap {
		return cfgErr("nexus_max_tokens, nexus_max_body_bytes and nexus_max_concurrent must be in the profile's ranges")
	}
	return nil
}

// newNativeLane builds the lane client. token must come from ReadNexusToken.
//
// Security: the same address policy and dial-time checks as the Ollama client (CWE-918). forced is true: a native
// model has nowhere else to go.
func newNativeLane(base string, tlsConfig TLSConfig, allowRemote bool, token string, lim NexusLimits, parity *ParityList, allowed []string) (*nativeLane, error) {
	x, err := newNexusBackend(base, tlsConfig, allowRemote, token, true, lim)
	if err != nil {
		return nil, err
	}
	x.service, x.label = nexusRuntimeService, "NEXUS native runtime"
	l := &nativeLane{x: x, parity: parity, allowed: append([]string(nil), allowed...), now: time.Now}
	x.onHandshake = l.refreshModels
	return l, nil
}

// refreshModels lists the runtime's models after a handshake and keeps the servable ones. Called under x.mu.
// A failed listing keeps nothing (fail closed): a lane whose models cannot be read serves none.
func (l *nativeLane) refreshModels(_ context.Context, info *NexusInfo) {
	if info == nil {
		l.models.Store(nil)
		l.swarm.rec.Store(nil)
		l.mediaKey.Store(nil)
		l.mediaTools.Store(nil)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), NativeListTimeout)
	defer cancel()
	m, err := l.x.c.JSONCtx(ctx, "GET", "/api/tags", nil, l.x.auth)
	if err != nil {
		l.models.Store(nil)
		return
	}
	out := l.servable(m, info.EngineVersion)
	l.models.Store(&out)
	if l.swarmOn {
		l.refreshSwarm(ctx) // ADR-038 E10 / E9d: the runtime's swarm key and models (nexus_swarm.go)
	}
	if len(l.mediaKinds) > 0 {
		l.refreshMediaKey(ctx) // ADR-062 MJ1: the key that signs the runtime's media marks (media_job.go)
		l.refreshMediaTools(ctx)
	}
}

// servable filters a runtime /api/tags answer to the models this node may serve with engine version ver.
//
// Security: name and digest allow-listed; the parity pass list must confirm runtime model, container digest and
// engine version (X1, NIST SI-7); allowed_models, when set, must list the exact network name (NODE-SPEC 10).
func (l *nativeLane) servable(m map[string]any, ver string) []NativeModel {
	out := []NativeModel{}
	seen := map[string]bool{}
	for _, e := range asList(m["models"]) {
		if len(out) >= maxNativeModels {
			break
		}
		name := firstStr(e, "name", "model")
		digest := strings.TrimPrefix(strings.ToLower(str(e, "digest")), "sha256:")
		if !nativeNameRe.MatchString(name) || !hex64.MatchString(digest) || seen[name] {
			continue // SECURITY: odd names, unpinned (empty) digests and duplicates are never served (CWE-20)
		}
		if !l.parity.MatchNative(name, digest, ver, l.now()) {
			continue // SECURITY: ADR-038 X1, only proven containers on this runtime build
		}
		full := NativePrefix + name
		if len(l.allowed) > 0 && !contains(l.allowed, full) {
			continue
		}
		seen[name] = true
		out = append(out, NativeModel{Name: full, Digest: digest, Size: capSize(num(e, "size"))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SetNative attaches the native lane (nil: none).
func (o *Ollama) SetNative(l *nativeLane) { o.nv = l }

// NativeInfo is the runtime's last good handshake, or nil while the lane is not in use.
func (o *Ollama) NativeInfo() *NexusInfo {
	if o.nv == nil {
		return nil
	}
	return o.nv.x.info.Load()
}

// NativeModels is the servable native models while the lane is in use (nil otherwise). The slice is a copy.
func (o *Ollama) NativeModels() []NativeModel {
	if o.NativeInfo() == nil {
		return nil
	}
	p := o.nv.models.Load()
	if p == nil {
		return nil
	}
	return append([]NativeModel(nil), (*p)...)
}

// nativeByDigest finds the served native model with digest (exact, lower-case hex), or "".
func (o *Ollama) nativeByDigest(digest string) string {
	for _, m := range o.NativeModels() {
		if m.Digest == digest {
			return m.Name
		}
	}
	return ""
}

// nativeStream sends one streaming call for a `nexus/` model to the runtime, with the prefix taken off.
//
// Security: never falls back to Ollama (CWE-436); the profile limits refuse locally (CWE-770); a backend chunk
// cannot forge nexus_tokens (only the runtime's validated headers fill it); a broken runtime takes the lane down.
func (o *Ollama) nativeStream(ctx context.Context, path string, body map[string]any, fn func(map[string]any) bool) error {
	l := o.nv
	if l == nil || l.x.info.Load() == nil {
		return errNativeUnavailable
	}
	name, _ := body["model"].(string)
	body["model"] = strings.TrimPrefix(name, NativePrefix)
	x := l.x
	raw, release, err := x.admit(body)
	if err != nil {
		return err
	}
	defer release()
	started := false
	var tel, rec map[string]any
	err = x.c.streamHdr(ctx, "POST", path, raw, x.auth, func(h http.Header) { tel, rec = nexusTelemetry(h), nexusReceipt(h) },
		func(m map[string]any) bool {
			started = true
			delete(m, nexusTokensKey)
			delete(m, nexusReceiptKey) // ADR-061 NI1: only the validated headers fill the receipt (CWE-345)
			if done, _ := m["done"].(bool); done {
				if tel != nil {
					m[nexusTokensKey] = tel
				}
				if rec != nil {
					m[nexusReceiptKey] = rec
				}
			}
			return fn(m)
		})
	if err != nil && !started && ctx.Err() == nil && nexusTakesDown(err) {
		x.markDown(err)
		l.models.Store(nil)
	}
	return err
}

// nativeWire is the capabilities form of the native models (the `loaded` list shape: digest, name, vram_bytes).
//
// The runtime still reports no live per-model resident memory, so vram_bytes is the container's own byte size
// (the quantised weights the runtime loads), which the node already knows from /api/tags. That is a far better
// footprint estimate than the gateway's fallback: without a reported size the gateway falls back to
// ModelVRAMGB, whose last resort for a name with no parseable parameter count — which `nexus/...` names have —
// is a flat 4 GB (core.go), so a 1.9 GB container was being sized at 4 GB. The gateway treats this as the
// reported VRAM and adds its own KV-cache estimate on top (scheduler.go), so it must be the weights only, not a
// padded guess. When the size is unknown (0) we still send 0 and let the gateway estimate (NR-7).
// TODO(NR-8): replace with the runtime's live resident bytes once nexus-runtime reports per-model memory.
func nativeWire(l []NativeModel) []map[string]any {
	out := make([]map[string]any, 0, len(l))
	for _, m := range l {
		// SECURITY: m.Size is already non-negative and capped by capSize (CWE-400/190); the gateway clamps it
		// again to [0, 1<<50] before use (node_attach.go), so a hostile size cannot inflate a resident.
		vram := int64(0)
		if m.Size > 0 {
			vram = m.Size
		}
		out = append(out, map[string]any{"digest": m.Digest, "name": m.Name, "vram_bytes": vram})
	}
	return out
}

// withoutNativeNames drops Ollama entries whose name is in the native namespace (see the file header, CWE-436).
func withoutNativeNames(l []Running) []Running {
	out := l[:0:0]
	for _, m := range l {
		if !IsNativeModel(m.Name) {
			out = append(out, m)
		}
	}
	return out
}

// nativeCapsFingerprint names what the capabilities say about the native lane, so refreshNexus re-sends them when
// the runtime comes, goes, upgrades or serves another model set.
func nativeCapsFingerprint(info *NexusInfo, models []NativeModel) string {
	if info == nil {
		return ""
	}
	fp := nexusCapsFingerprint("native", info)
	for _, m := range models {
		fp += "|" + m.Name + "@" + m.Digest
	}
	return fp
}

// nativeLaneWire is the `engines` entry of the native lane: kind nexus-native plus the runtime's allow-listed feature
// words (the gateway's lane pattern, at most maxLaneFeatures).
func nativeLaneWire(info *NexusInfo) map[string]any {
	features := []string{}
	for _, f := range info.Features {
		if laneFeatureRe.MatchString(f) && len(features) < maxLaneFeatures {
			features = append(features, f)
		}
	}
	return map[string]any{"kind": laneNexusNative, "features": features}
}

// laneNexusNative is the native lane's kind in `engines` (the gateway's allow-listed lane word).
const laneNexusNative = "nexus-native"

// engineFingerprint names what the capabilities say about every engine (proxy and native lane), so refreshNexus
// re-sends them when any of it changes.
func (n *Node) engineFingerprint() string {
	sn, so, active := n.slots.split()
	split := ""
	if active {
		split = "#" + strconv.Itoa(sn) + "/" + strconv.Itoa(so) // NR-7: a new split re-sends capabilities
	}
	return nexusCapsFingerprint(n.Ol.Engine(), n.Ol.NexusInfo()) + "#" + nativeCapsFingerprint(n.Ol.NativeInfo(), n.Ol.NativeModels()) + split
}

// resendEngineCaps re-runs the slot split and re-sends capabilities when what they say about the engines changed
// (best effort; the next recheck retries).
func (n *Node) resendEngineCaps() {
	if n.Ol.NativeInfo() == nil || !n.servesModels() {
		return
	}
	n.recomputeSlots()
	if sent, _ := n.nexusSent.Load().(string); n.engineFingerprint() != sent {
		_, _ = n.authed("/v1/node/capabilities", n.Capabilities())
	}
}

// nativeEmbed is ADR-038 E9b: embeddings for a `nexus/` model from the native runtime. The runtime's p2p profile
// serves `/v1/embeddings` (OpenAI form), not Ollama's `/api/embed`, so the node translates: {model without the
// prefix, input, dimensions?}; truncate and num_ctx have no OpenAI form and are not sent (the runtime truncates to its
// own context). It returns the vectors in input order and the prompt token count.
//
// Security: never falls back to Ollama (CWE-436); the profile's body cap and concurrency limit apply (admit,
// CWE-770); the answer is untrusted: read through maxResponse (CWE-400), every input index must appear exactly once
// and in range, and the caller still runs checkVectors (CWE-20). A broken runtime takes the lane down, as for chat.
func (o *Ollama) nativeEmbed(ctx context.Context, name string, inputs []string, dimensions int) ([][]float64, int, error) {
	l := o.nv
	if l == nil || l.x.info.Load() == nil {
		return nil, 0, errNativeUnavailable
	}
	body := map[string]any{"model": strings.TrimPrefix(name, NativePrefix), "input": inputs}
	if dimensions > 0 {
		body["dimensions"] = dimensions
	}
	x := l.x
	raw, release, err := x.admit(body)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	res, err := x.c.doCtx(ctx, "POST", "/v1/embeddings", raw, x.auth)
	if err != nil {
		if ctx.Err() == nil && nexusTakesDown(err) {
			x.markDown(err)
			l.models.Store(nil)
		}
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		herr := &HTTPError{res.StatusCode}
		if nexusTakesDown(herr) {
			x.markDown(herr)
			l.models.Store(nil)
		}
		return nil, 0, herr
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, 0, errBadResponse
	}
	return decodeNativeEmbeddings(data, len(inputs))
}

// decodeNativeEmbeddings reads an OpenAI embeddings answer: data[{index, embedding}] with every index 0..want-1
// exactly once, and usage.prompt_tokens (0 when missing or absurd). SECURITY: untrusted runtime output (CWE-20).
func decodeNativeEmbeddings(data []byte, want int) ([][]float64, int, error) {
	var out struct {
		Data []struct {
			Index     *int      `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
		Usage struct {
			PromptTokens float64 `json:"prompt_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &out); err != nil || len(out.Data) != want || want == 0 {
		return nil, 0, errBadResponse
	}
	vecs := make([][]float64, want)
	for _, d := range out.Data {
		if d.Index == nil || *d.Index < 0 || *d.Index >= want || vecs[*d.Index] != nil || len(d.Embedding) == 0 {
			return nil, 0, errBadResponse
		}
		vecs[*d.Index] = d.Embedding
	}
	pt := 0
	if out.Usage.PromptTokens > 0 && out.Usage.PromptTokens < 1e9 {
		pt = int(out.Usage.PromptTokens)
	}
	return vecs, pt, nil
}
