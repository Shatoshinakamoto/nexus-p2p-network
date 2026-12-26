package gateway

// sharded_pipelines.go -- split ("sharded") model sessions started by the gateway (S5 of the sharded GPU plan).
//
// Purpose: the C++ stage runtime (P2P-AI-Distributed/CPP) runs one model across two machines: a head stage
// (p2p_stage_head, driven per request by the node program p2pshard) and a tail stage (p2p_stage_worker). Every
// session needs an execution plan the gateway signed (plan_sign.go). Until now an admin had to call
// POST /v1/admin/plans by hand for each prompt. With GATEWAY_SHARDED_PIPELINES_FILE the admin describes each split
// model once, and the gateway signs a fresh single-use plan for every chat request it sends to that model's head
// node, in the X-P2P-Plan header next to the usual signed body.
//
// Inputs / trust boundaries:
//   - The pipelines file is operator configuration (owner-controlled file, read once at start). It is still
//     parsed strictly and every pipeline is validated with the same rules as a signed plan, so a typo fails the
//     start instead of producing plans the workers refuse.
//   - The head node is a registered "distributed" node (POST /v1/nodes/register with kind "distributed"). Only the
//     node named as a pipeline's head_node receives that model's requests and plans.
//   - The plan header is public: a plan is an authorization bound to its peers, model digest, session id, nonce
//     and a short lifetime; the tail keeps a replay ledger, so a copied plan cannot be used twice.
//
// Security controls:
//   - NIST AC-3 / AC-6 (least privilege): plans are signed only for admin-configured pipelines; a client cannot
//     choose peers, layers, model digest or lifetime. Requests for a pipeline model go only to its head node.
//   - CWE-294 (replay): one plan per node attempt, each with fresh random plan id, session id and nonce
//     (planSigner.sign), lifetime default 120 s (30-3600).
//   - CWE-20: unknown JSON fields refused; names, peers and layer ranges allow-listed; file size capped (CWE-400).
//   - NIST AU-2 / AU-12: every plan issued for a request is logged with the job id, plan id, model digest, peers
//     and the head's stage engine.
//
// Stage engines (ADR-038 phase E5): a head node runs the C++ stage (p2p_stage_head) or the NEXUS Engine stage
// (nexus-runtime stage head, nexus-engine PR 465). Both speak the same signed-plan protocol, so either head works
// with either tail. A distributed node may advertise `stage_engines` (["cpp"], ["nexus"]) when it registers; a node
// that advertises nothing is a C++ head (every p2pshard before E5). Each pipeline may set `engine`:
//   - "cpp" / "nexus": only head nodes that advertise that engine get the model (fail closed when none is online);
//   - "auto" (default): a NEXUS head first when the gateway's own parity pass list (GATEWAY_NEXUS_PARITY_LIST_FILE)
//     has the pipeline's model name and digest, else a C++ head first. With `fallback_head_node` a second head can be
//     named, so a NEXUS failure before the answer starts is retried once on the other head (the gateway's normal
//     next-node failover; nothing switches engines mid-answer).
// The engine is a property of the head node (one engine per p2pshard), not a request field, so a client cannot pick
// it. `stage_engines` is a node claim and only narrows or orders the configured heads (NIST AC-4, AC-6).
//
// Dependencies: standard library only.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// planHeader carries the base64 plan (the same bytes as POST /v1/admin/plans' plan_b64) to a head node.
	planHeader = "X-P2P-Plan"
	// pipelinesMaxBytes bounds the pipelines file (CWE-400); a pipeline is a few hundred bytes.
	pipelinesMaxBytes = 256 * 1024
	// pipelinesMax bounds how many split models one gateway describes.
	pipelinesMax = 64
	// pipelineDefaultTTL is a plan's lifetime: long enough for one answer on a slow tail, short for replay.
	pipelineDefaultTTL = 120
)

// Stage engines a head node can run (ADR-038 E5). The allow-list is closed: anything else is refused at
// registration (CWE-20).
const (
	stageEngineCPP   = "cpp"
	stageEngineNexus = "nexus"
	// pipelineEngineAuto lets the gateway choose per request (see the file header).
	pipelineEngineAuto = "auto"
)

// shardedPipeline is one split model: which registered node runs the head stage and the plan template.
type shardedPipeline struct {
	HeadNode string      `json:"head_node"`
	Model    PlanModel   `json:"model"`
	Stages   []PlanStage `json:"stages"`
	TTL      int64       `json:"ttl_s"`
	// Engine is "auto" (default), "cpp" or "nexus" (ADR-038 E5).
	Engine string `json:"engine"`
	// FallbackHeadNode optionally names a second head node (same stage 0 peer role, e.g. the C++ head when
	// HeadNode runs NEXUS). Empty = no fallback head.
	FallbackHeadNode string `json:"fallback_head_node,omitempty"`
	// CheckStages is an optional second stage list on other machines for redundant samples (shard_checks.go).
	CheckStages []PlanStage `json:"check_stages,omitempty"`
}

// pipelineStage is one stage in the pipelines file.
type pipelineStage struct {
	PeerID      string `json:"peer_id"`
	DeviceIndex uint32 `json:"device_index"`
	LayerBegin  uint32 `json:"layer_begin"`
	LayerEnd    uint32 `json:"layer_end"`
}

// planStages gives the file's stages their indexes.
func planStages(in []pipelineStage) []PlanStage {
	var out []PlanStage
	for j, s := range in {
		out = append(out, PlanStage{Index: uint16(j), PeerID: s.PeerID, DeviceIndex: s.DeviceIndex, LayerBegin: s.LayerBegin, LayerEnd: s.LayerEnd})
	}
	return out
}

// pipelinesFile is the JSON shape of GATEWAY_SHARDED_PIPELINES_FILE (docs/configuration/gateway-sharded-pipelines.md).
type pipelinesFile struct {
	Pipelines []struct {
		HeadNode         string          `json:"head_node"`
		Model            PlanModel       `json:"model"`
		Stages           []pipelineStage `json:"stages"`
		CheckStages      []pipelineStage `json:"check_stages"`
		TTLSeconds       *int64          `json:"ttl_s"`
		Engine           string          `json:"engine"`
		FallbackHeadNode string          `json:"fallback_head_node"`
	} `json:"pipelines"`
}

// loadPipelines reads and checks the pipelines file at path, keyed by model name.
//
// Security: size-capped, strict JSON (unknown fields and trailing data refused), each pipeline validated as a plan
// (layer tiling, peer ids, digest, lifetime) and its head node name allow-listed; any problem fails the start
// (fail closed, CWE-20, NIST CM-6).
func loadPipelines(path string) (map[string]*shardedPipeline, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open the pipelines file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("the pipelines file must be a regular file")
	}
	if st.Size() > pipelinesMaxBytes {
		return nil, fmt.Errorf("the pipelines file is larger than %d bytes", pipelinesMaxBytes)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, errors.New("cannot read the pipelines file")
	}
	return parsePipelines(buf.Bytes())
}

// parsePipelines decodes and validates the pipelines JSON (see loadPipelines).
func parsePipelines(raw []byte) (map[string]*shardedPipeline, error) {
	if len(raw) > pipelinesMaxBytes {
		return nil, fmt.Errorf("the pipelines file is larger than %d bytes", pipelinesMaxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var pf pipelinesFile
	if err := dec.Decode(&pf); err != nil {
		return nil, errors.New("the pipelines file is not valid: expected {pipelines:[{head_node, fallback_head_node, engine, model:{name,digest,layer_count}, stages:[{peer_id,device_index,layer_begin,layer_end}], check_stages, ttl_s}]}")
	}
	if dec.More() {
		return nil, errors.New("the pipelines file has data after the JSON object")
	}
	if len(pf.Pipelines) == 0 || len(pf.Pipelines) > pipelinesMax {
		return nil, fmt.Errorf("the pipelines file must list 1-%d pipelines", pipelinesMax)
	}
	out := map[string]*shardedPipeline{}
	for i, p := range pf.Pipelines {
		where := "pipelines[" + strconv.Itoa(i) + "]"
		pl := &shardedPipeline{HeadNode: strings.TrimSpace(p.HeadNode), Model: p.Model, TTL: pipelineDefaultTTL}
		pl.Model.Name = strings.TrimSpace(pl.Model.Name)
		pl.Model.Digest = strings.ToLower(strings.TrimSpace(pl.Model.Digest))
		if p.TTLSeconds != nil {
			pl.TTL = *p.TTLSeconds
		}
		// SECURITY: the head node name has the registration name's shape (nameRe), so it can only match a node
		// registered under exactly that name (CWE-20).
		if !nameRe.MatchString(pl.HeadNode) {
			return nil, errors.New(where + ".head_node must be the registered name of the head node")
		}
		// SECURITY: engine is a closed allow-list (CWE-20); empty means auto.
		pl.Engine = strings.TrimSpace(p.Engine)
		if pl.Engine == "" {
			pl.Engine = pipelineEngineAuto
		}
		if pl.Engine != pipelineEngineAuto && pl.Engine != stageEngineCPP && pl.Engine != stageEngineNexus {
			return nil, errors.New(where + ".engine must be auto, cpp or nexus")
		}
		pl.FallbackHeadNode = strings.TrimSpace(p.FallbackHeadNode)
		if pl.FallbackHeadNode != "" && (!nameRe.MatchString(pl.FallbackHeadNode) || pl.FallbackHeadNode == pl.HeadNode) {
			return nil, errors.New(where + ".fallback_head_node must be another registered node name")
		}
		if pl.TTL < planMinTTL || pl.TTL > planMaxTTL {
			return nil, fmt.Errorf("%s.ttl_s must be %d-%d", where, planMinTTL, planMaxTTL)
		}
		if len(p.Stages) > planMaxStages || len(p.CheckStages) > planMaxStages {
			return nil, fmt.Errorf("%s.stages must list %d-%d stages", where, planMinStages, planMaxStages)
		}
		pl.Stages, pl.CheckStages = planStages(p.Stages), planStages(p.CheckStages)
		// Validate with the plan rules (a stand-in window and id; sign() re-validates every real plan).
		probe := &ExecutionPlan{Model: pl.Model, Stages: pl.Stages, GatewayID: "check", IssuedAt: 1, ExpiresAt: 1 + pl.TTL}
		if err := probe.validate(); err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		if len(pl.CheckStages) > 0 {
			probe.Stages = pl.CheckStages
			if err := probe.validate(); err != nil {
				return nil, fmt.Errorf("%s.check_stages: %v", where, err)
			}
			if err := validCheckStages(pl.Stages, pl.CheckStages); err != nil {
				return nil, fmt.Errorf("%s: %v", where, err)
			}
		}
		if _, dup := out[pl.Model.Name]; dup {
			return nil, fmt.Errorf("%s: model %s is listed twice", where, pl.Model.Name)
		}
		out[pl.Model.Name] = pl
	}
	return out, nil
}

// pipelineFor returns the pipeline of model, or nil when the model is not split.
func (g *Gateway) pipelineFor(model string) *shardedPipeline {
	if g.pipelines == nil {
		return nil
	}
	return g.pipelines[model]
}

// isHead reports whether n is one of pl's configured head nodes (head_node or fallback_head_node).
func (pl *shardedPipeline) isHead(n *Node) bool {
	return n.Cluster == "distributed" && (n.Name == pl.HeadNode || (pl.FallbackHeadNode != "" && n.Name == pl.FallbackHeadNode))
}

// nodeStageEngines returns the stage engines n runs: its validated `stage_engines` claim, or ["cpp"] for a node
// that advertised none (every head before ADR-038 E5 is a C++ head).
func nodeStageEngines(n *Node) []string {
	if len(n.StageEngines) == 0 {
		return []string{stageEngineCPP}
	}
	return n.StageEngines
}

// nodeRunsEngine reports whether n advertises engine.
func nodeRunsEngine(n *Node, engine string) bool {
	for _, e := range nodeStageEngines(n) {
		if e == engine {
			return true
		}
	}
	return false
}

// parseStageEngines validates a registration's `stage_engines` value: a list of 1-2 distinct names from the closed
// allow-list. SECURITY: strict types and allow-list (CWE-20); the result is sorted so logs and status are stable.
func parseStageEngines(v any) ([]string, bool) {
	l, ok := v.([]any)
	if !ok || len(l) == 0 || len(l) > 2 {
		return nil, false
	}
	seen := map[string]bool{}
	out := []string{}
	for _, x := range l {
		s, ok := x.(string)
		if !ok || (s != stageEngineCPP && s != stageEngineNexus) || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out, true
}

// headEngine is the engine head node n runs for pl: the pipeline's fixed engine; with auto, NEXUS when the parity
// list confirms the model and n offers NEXUS, else C++ when n offers it, else NEXUS (a NEXUS-only head the operator
// named). Used for ordering, the audit log and the status document.
func (g *Gateway) headEngine(pl *shardedPipeline, n *Node) string {
	if pl.Engine != pipelineEngineAuto {
		return pl.Engine
	}
	if nodeRunsEngine(n, stageEngineNexus) && (g.nexusPreferred(pl) || !nodeRunsEngine(n, stageEngineCPP)) {
		return stageEngineNexus
	}
	return stageEngineCPP
}

// nexusPreferred reports whether auto may put a NEXUS head first for pl: the gateway's own parity pass list must
// have the pipeline's model name and digest (any engine version, unexpired). SECURITY: the decision rests on the
// operator-reviewed list, never on a node's claim (NIST AC-6, CWE-807).
func (g *Gateway) nexusPreferred(pl *shardedPipeline) bool {
	return g.parity.matchAnyVersion(pl.Model.Name, pl.Model.Digest, time.Now().UTC())
}

// pipelineHeads keeps only the nodes that are model's pipeline heads (all of ns when the model is not split), in
// the order to try them: with engine cpp or nexus only heads that run it; with auto a NEXUS head first when the
// parity list confirms the model, then the others (the gateway tries the next head when one fails before answering).
//
// SECURITY: a split model's requests, and so its signed plans, only ever go to its configured head nodes (NIST AC-3).
func (g *Gateway) pipelineHeads(model string, ns []*Node) []*Node {
	pl := g.pipelineFor(model)
	if pl == nil {
		return ns
	}
	out := []*Node{}
	for _, n := range ns {
		if !pl.isHead(n) {
			continue
		}
		if pl.Engine != pipelineEngineAuto && !nodeRunsEngine(n, pl.Engine) {
			continue // SECURITY: a fixed engine never falls back to the other one (fail closed)
		}
		out = append(out, n)
	}
	// Stable order: with auto, heads running the preferred engine (NEXUS when the parity list confirms the model,
	// else C++) first; then the configured head before the fallback head.
	want := stageEngineCPP
	if pl.Engine == pipelineEngineAuto && g.nexusPreferred(pl) {
		want = stageEngineNexus
	}
	rank := func(n *Node) int {
		r := 0
		if pl.Engine == pipelineEngineAuto && !nodeRunsEngine(n, want) {
			r += 2
		}
		if n.Name != pl.HeadNode {
			r++
		}
		return r
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

// planForRequest signs a fresh plan for one attempt of job j on node n, or returns "" when no plan is needed
// (the model is not split). It refuses (error) a split model on a node that is not its head, or when signing fails.
func (g *Gateway) planForRequest(n *Node, body Map, j *job) (string, error) {
	model, _ := body["model"].(string)
	pl := g.pipelineFor(model)
	if pl == nil {
		return "", nil
	}
	if g.plans == nil {
		return "", errors.New("plan signing is off")
	}
	if !pl.isHead(n) {
		return "", errors.New("this node is not the head of the model's pipeline")
	}
	req := &planRequest{Model: pl.Model}
	ttl := pl.TTL
	req.TTLSeconds = &ttl
	stages := pl.Stages
	if j != nil && len(j.planStages) > 0 {
		stages = j.planStages // a redundant sample runs on the operator's check stages (shard_checks.go)
	}
	for _, s := range stages {
		req.Stages = append(req.Stages, struct {
			PeerID      string `json:"peer_id"`
			DeviceIndex uint32 `json:"device_index"`
			LayerBegin  uint32 `json:"layer_begin"`
			LayerEnd    uint32 `json:"layer_end"`
		}{s.PeerID, s.DeviceIndex, s.LayerBegin, s.LayerEnd})
	}
	p, err := g.plans.sign(req)
	if err != nil {
		return "", errors.New("the plan could not be signed")
	}
	peers := make([]string, len(p.Stages))
	for i, s := range p.Stages {
		peers[i] = s.PeerID
	}
	jobID := ""
	if j != nil {
		jobID = j.ID
	}
	// SECURITY: audit record of the authorization issued for this request (NIST AU-2, AU-12); all values are
	// allow-listed or gateway-generated (CWE-117), no key material.
	g.log.Info("plan signed for request", "job_id", jobID, "node", n.Name, "plan_id", strconv.FormatUint(p.PlanID, 10),
		"session_id", strconv.FormatUint(p.SessionID, 10), "model", p.Model.Name, "model_digest", p.Model.Digest,
		"peers", strings.Join(peers, ","), "expires_at_s", p.ExpiresAt, "stage_engine", g.headEngine(pl, n))
	return base64.StdEncoding.EncodeToString(p.encode()), nil
}

// validPipelinesConfig checks the pipeline settings (called from Config.Validate).
func validPipelinesConfig(c *Config) error {
	if c.ShardedPipelinesFile == "" {
		return nil
	}
	if c.PlanKeyFile == "" {
		return errors.New("GATEWAY_SHARDED_PIPELINES_FILE needs GATEWAY_PLAN_KEY_FILE (the gateway signs each split session's plan)")
	}
	return nil
}
