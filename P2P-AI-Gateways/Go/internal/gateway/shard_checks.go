package gateway

// shard_checks.go -- PRC-F-37: checks of split ("sharded") model answers, wired into the serving path.
//
// Purpose: a split model's answer is made by several machines, and one of them can return numbers that are wrong but
// well-formed (a failing GPU, a different file behind the same name, a dishonest peer). Two checks look at the result:
//
//	drift   (PRC-F-37a, GATEWAY_SHARD_DRIFT=on, the default) every answer of a split model, streamed or not, goes
//	        through CheckShardOutputDrift (shard_drift.go): empty, control characters, a word or character loop. It
//	        costs one linear scan. A bad answer is logged and counted, and a public head node gets a strike.
//	sample  (PRC-F-37b, GATEWAY_SHARD_SAMPLE_SHARE > 0) for that share of answers the gateway runs the same request a
//	        second time with a plan that puts the later stages on OTHER machines (`check_stages` of the pipeline) and
//	        compares the two texts. The stages always decode greedily, so two honest pipelines give the same or nearly
//	        the same text; the word overlap must reach GATEWAY_DUPLICATE_MIN_SIMILARITY.
//
// A sample that disagrees shows that ONE of the two pipelines is wrong, not which one. So it strikes nobody: it is
// logged with both peer lists and counted, and the operator looks at the machines. Different GPUs may also pick
// another token at a near tie, which is why the texts are compared by overlap and exact agreement is only counted.
//
// Inputs / trust boundaries: the answers are untrusted text and are only compared (CWE-532: never logged). The check
// stages come from the operator's pipelines file; a client cannot choose them.
//
// Security controls: NIST SI-7, SI-10 (output integrity); CWE-200 (a sampled prompt goes only to peers the operator
// listed for the same model, and requests with files, a workspace, tools or a format are never sampled); CWE-330
// (crypto/rand picks the samples, so a peer cannot foresee them); CWE-400 / CWE-770 (text capped, one sample at a time,
// time limit, skipped when busy); CWE-294 (the sample has its own fresh single-use plan). Checks are not billed.
// Dependencies: Go standard library only.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"sync/atomic"
)

// shardChecks holds the knobs and the counters; nil when no split models are configured.
type shardChecks struct {
	drift         bool
	share         float64 // share of answers sampled; 0 = none
	minSimilarity float64
	slot          chan struct{} // one sample at a time: a head serves one session at a time anyway
	// Counters for /metrics.
	checked, drifted, sampled, identical, mismatched, skipped atomic.Int64
}

// newShardChecks builds the checks from the config.
func newShardChecks(c *Config) *shardChecks {
	return &shardChecks{drift: c.ShardDrift, share: c.ShardSampleShare, minSimilarity: c.DuplicateMinSimilarity, slot: make(chan struct{}, 1)}
}

// shardText collects a streamed answer's text for the checks, at most maxDriftScanBytes (CWE-770).
type shardText struct{ b strings.Builder }

// shardTextFor returns a collector when body asks for a split model whose answers are checked, else nil.
func (g *Gateway) shardTextFor(body Map) *shardText {
	model, _ := body["model"].(string)
	if g.shardChecks == nil || g.pipelineFor(model) == nil {
		return nil
	}
	return &shardText{}
}

// add appends one stream chunk's text. A nil collector ignores it.
func (t *shardText) add(chunk Map) {
	if t == nil {
		return
	}
	s := answerText(chunk)
	if room := maxDriftScanBytes - t.b.Len(); len(s) > room {
		s = s[:room]
	}
	t.b.WriteString(s)
}

// text is what was collected.
func (t *shardText) text() string {
	if t == nil {
		return ""
	}
	return t.b.String()
}

// afterShardAnswer checks the finished answer of split-model request body from head node n. The answer has already
// gone to the client; this never changes it. An answer that itself comes from a check is not checked again.
func (g *Gateway) afterShardAnswer(ctx context.Context, n *Node, body Map, answer string) {
	sc := g.shardChecks
	model, _ := body["model"].(string)
	pl := g.pipelineFor(model)
	if sc == nil || pl == nil || ctx.Value(noChecksKey{}) != nil {
		return
	}
	if len(answer) > maxDriftScanBytes {
		answer = answer[:maxDriftScanBytes]
	}
	// num_predict 0 or tools may legitimately give an empty answer; only a plain chat is judged.
	if sc.drift && shardJudgeable(body) {
		sc.checked.Add(1)
		if res := CheckShardOutputDrift("", answer, ShardDriftConfig{}); !res.OK {
			sc.drifted.Add(1)
			// NIST AU-2: a fixed reason code and allow-listed names; no prompt or answer text (CWE-117, CWE-532).
			log.Printf("gateway: split model %s answered with bad output (%s), head node %s, peers %s", model, res.Reason, n.Name, peerList(pl.Stages))
			RecordShardDrift(g.Reg, n.Name, res)
		}
	}
	if sc.share > 0 && len(pl.CheckStages) > 0 && shardJudgeable(body) && randFloat() < sc.share {
		select {
		case sc.slot <- struct{}{}:
		default:
			sc.skipped.Add(1) // SECURITY: bounded (CWE-770); a skipped sample is only a sample less
			return
		}
		// The sample must outlive the request that it copies; checkTimeout ends it.
		// #nosec G118 -- a context of its own on purpose, with a time limit
		go func() {
			defer func() { <-sc.slot }()
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), noChecksKey{}, true), checkTimeout)
			defer cancel()
			g.shardSample(ctx, n, pl, body, answer)
		}()
	}
}

// shardJudgeable reports whether a request is a plain chat whose answer can be judged and repeated: no files,
// workspace, tools or response format (CWE-200: their context stays where it was sent).
func shardJudgeable(body Map) bool {
	for _, k := range []string{"files", "workspace_id", "tools", "format"} {
		if _, has := body[k]; has {
			return false
		}
	}
	return true
}

// shardSample repeats body on head n with the pipeline's check stages and compares the answers.
func (g *Gateway) shardSample(ctx context.Context, n *Node, pl *shardedPipeline, body Map, orig string) {
	sc := g.shardChecks
	again := make(Map, len(body))
	for k, v := range body {
		again[k] = v
	}
	again["stream"] = false
	j := checkJob(pl.Model.Name)
	j.planStages = pl.CheckStages
	res, e := g.callNonStream(ctx, []*Node{n}, again, j, nil)
	if e != nil {
		sc.skipped.Add(1) // the head was busy or a check peer is away: no second answer, no verdict
		return
	}
	sc.sampled.Add(1)
	text := answerText(res)
	if len(text) > maxDriftScanBytes {
		text = text[:maxDriftScanBytes]
	}
	if text == orig {
		sc.identical.Add(1)
		return
	}
	if s := similarity(orig, text); s < sc.minSimilarity {
		sc.mismatched.Add(1)
		log.Printf("gateway: split model %s gave two different answers (similarity %.2f): peers %s against %s; one of them is wrong",
			pl.Model.Name, s, peerList(pl.Stages), peerList(pl.CheckStages))
	}
}

// peerList joins the peer ids of stages (allow-listed names from the operator's file).
func peerList(stages []PlanStage) string {
	ids := make([]string, len(stages))
	for i, s := range stages {
		ids[i] = s.PeerID
	}
	return strings.Join(ids, ",")
}

// validCheckStages checks a pipeline's check_stages against its stages: the head stage must be the same (the same
// head program runs both), and the last stage must be on another peer, or the sample would compare a machine with
// itself. Layer tiling and peer ids were already checked with the plan rules.
func validCheckStages(stages, check []PlanStage) error {
	if check[0] != stages[0] {
		return errors.New("check_stages must start with the same head stage as stages")
	}
	if check[len(check)-1].PeerID == stages[len(stages)-1].PeerID {
		return errors.New("check_stages must end on another peer than stages")
	}
	return nil
}

// validShardChecksConfig checks the settings (called from Config.Validate).
func validShardChecksConfig(c *Config) error {
	if !(c.ShardSampleShare >= 0 && c.ShardSampleShare <= 0.5) {
		return errors.New("GATEWAY_SHARD_SAMPLE_SHARE must be 0..0.5")
	}
	if c.ShardSampleShare > 0 && c.ShardedPipelinesFile == "" {
		return errors.New("GATEWAY_SHARD_SAMPLE_SHARE needs GATEWAY_SHARDED_PIPELINES_FILE")
	}
	return nil
}

// writeMetrics prints the counters in the Prometheus text format.
func (sc *shardChecks) writeMetrics(w io.Writer, family func(name, typ, help string)) {
	if sc == nil {
		return
	}
	family("p2p_gateway_shard_checks_total", "counter", "Checks of split models' answers (drift: broken output; sample: the same request on other machines).")
	for _, m := range []struct {
		kind, result string
		v            *atomic.Int64
	}{{"drift", "checked", &sc.checked}, {"drift", "bad", &sc.drifted}, {"sample", "done", &sc.sampled},
		{"sample", "identical", &sc.identical}, {"sample", "mismatch", &sc.mismatched}, {"sample", "skipped", &sc.skipped}} {
		fmt.Fprintf(w, "p2p_gateway_shard_checks_total{kind=%q,result=%q} %d\n", m.kind, m.result, m.v.Load())
	}
}
