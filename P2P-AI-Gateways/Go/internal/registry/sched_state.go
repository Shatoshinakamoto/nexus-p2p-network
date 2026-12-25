// sched_state.go — ADR-051 R-3 leaf: SchedulerConfig and pure KV extra-memory calculation.
//
// Security controls:
//   - CWE-190 / CWE-770: callers bound ctx before calling KVExtraGB; non-positive inputs return 0.
//
// Dependencies: Go standard library only.
package registry

// SchedulerConfig holds the scheduling knobs (GATEWAY_* env).
type SchedulerConfig struct {
	IdleTTLSec    float64 // GATEWAY_MODEL_IDLE_TTL_SEC: unload a model idle this long; 0 = never
	QuarantineSec float64 // GATEWAY_NODE_QUARANTINE_SEC: how long a failing node is skipped
	MaxInflight   int     // GATEWAY_NODE_MAX_INFLIGHT: per-node cap on concurrent requests; 0 = none
	KVRatio       float64 // GATEWAY_KV_CACHE_RATIO: GB per 1,000 extra context tokens per GB of model; 0 = off
	DefaultCtx    int     // GATEWAY_DEFAULT_CONTEXT_TOKENS: context the model estimates already cover
}

// KVExtraGB returns the extra context memory (GB) required for ctx tokens above DefaultCtx.
func (c SchedulerConfig) KVExtraGB(need float64, ctx int) float64 {
	if c.KVRatio <= 0 || need <= 0 || ctx <= c.DefaultCtx {
		return 0
	}
	return c.KVRatio * need * float64(ctx-c.DefaultCtx) / 1000
}
