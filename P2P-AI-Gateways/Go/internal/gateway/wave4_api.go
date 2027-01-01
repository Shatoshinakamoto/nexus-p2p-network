// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/wave4_api.go
// Purpose: Wave N4 authenticated HTTP routes:
//   - POST /v1/agent/waits/dag/plan       (WAIT-06..10, NXH-CON-03)
//   - POST /v1/agent/waits/dag/step       (WAIT-06..10, NXH-CON-03)
//   - POST /v1/agent/waits/dag/wake       (WAIT-06..10, NXH-CON-03)
//   - POST /v1/agent/waits/dag/import     (nexus.wait_state.v1 snapshot import)
//   - GET  /v1/agent/waits/dag/export     (nexus.wait_state.v1 snapshot export)
//   - POST /v1/telemetry/physics          (M/G/1 rho/cs2, 429 Retry-After, 4-bucket KV, FLM-05)
//   - POST /v1/governance/repro-capsule   (NXH-PROD-05 redacted .nxcapsule + SHA-256)
//   - POST /v1/governance/canary-probe    (NXH-PROD-06 <= 2-probe demotion + SHA-256 receipt)
//   - POST /v1/governance/openlife-eval   (NXH-CON-06 default-off, wake floor, CAPTCHA pause)
//   - POST /v1/governance/residency-hhi   (NXH-ENT-07 residency pinning + HHI > 0.25 alert)
//
// Security:
//   - CWE-306 / CWE-862: g.auth(ip, r, false) enforced before every route.
//   - CWE-639 / CWE-203: tenant key derived strictly from authenticated k.ID;
//     missing and cross-tenant WaitDAG sessions return uniform 404.
//   - CWE-20 / CWE-400: MaxBytesReader, DisallowUnknownFields, trailing token
//     refusal, and bounded timers/capsules/governors.
//   - CCR-5: lazy CanaryRegistry allocation via sync.Once; zero idle goroutines.
// =============================================================================

package gateway

import (
	"errors"
	"io"
	"net/http"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/physicstelem"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/waitboard"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/wave4gov"
)

func (g *Gateway) getWave4Canary() *wave4gov.CanaryRegistry {
	g.wave4CanaryOnce.Do(func() {
		g.wave4Canary = wave4gov.NewCanaryRegistry()
	})
	return g.wave4Canary
}

func mapWaitDAGErr(err error) *apiErr {
	switch {
	case errors.Is(err, waitboard.ErrNotFound):
		return newErr(404, "wait dag session not found", "not_found")
	case errors.Is(err, waitboard.ErrDAGLimitExceeded),
		errors.Is(err, waitboard.ErrParallelTimerLimitExceeded32),
		errors.Is(err, waitboard.ErrSubtaskLimitExceeded128):
		return newErr(429, err.Error(), "wait_dag_limit_exceeded")
	default:
		return newErr(400, err.Error(), "bad_request")
	}
}

func mapWave4GovErr(err error) *apiErr {
	if errors.Is(err, wave4gov.ErrLimitExceeded) {
		return newErr(429, err.Error(), "governance_limit_exceeded")
	}
	return newErr(400, err.Error(), "bad_request")
}

func (g *Gateway) wave4Route(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	switch p {
	case "/v1/agent/waits/dag/plan",
		"/v1/agent/waits/dag/step",
		"/v1/agent/waits/dag/wake",
		"/v1/agent/waits/dag/import",
		"/v1/agent/waits/dag/export",
		"/v1/telemetry/physics",
		"/v1/governance/repro-capsule",
		"/v1/governance/canary-probe",
		"/v1/governance/openlife-eval",
		"/v1/governance/residency-hhi":
	default:
		return false, nil
	}

	// SECURITY: authenticate before dispatching or revealing tenant state (CWE-306, CWE-639).
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	wantMethod := http.MethodPost
	if p == "/v1/agent/waits/dag/export" {
		wantMethod = http.MethodGet
	}
	if r.Method != wantMethod {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	tenant := k.ID

	switch p {
	case "/v1/agent/waits/dag/plan":
		var req waitboard.WaitDAGPlanRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := g.getWaitBoard().PlanWaitDAG(tenant, req)
		if err != nil {
			return true, mapWaitDAGErr(err)
		}
		return true, ok(w, Map{
			"ok":                    true,
			"session_id":            res.SessionID,
			"schema":                res.Schema,
			"snapshot":              res.Snapshot,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		})

	case "/v1/agent/waits/dag/step":
		var req waitboard.WaitDAGStepRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := g.getWaitBoard().StepWaitDAG(tenant, req)
		if err != nil {
			return true, mapWaitDAGErr(err)
		}
		return true, ok(w, Map{
			"ok":                    true,
			"session_id":            res.SessionID,
			"expired_timer_ids":     res.ExpiredTimerIDs,
			"completed_subtask_id":  res.CompletedSubtaskID,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		})

	case "/v1/agent/waits/dag/wake":
		var req waitboard.WaitDAGWakeRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := g.getWaitBoard().WakeWaitDAG(tenant, req)
		if err != nil {
			return true, mapWaitDAGErr(err)
		}
		return true, ok(w, Map{
			"ok":                    true,
			"session_id":            res.SessionID,
			"wake":                  res.Wake,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		})

	case "/v1/agent/waits/dag/import":
		// SECURITY: cap raw payload before reading into memory (CWE-400).
		r.Body = http.MaxBytesReader(w, r.Body, waitboard.MaxDAGEnvelopeBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return true, newErr(413, "request too large", "too_large")
			}
			return true, newErr(400, "invalid wait dag payload", "bad_request")
		}
		res, err := g.getWaitBoard().ImportWaitDAG(tenant, raw)
		if err != nil {
			return true, mapWaitDAGErr(err)
		}
		return true, ok(w, Map{
			"ok":                    true,
			"session_id":            res.SessionID,
			"schema":                res.Schema,
			"snapshot":              res.Snapshot,
			"schedule":              res.Schedule,
			"interrupts_foreground": res.InterruptsForeground,
		})

	case "/v1/agent/waits/dag/export":
		// SECURITY: allow only a single session_id parameter; cross-tenant and
		// missing valid sessions return uniform 404 (CWE-20, CWE-203, CWE-639).
		q := r.URL.Query()
		if len(q) != 1 || len(q["session_id"]) != 1 || q.Get("session_id") == "" {
			return true, newErr(400, "session_id query parameter is required", "bad_request")
		}
		snap, err := g.getWaitBoard().ExportWaitDAG(tenant, q.Get("session_id"))
		if err != nil {
			return true, mapWaitDAGErr(err)
		}
		encoded, err := waitboard.MarshalWaitDAGSnapshot(snap)
		if err != nil {
			return true, mapWaitDAGErr(err)
		}
		send(w, 200, encoded, map[string]string{"Cache-Control": "no-store"})
		return true, nil

	case "/v1/telemetry/physics":
		r.Body = http.MaxBytesReader(w, r.Body, physicstelem.MaxTelemetryBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return true, newErr(400, "invalid or oversized telemetry payload", "bad_request")
		}
		in, err := physicstelem.UnmarshalTelemetryInput(raw)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		eval, err := physicstelem.Evaluate(in)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		status := physicstelem.WriteLoadShedHeaders(w.Header(), eval)
		send(w, status, Map{"ok": !eval.LoadShed429, "evaluation": eval}, nil)
		return true, nil

	case "/v1/governance/repro-capsule":
		var req wave4gov.ReproCapsuleRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		capOut, err := wave4gov.BuildRedactedReproCapsule(req)
		if err != nil {
			return true, mapWave4GovErr(err)
		}
		return true, ok(w, Map{"ok": true, "capsule": capOut})

	case "/v1/governance/canary-probe":
		var req wave4gov.CanaryProbeRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		dec, err := g.getWave4Canary().RecordProbe(tenant, req)
		if err != nil {
			return true, mapWave4GovErr(err)
		}
		return true, ok(w, Map{"ok": true, "decision": dec})

	case "/v1/governance/openlife-eval":
		var req wave4gov.OpenLifeSafetyRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := wave4gov.EvaluateOpenLifeSafety(req)
		if err != nil {
			return true, mapWave4GovErr(err)
		}
		return true, ok(w, Map{"ok": true, "evaluation": res})

	default: // /v1/governance/residency-hhi
		var req wave4gov.ResidencyHHIRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := wave4gov.EvaluateResidencyAndHHI(req)
		if err != nil {
			return true, mapWave4GovErr(err)
		}
		return true, ok(w, Map{"ok": true, "evaluation": res})
	}
}
