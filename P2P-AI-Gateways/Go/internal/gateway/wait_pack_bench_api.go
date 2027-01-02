// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gateway/wait_pack_bench_api.go
// Purpose: Live authenticated HTTP routes wiring the U40/U41/U42 packages:
//   - GET    /v1/agent/waits           (list tenant-owned parallel wait timers)
//   - POST   /v1/agent/waits           (register bounded wait timer, 1..=900 s)
//   - DELETE /v1/agent/waits/{id}      (cancel tenant-owned wait timer; 404 cross-tenant)
//   - POST   /v1/agent/waits/event     (wake timers subscribed to event_id)
//   - POST   /v1/agent/waits/ready     (filter tasks whose blocker waits resolved)
//   - GET    /v1/agent/waits/mcp-tools (list 8 native WaitBoard & WaitDAG v2 MCP tool schemas)
//   - POST   /v1/agent/waits/mcp-call  (dispatch tenant-isolated nexus_wait_* MCP call)
//   - GET    /v1/packs                 (10 declarative opt-in domain starter packs)
//   - POST   /v1/packs/validate-custom (validate user-supplied dynamic pack JSON)
//   - POST   /v1/spec2proj/validate    (SPEC2PROJ DAG + safe path + ownership check)
//   - POST   /v1/bench/badges          (strictly separated task/meta-metric badges)
//   - POST   /v1/bench/distill-gate    (calibrated rubric gate for distillation/SFT)
// Security:
//   - CWE-306 / CWE-862: g.auth(ip, r, false) enforced before every route.
//   - CWE-639 / CWE-203: tenant key derived solely from authenticated k.ID;
//     cross-tenant lookups/cancels fail uniformly with 404.
//   - CWE-20 / CWE-400: MaxBytesReader (64 KiB), DisallowUnknownFields, trailing
//     token refusal, wait/task bounds enforced inside package logic.
//   - CCR-2 / CCR-5: lazy WaitBoard allocation via sync.Once; zero idle goroutines.
// =============================================================================

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/benchmeta"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/domainpacks"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/waitboard"
)

const waitPackMaxBodyBytes = 64 << 10

func (g *Gateway) getWaitBoard() *waitboard.Board {
	g.waitBoardOnce.Do(func() {
		g.waitBoard = waitboard.New(waitboard.Options{})
	})
	return g.waitBoard
}

type waitRegisterReq struct {
	Label        string   `json:"label"`
	DurationSecs int64    `json:"duration_secs"`
	WakeOn       []string `json:"wake_on"`
}

type waitEventReq struct {
	EventID string `json:"event_id"`
}

type waitReadyReq struct {
	Tasks []waitboard.Task `json:"tasks"`
}

type specValidateReq struct {
	Tasks []domainpacks.SpecTask `json:"tasks"`
}

type benchBadgesReq struct {
	AliasCheck  string                      `json:"alias_check"`
	Summary     benchmeta.ScoreSummary      `json:"summary"`
	Calibration *benchmeta.CalibrationInput `json:"calibration"`
}

type waitMCPCallReq struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
}

type customPackValidateReq struct {
	JSON string `json:"json"`
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) *apiErr {
	r.Body = http.MaxBytesReader(w, r.Body, waitPackMaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return newErr(400, "invalid JSON request body", "bad_request")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return newErr(400, "unexpected trailing JSON data", "bad_request")
	}
	return nil
}

func mapWaitErr(err error) *apiErr {
	switch {
	case errors.Is(err, waitboard.ErrNotFound):
		return newErr(404, "wait timer not found", "not_found")
	case errors.Is(err, waitboard.ErrLimitExceeded):
		return newErr(429, err.Error(), "wait_limit_exceeded")
	default:
		return newErr(400, err.Error(), "bad_request")
	}
}

func (g *Gateway) waitPackBenchRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	isWaitItem := strings.HasPrefix(p, "/v1/agent/waits/") &&
		!strings.HasPrefix(p, "/v1/agent/waits/dag/") &&
		p != "/v1/agent/waits/event" &&
		p != "/v1/agent/waits/ready" &&
		p != "/v1/agent/waits/mcp-tools" &&
		p != "/v1/agent/waits/mcp-call"
	switch {
	case p == "/v1/agent/waits",
		p == "/v1/agent/waits/event",
		p == "/v1/agent/waits/ready",
		p == "/v1/agent/waits/mcp-tools",
		p == "/v1/agent/waits/mcp-call",
		isWaitItem,
		p == "/v1/packs",
		p == "/v1/packs/validate-custom",
		p == "/v1/spec2proj/validate",
		p == "/v1/bench/badges",
		p == "/v1/bench/distill-gate":
	default:
		return false, nil
	}

	// SECURITY: authenticate before dispatching or revealing tenant state (CWE-306, CWE-639).
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	tenant := k.ID

	switch {
	case p == "/v1/agent/waits" && r.Method == http.MethodGet:
		waits := g.getWaitBoard().List(tenant)
		return true, ok(w, Map{"ok": true, "count": len(waits), "waits": waits})

	case p == "/v1/agent/waits" && r.Method == http.MethodPost:
		var req waitRegisterReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		if req.DurationSecs < 1 || req.DurationSecs > int64(waitboard.MaxDuration/time.Second) {
			return true, newErr(400, "duration_secs must be between 1 and 900", "bad_request")
		}
		snap, _, err := g.getWaitBoard().Register(waitboard.Request{
			Tenant:   tenant,
			Label:    req.Label,
			Duration: time.Duration(req.DurationSecs) * time.Second,
			WakeOn:   req.WakeOn,
		})
		if err != nil {
			return true, mapWaitErr(err)
		}
		send(w, 201, Map{"ok": true, "wait": snap}, nil)
		return true, nil

	case p == "/v1/agent/waits":
		return true, newErr(405, "method not allowed", "method_not_allowed")

	case isWaitItem && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(p, "/v1/agent/waits/")
		if id == "" || strings.Contains(id, "/") {
			return true, newErr(404, "wait timer not found", "not_found")
		}
		snap, err := g.getWaitBoard().Cancel(tenant, id)
		if err != nil {
			return true, mapWaitErr(err)
		}
		return true, ok(w, Map{"ok": true, "wait": snap})

	case isWaitItem:
		return true, newErr(405, "method not allowed", "method_not_allowed")

	case p == "/v1/agent/waits/event":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req waitEventReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		woken, err := g.getWaitBoard().ResolveEvent(tenant, req.EventID)
		if err != nil {
			return true, mapWaitErr(err)
		}
		return true, ok(w, Map{"ok": true, "woken_count": len(woken), "woken": woken})

	case p == "/v1/agent/waits/ready":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req waitReadyReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		if len(req.Tasks) > domainpacks.MaxSpecTasks {
			return true, newErr(400, "too many tasks", "bad_request")
		}
		ready := g.getWaitBoard().ReadyTasks(tenant, req.Tasks)
		ids := make([]string, 0, len(ready))
		for _, t := range ready {
			ids = append(ids, t.ID)
		}
		return true, ok(w, Map{"ok": true, "ready_ids": ids})

	case p == "/v1/agent/waits/mcp-tools":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		tools := waitboard.MCPTools()
		return true, ok(w, Map{"ok": true, "count": len(tools), "tools": tools})

	case p == "/v1/agent/waits/mcp-call":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req waitMCPCallReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		res, err := g.getWaitBoard().DispatchMCPTool(tenant, req.Tool, req.Arguments)
		if err != nil {
			return true, mapWaitErr(err)
		}
		return true, ok(w, Map(res))

	case p == "/v1/packs/validate-custom":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req customPackValidateReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		manifest, err := domainpacks.ValidateCustomPackJSON([]byte(req.JSON))
		if err != nil {
			return true, newErr(422, err.Error(), "invalid_custom_pack")
		}
		return true, ok(w, Map{
			"ok":     true,
			"schema": manifest.Schema,
			"count":  len(manifest.Packs),
			"packs":  manifest.Packs,
		})

	case p == "/v1/bench/distill-gate":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req benchmeta.DistillGateRequest
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		dec, err := benchmeta.EvaluateDistillSample(req)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{"ok": true, "rubric_id": req.RubricID, "decision": dec})

	case p == "/v1/packs":
		if r.Method != http.MethodGet {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		cat := domainpacks.Catalog()
		return true, ok(w, Map{
			"ok":                      true,
			"silent_download_allowed": false,
			"count":                   len(cat),
			"packs":                   cat,
		})

	case p == "/v1/spec2proj/validate":
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req specValidateReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		order, err := domainpacks.ValidateSpecDag(req.Tasks)
		if err != nil {
			return true, newErr(422, err.Error(), "invalid_spec_dag")
		}
		return true, ok(w, Map{"ok": true, "task_count": len(req.Tasks), "order": order})

	default: // /v1/bench/badges
		if r.Method != http.MethodPost {
			return true, newErr(405, "method not allowed", "method_not_allowed")
		}
		var req benchBadgesReq
		if e := decodeStrictJSON(w, r, &req); e != nil {
			return true, e
		}
		summary := req.Summary
		var judgeWeight int64
		if req.Calibration != nil {
			wgt, err := benchmeta.ComputeJudgeWeight(*req.Calibration)
			if err != nil {
				return true, newErr(400, err.Error(), "bad_request")
			}
			judgeWeight = wgt
			summary.JudgeWeightMicro = wgt
		}
		badges, err := benchmeta.BuildDisplayBadges(summary)
		if err != nil {
			return true, newErr(400, err.Error(), "bad_request")
		}
		return true, ok(w, Map{
			"ok":                 true,
			"alias_warning":      benchmeta.AliasWarning(req.AliasCheck),
			"judge_weight_micro": judgeWeight,
			"badges":             badges,
		})
	}
}
