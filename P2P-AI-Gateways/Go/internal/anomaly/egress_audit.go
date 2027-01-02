// =============================================================================
// File: P2P-AI-Gateways/Go/internal/anomaly/egress_audit.go
// Purpose: Off-hours / holiday credential-pivot, admin burst, and bulk egress
//          anomaly evaluator for model weights, inference/serving code, and
//          isolated test environments (Google Dec 24-25 2026 Form 8-K pattern,
//          RAND SL3-SL4).
// Security:
//   - CWE-778 / NIST SI-4: deterministic risk scoring without logging raw
//     secrets or credentials.
//   - CWE-400: caps inspected event slice at MaxEvents (1024).
// =============================================================================

package anomaly

import (
	"errors"
	"strings"
	"time"
)

const (
	// MaxEvents caps events evaluated in one request (CWE-400).
	MaxEvents = 1024
	// DefaultBulkExportBytes is 50 MiB when caller leaves budget zero.
	DefaultBulkExportBytes int64 = 50 << 20
	// DefaultAdminBurstThreshold flags >= 10 admin ops per evaluation window.
	DefaultAdminBurstThreshold = 10
)

// ErrTooManyEvents is returned when len(Events) exceeds MaxEvents.
var ErrTooManyEvents = errors.New("anomaly: event batch exceeds maximum")

// AccessEvent describes one metadata-only access/export event (never secrets).
type AccessEvent struct {
	TimestampUnix int64  `json:"timestamp_unix"`
	ActorID       string `json:"actor_id"`
	AssetClass    string `json:"asset_class"`
	ASN           string `json:"asn"`
	BytesOut      int64  `json:"bytes_out"`
	IsAdminOp     bool   `json:"is_admin_op"`
	MPAReceiptID  string `json:"mpa_receipt_id"`
}

// AuditRequest supplies the event window and operator baselines.
type AuditRequest struct {
	KnownASNs           []string      `json:"known_asns"`
	HolidayDatesUTC     []string      `json:"holiday_dates_utc"`
	BulkExportBytes     int64         `json:"bulk_export_bytes"`
	AdminBurstThreshold int           `json:"admin_burst_threshold"`
	Events              []AccessEvent `json:"events"`
}

// Signal identifies one triggered anomaly rule.
type Signal struct {
	Code    string `json:"code"`
	Weight  int    `json:"weight"`
	ActorID string `json:"actor_id"`
	Summary string `json:"summary"`
}

// AuditReport summarizes anomaly risk without echoing sensitive payloads.
type AuditReport struct {
	RiskScore             int      `json:"risk_score"`
	QuarantineRecommended bool     `json:"quarantine_recommended"`
	TotalBytesOut         int64    `json:"total_bytes_out"`
	SignalCount           int      `json:"signal_count"`
	Signals               []Signal `json:"signals"`
}

func isSensitiveAsset(cls string) bool {
	switch strings.ToLower(strings.TrimSpace(cls)) {
	case "weights", "code", "adapter", "trust_list":
		return true
	default:
		return false
	}
}

func isOffHoursOrHoliday(ts int64, holidays map[string]struct{}) bool {
	t := time.Unix(ts, 0).UTC()
	if _, ok := holidays[t.Format("2006-01-02")]; ok {
		return true
	}
	wd := t.Weekday()
	if wd == time.Saturday || wd == time.Sunday {
		return true
	}
	h := t.Hour()
	return h < 6 || h >= 22
}

// Evaluate computes deterministic credential-pivot and DLP anomaly signals.
func Evaluate(req AuditRequest) (AuditReport, error) {
	if len(req.Events) > MaxEvents {
		return AuditReport{}, ErrTooManyEvents
	}
	bulkCap := req.BulkExportBytes
	if bulkCap <= 0 {
		bulkCap = DefaultBulkExportBytes
	}
	adminCap := req.AdminBurstThreshold
	if adminCap <= 0 {
		adminCap = DefaultAdminBurstThreshold
	}
	knownASNs := make(map[string]struct{}, len(req.KnownASNs))
	for _, a := range req.KnownASNs {
		if t := strings.ToUpper(strings.TrimSpace(a)); t != "" {
			knownASNs[t] = struct{}{}
		}
	}
	holidays := make(map[string]struct{}, len(req.HolidayDatesUTC))
	for _, d := range req.HolidayDatesUTC {
		if t := strings.TrimSpace(d); len(t) == 10 {
			holidays[t] = struct{}{}
		}
	}

	report := AuditReport{Signals: make([]Signal, 0)}
	adminCounts := make(map[string]int)
	actorExport := make(map[string]int64)
	sawPivot := make(map[string]struct{})
	sawOffHours := make(map[string]struct{})
	sawNoMPA := make(map[string]struct{})

	for _, ev := range req.Events {
		if ev.BytesOut > 0 {
			report.TotalBytesOut += ev.BytesOut
			actorExport[ev.ActorID] += ev.BytesOut
		}
		if ev.IsAdminOp {
			adminCounts[ev.ActorID]++
		}
		asn := strings.ToUpper(strings.TrimSpace(ev.ASN))
		unknownASN := len(knownASNs) > 0 && asn != ""
		if unknownASN {
			if _, ok := knownASNs[asn]; ok {
				unknownASN = false
			}
		}
		if unknownASN && (ev.IsAdminOp || isSensitiveAsset(ev.AssetClass)) {
			if _, seen := sawPivot[ev.ActorID]; !seen {
				sawPivot[ev.ActorID] = struct{}{}
				report.Signals = append(report.Signals, Signal{
					Code:    "CREDENTIAL_ASN_PIVOT",
					Weight:  40,
					ActorID: ev.ActorID,
					Summary: "sensitive or admin access from unrecognized ASN",
				})
			}
		}
		if isSensitiveAsset(ev.AssetClass) && ev.BytesOut >= bulkCap/4 && strings.TrimSpace(ev.MPAReceiptID) == "" {
			if _, seen := sawNoMPA[ev.ActorID]; !seen {
				sawNoMPA[ev.ActorID] = struct{}{}
				report.Signals = append(report.Signals, Signal{
					Code:    "SENSITIVE_EXPORT_NO_MPA",
					Weight:  35,
					ActorID: ev.ActorID,
					Summary: "sensitive code/weights export lacked MPA approval receipt",
				})
			}
		}
		if ev.TimestampUnix > 0 && isOffHoursOrHoliday(ev.TimestampUnix, holidays) && (ev.BytesOut >= bulkCap/4 || ev.IsAdminOp) {
			if _, seen := sawOffHours[ev.ActorID]; !seen {
				sawOffHours[ev.ActorID] = struct{}{}
				report.Signals = append(report.Signals, Signal{
					Code:    "OFF_HOURS_OR_HOLIDAY_ACTIVITY",
					Weight:  25,
					ActorID: ev.ActorID,
					Summary: "bulk export or admin operation during off-hours or holiday UTC window",
				})
			}
		}
	}

	for actor, total := range actorExport {
		if total >= bulkCap {
			report.Signals = append(report.Signals, Signal{
				Code:    "EGRESS_DLP_SPIKE",
				Weight:  30,
				ActorID: actor,
				Summary: "actor aggregate egress exceeded bulk export threshold",
			})
		}
	}
	for actor, cnt := range adminCounts {
		if cnt >= adminCap {
			report.Signals = append(report.Signals, Signal{
				Code:    "ADMIN_TOKEN_BURST",
				Weight:  25,
				ActorID: actor,
				Summary: "actor admin operation count exceeded burst threshold",
			})
		}
	}

	score := 0
	for _, s := range report.Signals {
		score += s.Weight
	}
	if score > 100 {
		score = 100
	}
	report.RiskScore = score
	report.SignalCount = len(report.Signals)
	report.QuarantineRecommended = score >= 60
	return report, nil
}
