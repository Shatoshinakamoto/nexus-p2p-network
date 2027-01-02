package anomaly

import (
	"errors"
	"testing"
	"time"
)

func TestEvaluateDetectsHolidayCredentialPivotAndCleanBaseline(t *testing.T) {
	// Normal weekday business-hours access with known ASN and MPA receipt.
	weekday := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC).Unix()
	clean, err := Evaluate(AuditRequest{
		KnownASNs:       []string{"AS64500"},
		HolidayDatesUTC: []string{"2026-12-25"},
		Events: []AccessEvent{
			{TimestampUnix: weekday, ActorID: "eng-1", AssetClass: "code", ASN: "AS64500", BytesOut: 1024, MPAReceiptID: "mpa-1"},
		},
	})
	if err != nil || clean.RiskScore != 0 || clean.QuarantineRecommended {
		t.Fatalf("expected clean report, got err=%v report=%+v", err, clean)
	}

	// Dec 25 holiday credential pivot + bulk code export without MPA receipt.
	holiday := time.Date(2026, 12, 25, 3, 15, 0, 0, time.UTC).Unix()
	alert, err := Evaluate(AuditRequest{
		KnownASNs:       []string{"AS64500"},
		HolidayDatesUTC: []string{"2026-12-25"},
		BulkExportBytes: 40 << 20,
		Events: []AccessEvent{
			{TimestampUnix: holiday, ActorID: "eng-compromised", AssetClass: "code", ASN: "AS19999", BytesOut: 50 << 20, IsAdminOp: true},
		},
	})
	if err != nil || !alert.QuarantineRecommended || alert.RiskScore < 90 || alert.SignalCount < 4 {
		t.Fatalf("expected high-risk quarantine alert, got err=%v report=%+v", err, alert)
	}

	// Cap check (CWE-400).
	tooMany := make([]AccessEvent, MaxEvents+1)
	if _, err := Evaluate(AuditRequest{Events: tooMany}); !errors.Is(err, ErrTooManyEvents) {
		t.Fatalf("expected ErrTooManyEvents, got %v", err)
	}
}
