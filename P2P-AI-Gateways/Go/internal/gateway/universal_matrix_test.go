package gateway

import "testing"

func TestUniversalMatrix622200Goals(t *testing.T) {
	rec := RunFullP2PUniversalMatrixVerification()
	if rec.Goals10K != 10200 || rec.Goals100K != 102000 || rec.Goals500K != 510000 || rec.TotalVerified != 622200 || rec.Failures != 0 {
		t.Fatalf("unexpected universal matrix receipt: %+v", rec)
	}
	if len(rec.ReceiptSHA256) != 64 {
		t.Fatalf("invalid SHA-256 receipt: %q", rec.ReceiptSHA256)
	}
}
