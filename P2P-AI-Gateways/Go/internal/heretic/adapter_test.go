package heretic

import "testing"

func TestHereticBoundaries(t *testing.T) {
	d := DefaultDescriptor()
	if d.DefaultEnabled || d.SilentDownloadAllowed || !d.ArmsLengthCLIOnly || !d.RequiresAgplConsent {
		t.Fatalf("unsafe descriptor defaults: %+v", d)
	}
	if err := AuthorizeRun(false, true, true); err == nil {
		t.Fatal("must require AGPL consent")
	}
	if err := AuthorizeRun(true, false, true); err == nil {
		t.Fatal("must require dual-use acknowledgement")
	}
	if err := AuthorizeRun(true, true, false); err == nil {
		t.Fatal("must require sandbox")
	}
	if err := AuthorizeRun(true, true, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
