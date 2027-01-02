//go:build windows

package fleet

// keeper_windows_test.go -- who may use the log file on Windows (keeper_windows.go).
//
// Security coverage: a saved log is closed to other accounts from its creation, whatever its folder allows (CWE-732,
// CWE-276); a file of an older version is closed when it is opened; entries for other accounts, no list at all and
// unknown kinds count as open (CWE-636). Not here: a file that another account owns, which needs a second account
// (docs/features/fleet-membership-log.md, section 7).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// rightsOf returns the access list of path as text, and whether it is closed to other accounts.
// Rights that came from the folder stand in the same list, so they count too.
func rightsOf(t *testing.T, path string) (sddl string, closed bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	_, me, err := ownerOnly()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	return sd.String(), closedToOthers(dacl, me)
}

// allow replaces the access list of path. Precondition: this account owns path.
func allow(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestLogFileIsClosedToOtherAccounts(t *testing.T) {
	s := newStory(t)
	k := newTestKeeper(t, s.g.Hash())
	// A folder like the root of a second drive: signed-in accounts may change what is made in it.
	allow(t, filepath.Dir(k.Path()), "D:P(A;OICI;FA;;;WD)")
	probe := filepath.Join(filepath.Dir(k.Path()), "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if text, closed := rightsOf(t, probe); closed {
		t.Fatalf("test setup: the folder does not hand on its rights: %s", text)
	}

	mustTake(t, k, s.g, s.al)
	if text, closed := rightsOf(t, k.Path()); !closed {
		t.Fatalf("a new log is open to others: %s", text)
	}
	mustTake(t, k, s.at) // replaces the file
	if text, closed := rightsOf(t, k.Path()); !closed {
		t.Fatalf("a replaced log is open to others: %s", text)
	}

	// The file of an older version.
	allow(t, k.Path(), "D:P(A;;FA;;;WD)")
	if l, err := k.Load(time.Now()); err != nil || l.Len() != 3 {
		t.Fatalf("this account's own log was refused: %v", err)
	}
	if text, closed := rightsOf(t, k.Path()); !closed {
		t.Fatalf("an opened log is still open to others: %s", text)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(k.Path()), ".fleet-log-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files are left: %d", len(left))
	}
}

func TestClosedToOthers(t *testing.T) {
	_, me, err := ownerOnly()
	if err != nil {
		t.Fatal(err)
	}
	for sddl, want := range map[string]bool{
		"D:P(A;;FA;;;ME)(A;;FA;;;SY)":       true,
		"D:P(A;;FA;;;ME)(A;;FA;;;BA)":       true,
		"D:P(D;;FA;;;WD)(A;;FA;;;ME)":       true, // a refusal for everybody opens nothing
		"D:P(A;;FA;;;ME)(A;;FR;;;BU)":       false,
		"D:P(A;;FA;;;ME)(A;;0x1301bf;;;AU)": false, // "Modify" for signed-in accounts
	} {
		sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(sddl, "ME", me.String()))
		if err != nil {
			t.Fatalf("%s: %v", sddl, err)
		}
		dacl, _, _ := sd.DACL()
		if got := closedToOthers(dacl, me); got != want {
			t.Errorf("%s: closed=%v, want %v", sddl, got, want)
		}
	}
	if closedToOthers(nil, me) {
		t.Error("no list at all, which lets everybody in, counts as closed")
	}
	// An entry of a kind that this check does not read (here: a callback entry) for this account itself.
	sd, _, err := ownerOnly()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	ace.Header.AceType = 9 // ACCESS_ALLOWED_CALLBACK_ACE_TYPE
	if closedToOthers(dacl, me) {
		t.Error("an entry of an unknown kind counts as closed")
	}
}

func TestLogFileMustBeARegularFile(t *testing.T) {
	k, _ := NewKeeper(t.TempDir(), "")
	if _, err := k.Load(time.Now()); err == nil {
		t.Fatal("a folder was read")
	}
	gone, _ := NewKeeper(filepath.Join(t.TempDir(), "none", "fleet.json"), "")
	if l, err := gone.Load(time.Now()); err != nil || l.Len() != 0 {
		t.Fatalf("a missing file is an empty log: %v", err)
	}
}
