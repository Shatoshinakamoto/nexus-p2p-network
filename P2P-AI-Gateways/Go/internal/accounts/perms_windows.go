//go:build windows

// File: perms_windows.go — DACL checks and settings for perms.go on Windows (see its header for the
// security notes). Uses golang.org/x/sys/windows for GetSecurityInfo/SetSecurityInfo.
package accounts

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trusted returns the SIDs that may hold access: the current user, SYSTEM and Administrators.
func trusted() ([]*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sys, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	adm, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	return []*windows.SID{tu.User.Sid, sys, adm}, nil
}

// privateACL builds a DACL with full control for the current user and SYSTEM only.
func privateACL(inherit uint32) (*windows.ACL, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sys, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	var ea []windows.EXPLICIT_ACCESS
	for _, sid := range []*windows.SID{tu.User.Sid, sys} {
		ea = append(ea, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid)},
		})
	}
	return windows.ACLFromEntries(ea, nil)
}

// SECURITY: PROTECTED_DACL stops entries inherited from the parent folder from widening access.
const setDACL = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION

// createPrivateTemp creates a new temporary file in dir whose protected owner-only DACL is set by
// CreateFile itself, before the file exists for anyone else.
//
// Why not set the DACL afterwards on the open handle: os.CreateTemp opens files with GENERIC_READ |
// GENERIC_WRITE, which does not include WRITE_DAC, so SetSecurityInfo on that handle fails with
// "Access is denied." (the bug this replaces), and setting it by path afterwards would leave a window
// in which the file carries the folder's inherited access.
//
// SECURITY: CREATE_NEW never opens an existing file (no planted-file or symlink reuse, CWE-59,
// CWE-367); no sharing while it is open; the name has 64 random bits (CWE-377).
func createPrivateTemp(dir string) (*os.File, error) { return createPrivateTempPattern(dir, ".tmp-*") }

// createPrivateTempPattern is createPrivateTemp with a name pattern: the last "*" in pattern is
// replaced by 16 random hex digits (as in os.CreateTemp), so callers that sweep leftovers by name
// keep working.
func createPrivateTempPattern(dir, pattern string) (*os.File, error) {
	prefix, suffix := pattern, ""
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	// SECURITY: the pattern must not name another folder (CWE-22); callers pass constants and base names.
	if strings.ContainsAny(prefix+suffix, `/\`) {
		return nil, errors.New("temporary file pattern contains a path separator")
	}
	acl, err := privateACL(windows.NO_INHERITANCE)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return nil, err
	}
	// SECURITY: protected, so the parent folder's inheritable entries are not added (CWE-732).
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	for i := 0; i < 16; i++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, prefix+hex.EncodeToString(b)+suffix)
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL, 0)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "create", Path: name, Err: err}
		}
		return os.NewFile(uintptr(h), name), nil
	}
	return nil, errors.New("could not create a temporary file")
}

// restrictPath gives an existing file a protected owner-only DACL by name (tests and repairs).
func restrictPath(path string) error {
	acl, err := privateACL(windows.NO_INHERITANCE)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, setDACL, nil, nil, acl, nil)
}

// restrictDir gives a directory a protected owner-only DACL that its new files inherit.
func restrictDir(dir string) error {
	acl, err := privateACL(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, setDACL, nil, nil, acl, nil)
}

// checkSD refuses a security descriptor whose DACL allows access to anyone outside trusted().
// A missing (NULL) DACL means everyone has full access, so it is refused too.
func checkSD(sd *windows.SECURITY_DESCRIPTOR) error {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("no access list (everyone has access)")
	}
	ok, err := trusted()
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		// Deny entries only narrow access; inherit-only entries do not apply to this object (its own new
		// files are restricted and checked themselves).
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		allowed := false
		for _, t := range ok {
			if sid.Equals(t) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("access is allowed to %s", sid.String())
		}
	}
	return nil
}

// fileIsPrivate reads the DACL through the open handle (no path lookup, CWE-367).
func fileIsPrivate(f *os.File, _ os.FileInfo) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return checkSD(sd)
}

// ownFile compares the file's owner with the current user and the Administrators group.
func ownFile(path string, _ os.FileInfo) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && (owner.Equals(tu.User.Sid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// dirIsPrivate reads the directory's DACL by name.
func dirIsPrivate(dir string, _ os.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	return checkSD(sd)
}
