//go:build windows

package gateway

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkBenchSwarmTokenPermissions checks the DACL on the already-open handle.
// Only the current user, SYSTEM and local Administrators may receive effective access.
func checkBenchSwarmTokenPermissions(file *os.File, _ os.FileInfo) error {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(file.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("token file has no owner")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if !owner.Equals(user.User.Sid) && !owner.Equals(admins) {
		return errors.New("token file owner is not trusted")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("token file has a null DACL")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	trusted := []*windows.SID{user.User.Sid, system, admins}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			allowed := false
			for _, candidate := range trusted {
				if sid.Equals(candidate) {
					allowed = true
					break
				}
			}
			if !allowed {
				return errors.New("token file grants access to an untrusted SID")
			}
		case 0x05, 0x09, 0x0b: // object/callback allow ACEs: refuse unsupported effective grants.
			return errors.New("token file contains an unsupported allow ACE")
		}
	}
	return nil
}
