//go:build windows

package fleet

// keeper_windows.go -- the Windows half of keeper.go: opening the log file and the cross-process lock.
//
// Who may use the file: the same rules as for the identity key file
// (internal/node/keyfile_windows.go):
//   - Create: CREATE_NEW with a protected security descriptor, this account and SYSTEM only, nothing inherited from the
//     folder. The rights are there from the first moment, so nobody can keep an earlier handle to the file.
//   - Open: the path itself, never the target of a reparse point; the checks and the read use that one handle. The owner
//     must be this account, Administrators or SYSTEM. A file of theirs that other accounts may use (written by an older
//     version) is closed to them; a file that another account owns is refused.
//
// Why it matters: the ops in the log are signed, so another account cannot add a machine. On a drive where every
// account may change files it could put back an older copy, in which a removed machine is still a member.
//
// Security controls: CWE-732 / CWE-276 (owner-only rights at creation), CWE-59 (reparse points are not followed),
// CWE-367 (one handle for the checks and the read), CWE-294 (no old copy from another account), CWE-362 (LockFileEx on a
// lock file beside the log; the lock file is never removed), CWE-400 (bounded wait), NIST AC-3, AC-6.
// Not covered: another account can hold the lock file and so make a writer give up after its wait (no data is lost), and
// a drive without rights (FAT, exFAT) is refused.
// Dependencies: Go standard library, golang.org/x/sys/windows.

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ownerOnly returns the security descriptor D:P(A;;FA;;;<this account>)(A;;FA;;;SY) and this account's SID.
// SECURITY: the SID comes from the process token, never from input (CWE-74); "P" stops inheritance from the folder.
func ownerOnly() (*windows.SECURITY_DESCRIPTOR, *windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, errors.New("cannot read this account's id")
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")(A;;FA;;;SY)")
	if err != nil {
		return nil, nil, errors.New("cannot build the rights of the fleet log file")
	}
	return sd, u.User.Sid, nil
}

// trusted reports whether sid is this account, SYSTEM or Administrators, who can read and change every file anyway.
func trusted(sid, me *windows.SID) bool {
	return sid != nil && (sid.Equals(me) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// closedToOthers reports whether every entry of the list that allows something names a trusted account. No list at all
// (everybody may do everything) and entries of an unknown kind count as open (CWE-636).
func closedToOthers(dacl *windows.ACL, me *windows.SID) bool {
	if dacl == nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			return false
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if !trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart)), me) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

var errNotPlain = errors.New("the fleet log file is not a regular file")

// openOwnerOnly opens path for reading after the checks of the file header.
// Errors: os.ErrNotExist for a missing file; otherwise fixed words, without the path.
//
// While another program replaces the file, Windows can for a moment refuse to open it or show no file, so those answers are
// asked for again (at most about a second). Every try checks everything anew.
func openOwnerOnly(path string) (f *os.File, err error) {
	for try := 0; ; try++ {
		f, err = openOnce(path)
		if err == nil || errors.Is(err, errNotPlain) || try >= 100 || try >= 3 && errors.Is(err, os.ErrNotExist) {
			return f, err
		}
		time.Sleep(time.Duration(min(try+1, 10)) * time.Millisecond)
	}
}

// openOnce is one try of openOwnerOnly. The checks and the read use the one handle that it opens (CWE-367).
func openOnce(path string) (*os.File, error) {
	errOpen := errors.New("cannot open the fleet log file")
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errOpen
	}
	// An owner always has READ_CONTROL and WRITE_DAC. FILE_SHARE_DELETE lets a writer replace the file meanwhile.
	// SECURITY: FILE_FLAG_OPEN_REPARSE_POINT opens a link itself, so it is seen below and not followed (CWE-59).
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return nil, os.ErrNotExist
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, errors.New("this account may not use the fleet log file (does another account own it?)")
	case err != nil:
		return nil, errOpen
	}
	f := os.NewFile(uintptr(h), "fleet log")
	if err := checkOwnerOnly(h); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// checkOwnerOnly checks the open file h and closes it to other accounts when it is this account's own.
func checkOwnerOnly(h windows.Handle) error {
	var fi windows.ByHandleFileInformation
	if t, _ := windows.GetFileType(h); t != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(h, &fi) != nil ||
		fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return errNotPlain
	}
	want, me, err := ownerOnly()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return errors.New("cannot read the rights of the fleet log file")
	}
	// SECURITY: the owner counts even when the rights look fine, because an owner can always change them back.
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner, me) {
		return errors.New("the fleet log file belongs to another account")
	}
	if dacl, _, err := sd.DACL(); err == nil && closedToOthers(dacl, me) {
		return nil
	}
	dacl, _, err := want.DACL()
	if err == nil {
		err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	if err != nil {
		return errors.New("cannot close the fleet log file to other accounts")
	}
	return nil
}

// createOwnerOnly makes a new file with a random name in dir, for this account and SYSTEM only.
//
// SECURITY: the rights are set by the call that creates the file (CWE-732). os.CreateTemp and a change afterwards would
// leave a moment in which another account can open the file for writing and keep that handle. CREATE_NEW never opens a
// file or a link that is there already (CWE-59, CWE-377).
func createOwnerOnly(dir string) (*os.File, error) {
	sd, _, err := ownerOnly()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".fleet-log-"+rand.Text())
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func lockFile(path string, wait time.Duration) (func(), error) {
	return lockFileMode(path, wait, true)
}

// lockFileMode takes an exclusive lock on path (creating it when create is true), waiting at most wait.
func lockFileMode(path string, wait time.Duration, create bool) (func(), error) {
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if !create && os.IsNotExist(err) {
			return nil, err
		}
		return nil, errors.New("cannot open the fleet log lock file")
	}
	h := windows.Handle(f.Fd())
	deadline := time.Now().Add(wait)
	for {
		ol := new(windows.Overlapped)
		err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
		if err == nil {
			return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, new(windows.Overlapped)); _ = f.Close() }, nil
		}
		if (err != windows.ERROR_LOCK_VIOLATION && err != windows.ERROR_IO_PENDING) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, errors.New("the fleet log file is locked by another program")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
