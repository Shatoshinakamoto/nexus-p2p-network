//go:build !windows

package gateway

import (
	"errors"
	"os"
)

// checkBenchSwarmTokenPermissions rejects group/other access on Unix-like systems.
func checkBenchSwarmTokenPermissions(_ *os.File, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("token file is readable or writable by group/others")
	}
	return nil
}
