//go:build !linux || !(amd64 || arm64)

package toolexec

// confine_other.go -- systems without the confinement of confine_linux.go.
// SECURITY: fail closed (CWE-636): the child refuses to work, so New fails and the gateway does not start with the
// setting on. Nothing falls back to an unconfined process.

import (
	"errors"
	"os"
)

func confine() error {
	return errors.New("this system is not supported (Linux on x86-64 or ARM64 only)")
}

func probe() map[string]string { return map[string]string{} }

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return "unavailable"
	}
	return p
}
