//go:build !windows

package gateway

import "os"

func benchSwarmTokenTestSetPrivate(path string) error { return os.Chmod(path, 0o600) }
func benchSwarmTokenTestSetPublic(path string) error  { return os.Chmod(path, 0o644) }
