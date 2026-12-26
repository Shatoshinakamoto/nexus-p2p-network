package toolexec

// confine_linux_arm64.go -- the ARM64 numbers of confine_linux.go.

import "golang.org/x/sys/unix"

const auditArch = unix.AUDIT_ARCH_AARCH64

var archAllowed []uintptr
