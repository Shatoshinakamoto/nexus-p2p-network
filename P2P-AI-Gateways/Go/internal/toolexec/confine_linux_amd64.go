package toolexec

// confine_linux_amd64.go -- the x86-64 numbers of confine_linux.go.

import "golang.org/x/sys/unix"

const auditArch = unix.AUDIT_ARCH_X86_64

var archAllowed = []uintptr{unix.SYS_EPOLL_WAIT, unix.SYS_ARCH_PRCTL}
