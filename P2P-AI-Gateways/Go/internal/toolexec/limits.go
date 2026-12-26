//go:build !race

package toolexec

// limits.go -- the hard limit on the child's private memory (RLIMIT_DATA).
//
// SECURITY: a parser that runs away is stopped by the kernel instead of taking the host's memory (CWE-400, CWE-770).
const maxDataMem = 512 << 20
