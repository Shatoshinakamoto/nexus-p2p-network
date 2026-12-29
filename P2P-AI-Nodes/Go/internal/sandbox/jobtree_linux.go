//go:build linux

package sandbox

// jobtree_linux.go -- jobtree.go on Linux: the process is the child subreaper of what it starts, so an orphan stays below
// it and is found, also one that left its process group or session. Security controls: CWE-404, NIST SC-4.
// Dependencies: Go standard library, sys_linux.go.

import "os"

// JoinTree makes this process the owner of everything it starts from now on. procs and memMB are for Windows.
func JoinTree(procs, memMB int) error { return SetSubreaper() }

// TreeSize is the number of processes below this one.
func TreeSize() int { return len(descendants(os.Getpid())) }

// KillTree ends every process below this one and collects them. Only for a process that starts nothing but job processes.
func KillTree() { (&Runner{Subreaper: true}).reap() }
