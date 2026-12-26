//go:build !linux && !windows

package sandbox

// jobtree_other.go -- jobtree.go on macOS and others, which have no way for an ordinary process to own orphans. The caller
// ends the process group of the step; a program that leaves the group on purpose stays. Security: CWE-404 only in part,
// said so in docs/features/fleet-ci-runners.md. Dependencies: none.

// JoinTree does nothing here.
func JoinTree(procs, memMB int) error { return nil }

// TreeSize is not known here.
func TreeSize() int { return 0 }

// KillTree does nothing here: the caller ends the process group.
func KillTree() {}
