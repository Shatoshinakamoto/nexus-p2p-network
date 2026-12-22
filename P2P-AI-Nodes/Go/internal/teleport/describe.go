package teleport

// describe.go -- what a person reads before a workspace leaves, or before a pack in a file is unpacked.
//
// Security controls: CWE-117 / CWE-150 (every name printed here passed CheckPath, checkBranch or the check of LeftOut, so
// none holds control or bidirectional characters), CWE-451 (receiver, size and what stays behind are always shown).
// Dependencies: Go standard library.

import (
	"fmt"
	"strings"
)

// maxShown is how many names of one kind are listed; the rest is counted.
const maxShown = 40

// size is n bytes in words.
func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// names lists up to maxShown names, one per line.
func names(b *strings.Builder, list []string) {
	for i, n := range list {
		if i == maxShown {
			fmt.Fprintf(b, "                 ... and %d more\n", len(list)-i)
			return
		}
		fmt.Fprintf(b, "                 %s\n", n)
	}
}

// device is a device as a person sees it: the beginning of its key and its label.
func device(key, label string) string {
	if label == "" {
		return short(key)
	}
	return short(key) + " (" + label + ")"
}

// Describe says what a pack holds. label is the other device's label in the fleet log; arriving says which way it goes.
func (m *Manifest) Describe(label string, arriving bool) string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "Workspace %q, branch %q, commit %s\n", m.Repo, m.Branch, m.Head[:12])
	if arriving {
		fmt.Fprintf(b, "  comes from:    device %s, packed %s\n", device(m.From, label), m.Created)
	} else {
		fmt.Fprintf(b, "  goes to:       device %s\n", device(m.To, label))
	}
	switch {
	case m.Commits == 0 && arriving:
		fmt.Fprintf(b, "  history:       no commits came with it; this machine must have %s already\n", m.Head[:12])
	case len(m.Base) > 0 && arriving:
		fmt.Fprintf(b, "  history:       %d commit(s), %s, on top of commits that this machine must have already\n", m.Commits, size(m.Bundle.Size))
	case m.Commits == 0:
		fmt.Fprintf(b, "  history:       nothing to carry, the other machine has every commit\n")
	case len(m.Base) == 0:
		fmt.Fprintf(b, "  history:       all of it, %d commit(s), %s\n", m.Commits, size(m.Bundle.Size))
	default:
		fmt.Fprintf(b, "  history:       %d commit(s) that the other machine lacks, %s\n", m.Commits, size(m.Bundle.Size))
	}
	var list []string
	count, bytes := map[string]int{}, int64(0)
	for _, f := range m.Files {
		count[f.State]++
		bytes += f.Size
		list = append(list, fmt.Sprintf("%-8s %s", f.State, f.Path))
	}
	fmt.Fprintf(b, "  not committed: %d changed, %d new, %d deleted, %s\n", count[StateChanged], count[StateNew], count[StateDeleted], size(bytes))
	names(b, list)
	if len(m.LeftOut) > 0 {
		stay := "stay here"
		if arriving {
			stay = "stayed on the other machine"
		}
		fmt.Fprintf(b, "  left out:      %d change(s) that %s by choice\n", len(m.LeftOut), stay)
		names(b, m.LeftOut)
	}
	fmt.Fprintf(b, "  valid until:   %s\n", m.Expires)
	return b.String()
}

// Describe says what stays behind although nobody chose it.
func (n Notes) Describe() string {
	b := &strings.Builder{}
	b.WriteString("  stays here:    files that git ignores\n")
	line := func(count int, text string) {
		if count > 0 {
			fmt.Fprintf(b, "                 %d %s\n", count, text)
		}
	}
	line(n.Stashes, "entry or entries of \"git stash\"")
	line(n.OtherCommits, "commit(s) on other branches that no remote has")
	line(n.StagedDiffers, "file(s) are staged in another version than the one on disk; the one on disk travels")
	line(n.LineEnds, "file(s) differ from the last commit by Windows line ends only; they count as not changed")
	line(len(n.Hidden), "changed file(s) that git was told not to look at (assume-unchanged or skip-worktree):")
	names(b, n.Hidden)
	return b.String()
}
