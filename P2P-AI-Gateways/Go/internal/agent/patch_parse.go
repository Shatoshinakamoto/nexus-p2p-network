package agent

// patch_parse.go -- pure unified-diff parser and hunk locator (moved from package gateway patch_tools.go by
// ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change; package gateway keeps forwarding aliases).
//
// Security controls:
//   - Strict structure (unknown line kinds, renames, binary patches, duplicate files, excessive files/hunks rejected).
//   - Every path is checked by the caller-supplied validPath allow-list callback (CWE-20, CWE-22, CWE-770).
//   - No shell and no external `patch` process (CWE-78).
//
// Dependencies: standard library only.

import (
	"regexp"
	"strconv"
	"strings"
)

const (
	PatchMaxFiles = 10  // files in one patch
	PatchMaxHunks = 100 // hunks in one patch
	PatchEchoMax  = 120 // bytes of a file or patch line shown in an error
)

// PatchLine is one line of a hunk: Kind ' ' (context), '-' (removed) or '+' (added). Bare marks an empty line of the
// patch read as an empty context line (the model dropped the space).
type PatchLine struct {
	Kind byte
	Text string
	Bare bool
}

// PatchHunk is one hunk. OldStart is the old line number (0 when omitted); OldCount is -1 when omitted.
type PatchHunk struct {
	OldStart, OldCount int
	Lines              []PatchLine
	NoEOLOld, NoEOLNew bool
}

// PatchFile is the change to one file: empty OldPath or NewPath means /dev/null (create or delete).
type PatchFile struct {
	OldPath, NewPath string
	Hunks            []PatchHunk
}

// Path returns the workspace path the change applies to.
func (f *PatchFile) Path() string {
	if f.NewPath != "" {
		return f.NewPath
	}
	return f.OldPath
}

// Action returns "create", "delete", or "modify".
func (f *PatchFile) Action() string {
	switch {
	case f.OldPath == "":
		return "create"
	case f.NewPath == "":
		return "delete"
	}
	return "modify"
}

var patchHunkRe = regexp.MustCompile(`^@@ -(\d{1,9})(?:,(\d{1,9}))? \+\d{1,9}(?:,\d{1,9})? @@`)

// PatchHeaderPath reads the path of a `--- ` or `+++ ` line, returning "" for /dev/null.
func PatchHeaderPath(rest string) string {
	if i := strings.IndexByte(rest, '\t'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimSpace(rest)
	if rest == "/dev/null" {
		return ""
	}
	return rest
}

// ParsePatch reads a unified diff into PatchFile entries, validating every path with validPath(p, false).
func ParsePatch(patch string, validPath func(string, bool) bool) ([]PatchFile, string) {
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	var files []PatchFile
	var cur *PatchFile
	var hunk *PatchHunk
	hunks := 0
	seen := map[string]bool{}
	closeHunk := func() {
		if hunk != nil && cur != nil {
			for n := len(hunk.Lines); n > 0 && hunk.Lines[n-1].Bare; n = len(hunk.Lines) {
				hunk.Lines = hunk.Lines[:n-1]
			}
			cur.Hunks = append(cur.Hunks, *hunk)
		}
		hunk = nil
	}
	closeFile := func() {
		closeHunk()
		if cur != nil {
			files = append(files, *cur)
		}
		cur = nil
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ ") {
			closeFile()
			oldP, newP := PatchHeaderPath(line[4:]), PatchHeaderPath(lines[i+1][4:])
			i++
			oldA, newB := strings.HasPrefix(oldP, "a/"), strings.HasPrefix(newP, "b/")
			if (oldA || oldP == "") && (newB || newP == "") {
				oldP, newP = strings.TrimPrefix(oldP, "a/"), strings.TrimPrefix(newP, "b/")
			}
			switch {
			case oldP == "" && newP == "":
				return nil, "a file header names /dev/null on both sides"
			case oldP != "" && newP != "" && oldP != newP:
				return nil, "the patch renames " + PatchEcho(oldP) + "; renames are not supported, use move_path and then patch the file"
			}
			f := PatchFile{OldPath: oldP, NewPath: newP}
			if validPath != nil && !validPath(f.Path(), false) {
				return nil, "the path " + PatchEcho(f.Path()) + " is not a valid workspace path (relative to the workspace root, no leading / and no ..)"
			}
			if seen[f.Path()] {
				return nil, "the file " + PatchEcho(f.Path()) + " appears twice; put all its hunks under one header"
			}
			seen[f.Path()] = true
			if len(files) >= PatchMaxFiles {
				return nil, "the patch changes more than " + strconv.Itoa(PatchMaxFiles) + " files; split it"
			}
			cur = &f
			continue
		}
		if cur == nil {
			if strings.HasPrefix(line, "Binary files ") || strings.HasPrefix(line, "GIT binary patch") {
				return nil, "binary patches are not supported"
			}
			continue
		}
		if strings.HasPrefix(line, "@@") {
			m := patchHunkRe.FindStringSubmatch(line)
			closeHunk()
			if hunks++; hunks > PatchMaxHunks {
				return nil, "the patch has more than " + strconv.Itoa(PatchMaxHunks) + " hunks; split it"
			}
			h := PatchHunk{OldCount: -1}
			if m != nil {
				h.OldStart, _ = strconv.Atoi(m[1])
				if m[2] != "" {
					h.OldCount, _ = strconv.Atoi(m[2])
				} else {
					h.OldCount = 1
				}
			}
			hunk = &h
			continue
		}
		kind := byte(0)
		if line != "" {
			kind = line[0]
		}
		switch {
		case kind == ' ' || kind == '+' || kind == '-' || (line == "" && hunk != nil && i+1 < len(lines)):
			if hunk == nil {
				if hunks++; hunks > PatchMaxHunks {
					return nil, "the patch has more than " + strconv.Itoa(PatchMaxHunks) + " hunks; split it"
				}
				hunk = &PatchHunk{OldCount: -1}
			}
			if line == "" {
				hunk.Lines = append(hunk.Lines, PatchLine{Kind: ' ', Bare: true})
			} else {
				hunk.Lines = append(hunk.Lines, PatchLine{Kind: kind, Text: line[1:]})
			}
		case kind == '\\':
			if hunk != nil && len(hunk.Lines) > 0 {
				switch hunk.Lines[len(hunk.Lines)-1].Kind {
				case '+':
					hunk.NoEOLNew = true
				case '-':
					hunk.NoEOLOld = true
				default:
					hunk.NoEOLOld, hunk.NoEOLNew = true, true
				}
			}
		case line == "" || strings.HasPrefix(line, "```") || strings.HasPrefix(line, "diff ") || strings.HasPrefix(line, "index ") ||
			strings.HasPrefix(line, "new file mode") || strings.HasPrefix(line, "deleted file mode"):
			closeHunk()
		case strings.HasPrefix(line, "Binary files ") || strings.HasPrefix(line, "GIT binary patch"):
			return nil, "binary patches are not supported"
		case strings.HasPrefix(line, "rename ") || strings.HasPrefix(line, "similarity index") || strings.HasPrefix(line, "old mode") || strings.HasPrefix(line, "new mode"):
			return nil, "renames and mode changes are not supported"
		default:
			return nil, "line " + strconv.Itoa(i+1) + " of the patch is not a diff line: inside a hunk every line starts with a space (unchanged), - (removed) or + (added)"
		}
	}
	closeFile()
	if len(files) == 0 {
		return nil, "no file header found: a patch starts with the two lines `--- a/path` and `+++ b/path`, then `@@` hunks"
	}
	return files, ""
}

// PatchEcho returns project or patch text for an error message: one line, at most PatchEchoMax bytes, quoted.
func PatchEcho(s string) string {
	s, _ = CapUTF8(strings.Join(strings.Fields(s), " "), PatchEchoMax)
	return strconv.Quote(s)
}

// PatchLinesEqual compares a hunk line with a file line; loose ignores trailing spaces, tabs and CR.
func PatchLinesEqual(a, b string, loose bool) bool {
	if a == b {
		return true
	}
	return loose && strings.TrimRight(a, " \t\r") == strings.TrimRight(b, " \t\r")
}

// LocateHunk returns the 0-based line where hunk h applies at or after from, or a message.
func LocateHunk(lines []string, from int, h *PatchHunk) (int, string) {
	var before []string
	for _, l := range h.Lines {
		if l.Kind != '+' {
			before = append(before, l.Text)
		}
	}
	if len(before) == 0 {
		switch {
		case h.OldStart == 0 && h.OldCount == -1 && len(lines) > 0:
			return 0, "it only adds lines, so it needs unchanged lines around them (lines starting with a space) or line numbers in its @@ header"
		case h.OldCount == 0 || h.OldStart == 0:
			return min(max(h.OldStart, from), len(lines)), ""
		}
		return min(max(h.OldStart-1, from), len(lines)), ""
	}
	for _, loose := range []bool{false, true} {
		var at []int
		for i := from; i+len(before) <= len(lines); i++ {
			fits := true
			for j, want := range before {
				if !PatchLinesEqual(want, lines[i+j], loose) {
					fits = false
					break
				}
			}
			if fits {
				at = append(at, i)
			}
		}
		switch {
		case len(at) == 1:
			return at[0], ""
		case len(at) > 1 && h.OldStart > 0:
			best := at[0]
			for _, i := range at {
				if absInt(i-(h.OldStart-1)) < absInt(best-(h.OldStart-1)) {
					best = i
				}
			}
			return best, ""
		case len(at) > 1:
			return 0, "its lines fit in " + strconv.Itoa(len(at)) + " places; add more unchanged lines around the change so that only one place fits"
		}
	}
	bestAt, bestLen := -1, 0
	for i := from; i < len(lines); i++ {
		n := 0
		for n < len(before) && i+n < len(lines) && PatchLinesEqual(before[n], lines[i+n], true) {
			n++
		}
		if n > bestLen {
			bestAt, bestLen = i, n
		}
	}
	msg := "it does not match the file. "
	if bestLen == 0 {
		msg += "Its first line " + PatchEcho(before[0]) + " is not in the file"
		if from > 0 {
			msg += " after the hunk before it (hunks must be in the order of the file)"
		}
	} else {
		msg += "Its first " + strconv.Itoa(bestLen) + " lines fit at line " + strconv.Itoa(bestAt+1) + ", but then the hunk has " + PatchEcho(before[bestLen])
		if bestAt+bestLen < len(lines) {
			msg += " where the file has " + PatchEcho(lines[bestAt+bestLen])
		} else {
			msg += " where the file ends"
		}
	}
	return 0, msg + ". Copy the lines marked with a space or - exactly from read_file"
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
