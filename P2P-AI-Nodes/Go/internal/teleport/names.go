package teleport

// names.go -- which names a pack may hold: file paths, the folder, the branch and the address of the remote.
//
// Purpose: every name in a pack is checked with the same rules by the machine that makes the pack (so a person hears
// about a problem before anything travels) and again by the machine that unpacks it (which trusts nothing it was sent).
// The rules are those of all three systems at once: a name that Windows or macOS cannot hold, or would read as another
// name, is refused on Linux too, because a pack may go to any machine of the fleet.
//
// Inputs / trust boundaries: names from git, from the disk and from a pack; all untrusted. Outputs: nil or a refusal.
//
// Security controls: CWE-22 / CWE-23 / CWE-36 (no absolute path, no "..", no drive letter, no backslash; the "zip slip"
// family), CWE-178 (two paths that differ only by case are refused, in folder names too), CWE-66 / CWE-69 (Windows device
// names, alternate data streams, trailing dots and spaces), CWE-641 (nothing named .git, in any spelling a file system
// reads as .git), CWE-451 / CWE-1007 (no control, bidirectional or invisible characters), CWE-88 (a branch or an address
// never starts with "-"), CWE-522 (an address with a password in it is never carried).
//
// Dependencies: Go standard library.

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxPath      = 1024 // bytes of one path
	maxComponent = 255  // bytes of one part of a path (the limit of the common file systems)
	maxBranch    = 200
	maxRemote    = 512
)

// deviceName matches the names Windows keeps for devices, with or without an extension.
var deviceName = regexp.MustCompile(`(?i)^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])(\.|$)`)

// hiddenRune reports characters that a person cannot see or that change the reading direction of the text around them.
func hiddenRune(r rune) bool {
	return r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// checkComponent checks one part of a path, or the name of a folder.
func checkComponent(c string) error {
	switch {
	case c == "" || c == "." || c == "..":
		return refuse(RefusedBadName, "a name is empty, %q or %q", ".", "..")
	case len(c) > maxComponent:
		return refuse(RefusedBadName, "a name is longer than %d bytes", maxComponent)
	case !utf8.ValidString(c) || strings.ContainsFunc(c, hiddenRune):
		return refuse(RefusedBadName, "a name holds characters that cannot be shown")
	case strings.ContainsAny(c, `/\<>:"|?*`):
		return refuse(RefusedBadName, `a name holds one of / \ < > : " | ? *, which not every system allows`)
	case strings.HasSuffix(c, ".") || strings.HasSuffix(c, " "):
		return refuse(RefusedBadName, "a name ends with a dot or a space, which Windows drops")
	case deviceName.MatchString(c):
		return refuse(RefusedBadName, "a name is a device name on Windows")
	}
	// SECURITY: a file inside a folder that some system reads as .git could plant hooks or settings (CWE-641). NTFS also
	// knows the folder by its short name git~1. The invisible characters HFS+ skips are refused above.
	low := strings.ToLower(c)
	if low == ".git" || (strings.HasPrefix(low, "git~") && len(low) == 5) {
		return refuse(RefusedBadName, "a name stands for git's own folder")
	}
	return nil
}

// CheckPath checks one path of a workspace: relative, with forward slashes, every part allowed on every system.
//
// Security: this is the one gate for every path read from a pack or a tree; what it lets through is still opened through
// os.Root, so a mistake here does not leave the folder (CWE-22).
func CheckPath(p string) error {
	if p == "" || len(p) > maxPath {
		return refuse(RefusedBadName, "a path is empty or longer than %d bytes", maxPath)
	}
	for _, c := range strings.Split(p, "/") {
		if err := checkComponent(c); err != nil {
			return err
		}
	}
	return nil
}

// fold gives two texts the same key when they differ only by case.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		low := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < low {
				low = f
			}
		}
		return low
	}, s)
}

// nameSet finds paths that differ only by case, also in a folder's name, and a path that is a file and a folder at once.
type nameSet map[string]nameUse

type nameUse struct {
	spelling string
	file     bool
}

// add enters one file path.
//
// Security: CWE-178; on Windows and macOS the second of two such files replaces the first, or lands in its folder.
func (s nameSet) add(p string) error {
	for i := 0; i <= len(p); i++ {
		if i < len(p) && p[i] != '/' {
			continue
		}
		u := nameUse{spelling: p[:i], file: i == len(p)}
		key := fold(u.spelling)
		if old, ok := s[key]; !ok {
			s[key] = u
		} else if old != u || u.file {
			return refuse(RefusedCaseClash, "two paths are the same, or differ only by case, on some systems: %s and %s", old.spelling, u.spelling)
		}
	}
	return nil
}

// checkBranch checks a branch name (without refs/heads/): git's own rules, and nothing hidden.
func checkBranch(b string) error {
	bad := b == "" || len(b) > maxBranch || !utf8.ValidString(b) || strings.ContainsFunc(b, hiddenRune) ||
		strings.ContainsAny(b, " ~^:?*[\\") || strings.Contains(b, "..") || strings.Contains(b, "@{") || b == "@" ||
		strings.HasPrefix(b, "-") || strings.HasSuffix(b, ".")
	for _, c := range strings.Split(b, "/") {
		bad = bad || c == "" || strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock")
	}
	if bad {
		return refuse(RefusedBadName, "the branch name is not one that can be carried")
	}
	return nil
}

// The addresses of a remote that are carried: https without a login, and ssh in its two spellings.
var (
	remoteHTTPS = regexp.MustCompile(`^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[A-Za-z0-9._~%+-]+)+/?$`)
	remoteSSH   = regexp.MustCompile(`^ssh://([A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[A-Za-z0-9._~%+-]+)+/?$`)
	remoteSCP   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~%+][A-Za-z0-9._~%+/-]*$`)
)

// cleanRemote returns the address when it is one of the plain forms, and "" otherwise.
//
// Security: an https address with a user or password in it is not carried at all (CWE-522); neither is any form that can
// name a program or a local path (ext::, file:, -option; CWE-88, CWE-78).
func cleanRemote(u string) string {
	if len(u) <= maxRemote && (remoteHTTPS.MatchString(u) || remoteSSH.MatchString(u) || remoteSCP.MatchString(u)) {
		return u
	}
	return ""
}
