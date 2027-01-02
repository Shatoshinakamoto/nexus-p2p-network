// =============================================================================
// File: P2P-AI-Gateways/Go/internal/gitcommitguard/gitcommitguard.go
// Purpose: Local-commit safety guard validating author identity, DCO
//          Signed-off-by: trailers, file-count and diff-byte caps, forbidden
//          secret/binary extensions, CWE-22 path traversal refusal, and
//          emitting an argv-only git invocation plan (never executes shell)
//          (docs/features/git-commit-tool.md:146).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, encoding/hex, errors,
//            fmt, path, sort, strconv, strings)
//   - fails: ErrInvalidPolicy, ErrInvalidRequest, ErrInvalidAuthor,
//            ErrMissingDCO, ErrDCOPersonMismatch, ErrPathTraversal,
//            ErrForbiddenFile, ErrLimitExceeded, ErrInvalidMessage,
//            ErrDuplicateFile
//   - provide: PlanDigestDomain, DefaultMaxFiles, DefaultMaxFileBytes,
//              DefaultMaxTotalDiffBytes, HardMaxFiles, HardMaxTotalDiffBytes,
//              MaxPathLen, MaxSubjectLen, MaxMessageLen, Policy, FileChange,
//              CommitRequest, ArgvStep, CommitPlan, DefaultPolicy,
//              ValidatePolicy, ValidatePath, ValidateAuthorAndDCO,
//              ValidateAndPlan
//
// Security:
//   - Zero execution: imports no os/exec or syscall; emits argv slices only
//     with `--` option terminators (CWE-88 defense-in-depth).
//   - CWE-20 / CWE-22: rejects absolute paths, Windows drive/UNC prefixes,
//     backslashes, `.` / `..` / `.git` segments, NUL/control characters,
//     leading `-` paths or branches, and case-insensitive duplicate paths.
//   - CWE-400: enforces file-count, per-file byte (1 MiB default matching
//     git-commit-tool.md), total diff-byte, and message-length caps.
//   - Secret & binary guard: blocks common private-key/env/credential names
//     and compiled/weight/archive binary extensions.
//   - Zero integer-width narrowing casts (gosec G115 clean).
// =============================================================================

package gitcommitguard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	// PlanDigestDomain domain-separates canonical commit-plan SHA-256 digests.
	PlanDigestDomain = "P2P-AI-GITCOMMITGUARD-V1"

	// DefaultMaxFiles caps changed files in a local commit.
	DefaultMaxFiles = 100
	// DefaultMaxFileBytes caps per-file diff bytes (1 MiB, git-commit-tool.md).
	DefaultMaxFileBytes int64 = 1 << 20
	// DefaultMaxTotalDiffBytes caps total commit diff bytes (10 MiB).
	DefaultMaxTotalDiffBytes int64 = 10 << 20

	// HardMaxFiles is the upper limit accepted in Policy.MaxFiles (CWE-400).
	HardMaxFiles = 500
	// HardMaxTotalDiffBytes is the upper limit accepted in Policy (64 MiB).
	HardMaxTotalDiffBytes int64 = 64 << 20

	// MaxPathLen caps relative file paths.
	MaxPathLen = 512
	// MaxBranchLen caps branch names.
	MaxBranchLen = 128
	// MaxNameLen caps author display names.
	MaxNameLen = 128
	// MaxEmailLen caps author email addresses.
	MaxEmailLen = 254
	// MaxSubjectLen caps commit subject lines.
	MaxSubjectLen = 200
	// MaxMessageLen caps commit bodies.
	MaxMessageLen = 16384
	// MaxLabelLen caps repository root labels.
	MaxLabelLen = 128
)

var (
	ErrInvalidPolicy     = errors.New("gitcommitguard: invalid policy")
	ErrInvalidRequest    = errors.New("gitcommitguard: invalid commit request")
	ErrInvalidAuthor     = errors.New("gitcommitguard: invalid author identity")
	ErrMissingDCO        = errors.New("gitcommitguard: missing Signed-off-by trailer")
	ErrDCOPersonMismatch = errors.New("gitcommitguard: Signed-off-by does not match author")
	ErrPathTraversal     = errors.New("gitcommitguard: unsafe or traversal path refused")
	ErrForbiddenFile     = errors.New("gitcommitguard: forbidden secret or binary file")
	ErrLimitExceeded     = errors.New("gitcommitguard: commit limit exceeded")
	ErrInvalidMessage    = errors.New("gitcommitguard: invalid commit message")
	ErrDuplicateFile     = errors.New("gitcommitguard: duplicate file path")
)

// Policy defines safety caps and allow/deny rules for a local commit.
type Policy struct {
	MaxFiles              int
	MaxFileBytes          int64
	MaxTotalDiffBytes     int64
	RequireDCOMatchAuthor bool
	AllowedBranchPrefixes []string
	ForbiddenExtensions   []string
	ForbiddenBasenames    []string
}

// FileChange describes one staged candidate file.
type FileChange struct {
	Path      string
	DiffBytes int64
	Binary    bool
	Deleted   bool
}

// CommitRequest represents a local commit awaiting validation and planning.
type CommitRequest struct {
	RepoRootLabel string
	Branch        string
	AuthorName    string
	AuthorEmail   string
	Subject       string
	Body          string
	Files         []FileChange
	AllowEmpty    bool
}

// ArgvStep holds a single shell-free argv invocation entry.
type ArgvStep struct {
	Program     string
	Args        []string
	Description string
}

// CommitPlan is the validated, deterministic argv-only plan for a commit.
type CommitPlan struct {
	PlanDigest     string
	AuthorHeader   string
	Branch         string
	FilePaths      []string
	TotalDiffBytes int64
	Steps          []ArgvStep
}

// DefaultPolicy returns the hardened baseline local-commit guard policy.
func DefaultPolicy() Policy {
	return Policy{
		MaxFiles:              DefaultMaxFiles,
		MaxFileBytes:          DefaultMaxFileBytes,
		MaxTotalDiffBytes:     DefaultMaxTotalDiffBytes,
		RequireDCOMatchAuthor: true,
		ForbiddenExtensions: []string{
			".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ppk",
			".secret", ".token",
			".exe", ".dll", ".so", ".dylib", ".bin", ".wasm",
			".gguf", ".safetensors", ".pt", ".pth", ".ckpt", ".onnx",
			".zip", ".tar", ".gz", ".7z",
		},
		ForbiddenBasenames: []string{
			".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
			"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
			"credentials.json", "secrets.json", "kubeconfig",
		},
	}
}

// ValidatePolicy verifies that policy caps are positive and within hard limits.
func ValidatePolicy(pol Policy) error {
	if pol.MaxFiles < 1 || pol.MaxFiles > HardMaxFiles {
		return fmt.Errorf("%w: MaxFiles %d out of range [1, %d]", ErrInvalidPolicy, pol.MaxFiles, HardMaxFiles)
	}
	if pol.MaxFileBytes < 1 || pol.MaxFileBytes > HardMaxTotalDiffBytes {
		return fmt.Errorf("%w: MaxFileBytes %d out of range [1, %d]", ErrInvalidPolicy, pol.MaxFileBytes, HardMaxTotalDiffBytes)
	}
	if pol.MaxTotalDiffBytes < pol.MaxFileBytes || pol.MaxTotalDiffBytes > HardMaxTotalDiffBytes {
		return fmt.Errorf("%w: MaxTotalDiffBytes %d out of range [%d, %d]", ErrInvalidPolicy, pol.MaxTotalDiffBytes, pol.MaxFileBytes, HardMaxTotalDiffBytes)
	}
	for _, ext := range pol.ForbiddenExtensions {
		if ext == "" || !strings.HasPrefix(ext, ".") || strings.ToLower(ext) != ext || hasControlChars(ext) {
			return fmt.Errorf("%w: invalid forbidden extension %q", ErrInvalidPolicy, ext)
		}
	}
	for _, name := range pol.ForbiddenBasenames {
		if name == "" || strings.ToLower(name) != name || strings.ContainsAny(name, `/\`) || hasControlChars(name) {
			return fmt.Errorf("%w: invalid forbidden basename %q", ErrInvalidPolicy, name)
		}
	}
	for _, pfx := range pol.AllowedBranchPrefixes {
		if pfx == "" || strings.HasPrefix(pfx, "-") || strings.Contains(pfx, "..") || hasControlChars(pfx) {
			return fmt.Errorf("%w: invalid branch prefix %q", ErrInvalidPolicy, pfx)
		}
	}
	return nil
}

// ValidatePath rejects CWE-22 traversal, absolute paths, drive/UNC prefixes,
// backslashes, `.git` segments, leading `-` flags, and non-canonical paths.
func ValidatePath(raw string) (string, error) {
	if raw == "" || len(raw) > MaxPathLen {
		return "", fmt.Errorf("%w: path length %d out of range [1, %d]", ErrPathTraversal, len(raw), MaxPathLen)
	}
	if strings.TrimSpace(raw) != raw || hasControlChars(raw) {
		return "", fmt.Errorf("%w: path contains whitespace padding or control chars", ErrPathTraversal)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: backslashes forbidden in path", ErrPathTraversal)
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") || strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("%w: absolute, home, or option-like path refused", ErrPathTraversal)
	}
	if strings.HasSuffix(raw, "/") {
		return "", fmt.Errorf("%w: trailing slash forbidden", ErrPathTraversal)
	}
	// Reject Windows drive-letter prefixes such as "C:" even with forward slashes.
	if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		return "", fmt.Errorf("%w: drive-letter path refused", ErrPathTraversal)
	}

	segs := strings.Split(raw, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid segment %q", ErrPathTraversal, seg)
		}
		if strings.EqualFold(seg, ".git") {
			return "", fmt.Errorf("%w: .git metadata path refused", ErrPathTraversal)
		}
		if strings.ContainsRune(seg, ':') {
			return "", fmt.Errorf("%w: colon forbidden in path segment", ErrPathTraversal)
		}
	}
	cleaned := path.Clean(raw)
	if cleaned != raw {
		return "", fmt.Errorf("%w: non-canonical path %q", ErrPathTraversal, raw)
	}
	return cleaned, nil
}

// ValidateAuthorAndDCO validates author name/email and checks for a valid
// `Signed-off-by: Name <email>` DCO trailer in body.
func ValidateAuthorAndDCO(name, email, body string, requireMatch bool) (string, string, error) {
	if err := validateAuthorName(name); err != nil {
		return "", "", err
	}
	if err := validateAuthorEmail(email); err != nil {
		return "", "", err
	}
	if len(body) > MaxMessageLen || hasDisallowedMessageBytes(body) {
		return "", "", fmt.Errorf("%w: body invalid or exceeds %d bytes", ErrInvalidMessage, MaxMessageLen)
	}

	authorHeader := name + " <" + email + ">"
	const dcoPrefix = "Signed-off-by: "
	foundAny := false
	matchedAuthor := false

	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if !strings.HasPrefix(line, dcoPrefix) {
			continue
		}
		val := strings.TrimPrefix(line, dcoPrefix)
		openIdx := strings.LastIndexByte(val, '<')
		if openIdx <= 1 || val[openIdx-1] != ' ' || !strings.HasSuffix(val, ">") {
			return "", "", fmt.Errorf("%w: malformed Signed-off-by trailer", ErrInvalidAuthor)
		}
		dcoName := val[:openIdx-1]
		dcoEmail := val[openIdx+1 : len(val)-1]
		if err := validateAuthorName(dcoName); err != nil {
			return "", "", err
		}
		if err := validateAuthorEmail(dcoEmail); err != nil {
			return "", "", err
		}
		foundAny = true
		if dcoName == name && dcoEmail == email {
			matchedAuthor = true
		}
	}

	if !foundAny {
		return "", "", ErrMissingDCO
	}
	if requireMatch && !matchedAuthor {
		return "", "", fmt.Errorf("%w: expected %q", ErrDCOPersonMismatch, authorHeader)
	}
	return authorHeader, body, nil
}

// ValidateAndPlan checks every safety invariant on req against pol and emits
// a deterministic argv-only git invocation plan without executing anything.
func ValidateAndPlan(req CommitRequest, pol Policy) (CommitPlan, error) {
	if err := ValidatePolicy(pol); err != nil {
		return CommitPlan{}, err
	}
	if err := validateLabel(req.RepoRootLabel); err != nil {
		return CommitPlan{}, err
	}
	if err := validateBranch(req.Branch, pol.AllowedBranchPrefixes); err != nil {
		return CommitPlan{}, err
	}
	if err := validateSubject(req.Subject); err != nil {
		return CommitPlan{}, err
	}
	authorHeader, cleanBody, err := ValidateAuthorAndDCO(req.AuthorName, req.AuthorEmail, req.Body, pol.RequireDCOMatchAuthor)
	if err != nil {
		return CommitPlan{}, err
	}

	if len(req.Files) == 0 && !req.AllowEmpty {
		return CommitPlan{}, fmt.Errorf("%w: commit has no files and AllowEmpty is false", ErrInvalidRequest)
	}
	if len(req.Files) > pol.MaxFiles {
		return CommitPlan{}, fmt.Errorf("%w: file count %d exceeds max %d", ErrLimitExceeded, len(req.Files), pol.MaxFiles)
	}

	extSet := make(map[string]bool, len(pol.ForbiddenExtensions))
	for _, ext := range pol.ForbiddenExtensions {
		extSet[strings.ToLower(ext)] = true
	}
	baseSet := make(map[string]bool, len(pol.ForbiddenBasenames))
	for _, name := range pol.ForbiddenBasenames {
		baseSet[strings.ToLower(name)] = true
	}

	seenFold := make(map[string]bool, len(req.Files))
	paths := make([]string, 0, len(req.Files))
	var totalBytes int64

	for _, f := range req.Files {
		cleanPath, err := ValidatePath(f.Path)
		if err != nil {
			return CommitPlan{}, err
		}
		fold := strings.ToLower(cleanPath)
		if seenFold[fold] {
			return CommitPlan{}, fmt.Errorf("%w: %s", ErrDuplicateFile, cleanPath)
		}
		seenFold[fold] = true

		if f.Binary {
			return CommitPlan{}, fmt.Errorf("%w: binary file %q refused", ErrForbiddenFile, cleanPath)
		}
		if f.DiffBytes < 0 {
			return CommitPlan{}, fmt.Errorf("%w: negative diff bytes for %q", ErrInvalidRequest, cleanPath)
		}
		if f.DiffBytes > pol.MaxFileBytes {
			return CommitPlan{}, fmt.Errorf("%w: %q diff size %d exceeds per-file max %d", ErrLimitExceeded, cleanPath, f.DiffBytes, pol.MaxFileBytes)
		}
		if totalBytes > pol.MaxTotalDiffBytes-f.DiffBytes {
			return CommitPlan{}, fmt.Errorf("%w: total diff bytes exceeds max %d", ErrLimitExceeded, pol.MaxTotalDiffBytes)
		}
		totalBytes += f.DiffBytes

		if isForbiddenPath(cleanPath, extSet, baseSet) {
			return CommitPlan{}, fmt.Errorf("%w: %q matches secret or binary policy", ErrForbiddenFile, cleanPath)
		}
		paths = append(paths, cleanPath)
	}

	sort.Strings(paths)

	steps := make([]ArgvStep, 0, 2)
	if len(paths) > 0 {
		addArgs := make([]string, 0, len(paths)+2)
		addArgs = append(addArgs, "add", "--")
		addArgs = append(addArgs, paths...)
		steps = append(steps, ArgvStep{
			Program:     "git",
			Args:        addArgs,
			Description: "stage validated repository-relative paths",
		})
	}

	commitArgs := []string{"commit"}
	if req.AllowEmpty && len(paths) == 0 {
		commitArgs = append(commitArgs, "--allow-empty")
	}
	commitArgs = append(commitArgs, "--author", authorHeader, "-m", req.Subject, "-m", cleanBody)
	steps = append(steps, ArgvStep{
		Program:     "git",
		Args:        commitArgs,
		Description: "create local commit with verified DCO trailer and argv-only arguments",
	})

	digest := computePlanDigest(req.RepoRootLabel, req.Branch, authorHeader, req.Subject, cleanBody, paths, totalBytes, steps)
	return CommitPlan{
		PlanDigest:     digest,
		AuthorHeader:   authorHeader,
		Branch:         req.Branch,
		FilePaths:      paths,
		TotalDiffBytes: totalBytes,
		Steps:          steps,
	}, nil
}

func isForbiddenPath(cleanPath string, extSet, baseSet map[string]bool) bool {
	base := strings.ToLower(path.Base(cleanPath))
	if baseSet[base] {
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		return true
	}
	ext := strings.ToLower(path.Ext(base))
	if ext != "" && extSet[ext] {
		return true
	}
	return false
}

func validateLabel(label string) error {
	if len(label) == 0 || len(label) > MaxLabelLen || strings.TrimSpace(label) != label || hasControlChars(label) {
		return fmt.Errorf("%w: invalid repo_root_label", ErrInvalidRequest)
	}
	return nil
}

func validateBranch(branch string, allowedPrefixes []string) error {
	if len(branch) == 0 || len(branch) > MaxBranchLen {
		return fmt.Errorf("%w: branch length %d out of range [1, %d]", ErrInvalidRequest, len(branch), MaxBranchLen)
	}
	if strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") ||
		strings.HasSuffix(branch, ".lock") || strings.Contains(branch, "..") || strings.Contains(branch, "@{") ||
		strings.Contains(branch, "//") {
		return fmt.Errorf("%w: unsafe branch name %q", ErrInvalidRequest, branch)
	}
	if strings.ContainsAny(branch, " ~^:?*[\\") || hasControlChars(branch) {
		return fmt.Errorf("%w: branch name %q contains disallowed characters", ErrInvalidRequest, branch)
	}
	if len(allowedPrefixes) > 0 {
		matched := false
		for _, pfx := range allowedPrefixes {
			if strings.HasPrefix(branch, pfx) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: branch %q does not match allowed prefixes", ErrInvalidRequest, branch)
		}
	}
	return nil
}

func validateSubject(subject string) error {
	if len(subject) == 0 || len(subject) > MaxSubjectLen {
		return fmt.Errorf("%w: subject length %d out of range [1, %d]", ErrInvalidMessage, len(subject), MaxSubjectLen)
	}
	if strings.TrimSpace(subject) == "" || strings.HasPrefix(subject, "-") || hasControlChars(subject) {
		return fmt.Errorf("%w: invalid subject line", ErrInvalidMessage)
	}
	return nil
}

func validateAuthorName(name string) error {
	if len(name) == 0 || len(name) > MaxNameLen || strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: author name invalid", ErrInvalidAuthor)
	}
	if strings.HasPrefix(name, "-") || strings.ContainsAny(name, "<>") || hasControlChars(name) {
		return fmt.Errorf("%w: author name contains disallowed chars", ErrInvalidAuthor)
	}
	return nil
}

func validateAuthorEmail(email string) error {
	if len(email) < 3 || len(email) > MaxEmailLen || strings.TrimSpace(email) != email {
		return fmt.Errorf("%w: author email invalid", ErrInvalidAuthor)
	}
	if strings.ContainsAny(email, " \t<>(),;:\\\"") || hasControlChars(email) {
		return fmt.Errorf("%w: author email contains disallowed chars", ErrInvalidAuthor)
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 {
		return fmt.Errorf("%w: author email must contain a single '@'", ErrInvalidAuthor)
	}
	domain := email[at+1:]
	if !strings.ContainsRune(domain, '.') || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return fmt.Errorf("%w: author email domain invalid", ErrInvalidAuthor)
	}
	return nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func hasDisallowedMessageBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func computePlanDigest(label, branch, authorHeader, subject, body string, paths []string, totalBytes int64, steps []ArgvStep) string {
	h := sha256.New()
	writeNetString(h, PlanDigestDomain)
	writeNetString(h, label)
	writeNetString(h, branch)
	writeNetString(h, authorHeader)
	writeNetString(h, subject)
	writeNetString(h, body)
	writeNetString(h, strconv.FormatInt(totalBytes, 10))
	writeNetString(h, strconv.Itoa(len(paths)))
	for _, p := range paths {
		writeNetString(h, p)
	}
	writeNetString(h, strconv.Itoa(len(steps)))
	for _, s := range steps {
		writeNetString(h, s.Program)
		writeNetString(h, strconv.Itoa(len(s.Args)))
		for _, a := range s.Args {
			writeNetString(h, a)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeNetString(h interface{ Write([]byte) (int, error) }, s string) {
	_, _ = h.Write([]byte(strconv.Itoa(len(s))))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(s))
	_, _ = h.Write([]byte{','})
}
