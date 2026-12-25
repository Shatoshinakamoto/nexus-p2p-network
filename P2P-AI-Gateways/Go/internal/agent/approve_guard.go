package agent

// approve_guard.go -- pure Auto-approve safety guard (moved from package gateway missions_approve_guard.go by
// ADR-051 R-3, PRC-F-28d, 2026-12-25; no behaviour change; package gateway keeps forwarders).
//
// Security controls: deny-list of protected paths (CI, VCS, credential stores, keys) and high-confidence RE2
// credential patterns (CWE-798, CWE-522, CWE-1333, OWASP LLM06, NIST AC-3/AC-6/CM-5). Never echoes argument content
// or secret values (CWE-532). Unreadable patches fail closed.
// Dependencies: standard library + local ParsePatch only.

import (
	"regexp"
	"strings"
)

// GuardSecretRes are high-confidence credential patterns. Matches are never logged.
var GuardSecretRes = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_-]{32,}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
}

// GuardProtectedPath reports why a workspace-relative path is protected from Auto-approve ("" = not protected).
func GuardProtectedPath(path string) string {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		return ""
	}
	segs := strings.Split(p, "/")
	base := segs[len(segs)-1]
	for _, s := range segs[:len(segs)-1] {
		switch s {
		case ".github", ".gitlab", ".circleci", ".buildkite", ".woodpecker":
			return "CI or automation configuration"
		case ".git", ".hg", ".svn":
			return "version control internals"
		case ".ssh", ".aws", ".gnupg", ".kube", ".docker", "secrets", ".secrets":
			return "credential store"
		}
	}
	switch base {
	case ".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml", ".travis.yml", "bitbucket-pipelines.yml", ".gitmodules", ".gitattributes":
		return "CI or automation configuration"
	case ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "cosign.key":
		return "credential file"
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return "environment file that usually holds secrets"
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".keystore"} {
		if strings.HasSuffix(base, ext) {
			return "key or certificate file"
		}
	}
	return ""
}

// AutoApproveGuard returns a fixed reason when Auto-approve must hold the call for a person, or "" when allowed.
func AutoApproveGuard(tool string, args map[string]any, validPath func(string, bool) bool) string {
	for _, k := range []string{"path", "from", "to"} {
		if v, _ := args[k].(string); v != "" {
			if why := GuardProtectedPath(v); why != "" {
				return "protected path (" + why + ")"
			}
		}
	}
	if tool == "apply_patch" {
		patch, _ := args["patch"].(string)
		files, problem := ParsePatch(patch, validPath)
		if problem != "" {
			return "the patch could not be read"
		}
		for _, f := range files {
			if why := GuardProtectedPath(f.Path()); why != "" {
				return "protected path (" + why + ")"
			}
		}
	}
	for _, k := range []string{"text", "new_text", "content", "patch"} {
		v, _ := args[k].(string)
		for _, re := range GuardSecretRes {
			if v != "" && re.MatchString(v) {
				return "the content looks like it contains a credential"
			}
		}
	}
	return ""
}
