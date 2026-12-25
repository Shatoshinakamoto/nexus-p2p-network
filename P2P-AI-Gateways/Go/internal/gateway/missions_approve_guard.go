// missions_approve_guard.go -- the guard in front of Autopilot's EXPERIMENTAL Auto-approve.
//
// Purpose: Auto-approve lets the gateway approve an agent run's writes and commands without a person. That is acceptable
// for ordinary source files, but not for the places where one bad write turns into code execution outside the sandbox or
// into a leaked credential. This guard decides, per waiting call, whether Auto-approve may approve it. A call it holds is
// NOT rejected: it stays pending and a person approves or rejects it as without Auto-approve (after branch protection and
// CODEOWNERS rules, and push protection for secrets).
//
// Inputs / trust boundary: the tool name and arguments come from a model (untrusted). The guard only reads them; it never
// logs or returns argument content, so a credential a model wrote does not reach logs or events (CWE-532).
// Security controls: deny-list of protected paths (CI and automation, VCS internals, credential stores and key files) and
// high-confidence credential patterns in the text a call writes (CWE-798, CWE-522; OWASP LLM06 excessive agency; NIST
// AC-3, AC-6, CM-5). Patterns are Go regexp (RE2, linear time: no ReDoS, CWE-1333) on text already bounded by the tool
// schema. On by default; GATEWAY_AUTOPILOT_AUTO_APPROVE_GUARD=false turns it off (INSECURE, throw-away stacks only).
// Dependencies: standard library only.
package gateway

import (
	"regexp"
	"strings"
)

// guardSecretRes are credential shapes with a very low false-positive rate. SECURITY: matches are never logged.
var guardSecretRes = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),                                               // AWS access key id
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),                                     // GitHub tokens
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`),                                   // GitHub fine-grained token
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),                                   // Slack tokens
	regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_-]{32,}\b`),                             // API keys of model providers
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),                                          // Google API key
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), // JWT
}

// guardProtectedPath reports why a workspace-relative path is protected from Auto-approve ("" = not protected).
// It compares lower-cased path segments and base names against fixed lists; it does not touch the file system.
func guardProtectedPath(path string) string {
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

// autoApproveGuard returns a short, fixed reason when Auto-approve must leave this call to a person, or "" when it may
// approve it. tool and args are the waiting call. The reason never contains argument content.
func autoApproveGuard(tool string, args Map) string {
	for _, k := range []string{"path", "from", "to"} {
		if v, _ := args[k].(string); v != "" {
			if why := guardProtectedPath(v); why != "" {
				return "protected path (" + why + ")"
			}
		}
	}
	if tool == "apply_patch" {
		// The paths of a patch are inside its text (patch_tools.go): every file it names is checked like a path
		// argument. SECURITY: a patch that cannot be read is held, never approved unread (fail closed).
		patch, _ := args["patch"].(string)
		files, problem := parsePatch(patch)
		if problem != "" {
			return "the patch could not be read"
		}
		for _, f := range files {
			if why := guardProtectedPath(f.Path()); why != "" {
				return "protected path (" + why + ")"
			}
		}
	}
	for _, k := range []string{"text", "new_text", "content", "patch"} {
		v, _ := args[k].(string)
		for _, re := range guardSecretRes {
			if v != "" && re.MatchString(v) {
				return "the content looks like it contains a credential"
			}
		}
	}
	return ""
}
