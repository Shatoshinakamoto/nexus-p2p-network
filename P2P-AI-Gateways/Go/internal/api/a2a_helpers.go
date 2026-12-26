// a2a_helpers.go -- pure A2A protocol validation, URL, and HTTP status-mapping helpers
// (moved from package gateway a2a.go by ADR-051 R-3, PRC-F-28c, 2026-12-25; no behaviour change).
//
// Security controls:
//   - CWE-74: PrintableText rejects control and invisible bidi/zero-width format characters.
//   - CWE-319: A2ABaseURL enforces https URLs with no userinfo, query, fragment, or opaque form.
//
// Dependencies: Go standard library only.
package api

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// A2A error codes of the JSON-RPC binding (spec section 5.4).
const (
	A2AErrParse             = -32700
	A2AErrInvalidRequest    = -32600
	A2AErrMethodNotFound    = -32601
	A2AErrInvalidParams     = -32602
	A2AErrInternal          = -32603
	A2AErrTaskNotFound      = -32001
	A2AErrTaskNotCancelable = -32002
	A2AErrPushNotSupported  = -32003
	A2AErrUnsupportedOp     = -32004
	A2AErrContentType       = -32005
	A2AErrExtendedCard      = -32007
	A2AErrVersion           = -32009
)

// A2AIDRe allows message and context ids a client chooses: printable, no spaces, at most 128 bytes.
var A2AIDRe = regexp.MustCompile(`^[A-Za-z0-9._:@/+=-]{1,128}$`)

// A2AHTTP maps a JSON-RPC A2A error code to its HTTP status, gRPC status name, and ErrorInfo reason.
func A2AHTTP(code int) (int, string, string) {
	switch code {
	case A2AErrTaskNotFound:
		return 404, "NOT_FOUND", "TASK_NOT_FOUND"
	case A2AErrTaskNotCancelable:
		return 409, "FAILED_PRECONDITION", "TASK_NOT_CANCELABLE"
	case A2AErrPushNotSupported:
		return 400, "UNIMPLEMENTED", "PUSH_NOTIFICATION_NOT_SUPPORTED"
	case A2AErrUnsupportedOp:
		return 400, "UNIMPLEMENTED", "UNSUPPORTED_OPERATION"
	case A2AErrContentType:
		return 415, "INVALID_ARGUMENT", "CONTENT_TYPE_NOT_SUPPORTED"
	case A2AErrExtendedCard:
		return 400, "FAILED_PRECONDITION", "EXTENDED_AGENT_CARD_NOT_CONFIGURED"
	case A2AErrVersion:
		return 400, "UNIMPLEMENTED", "VERSION_NOT_SUPPORTED"
	case A2AErrInternal:
		return 500, "INTERNAL", ""
	}
	return 400, "INVALID_ARGUMENT", ""
}

// PrintableText reports whether s has no control or invisible format characters (CWE-74).
func PrintableText(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			return false
		}
	}
	return true
}

// A2ABaseURL validates GATEWAY_A2A_PUBLIC_URL (https, host, no user info, query, fragment, or opaque path).
func A2ABaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("GATEWAY_A2A_PUBLIC_URL must be an https URL with a host and no user info, query or fragment")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}
