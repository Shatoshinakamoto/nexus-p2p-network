// Package uploads implements resumable, quota-bounded upload sessions for the Go gateway
// (docs/GO_FILE_AGENT_HERMES_API.md section 4, docs/features/upload-sessions.md).
//
// This file holds the file-type policy: an allow-list of file extensions, each bound to
// the content types that byte sniffing must agree with. Office and OpenDocument files also
// get a whole-file structure check (documents.go).
//
// Inputs: a client-supplied (already sanitized) display filename and the first bytes of
// the assembled file (and, for documents, the whole file). Output: the canonical media type
// to store, or ErrType.
//
// SECURITY:
//   - Allow-list, not deny-list (CLAUDE.md section 3, OWASP ASVS V12.1, CWE-434). An
//     extension the table does not know can never be enabled by configuration.
//   - The extension alone is never trusted: net/http's content sniffer (WHATWG MIME
//     sniffing) must agree, so a PE/ELF binary renamed to .txt or an HTML page renamed to
//     .png is refused (CWE-434, CWE-646).
//   - HTML, SVG, XML and macro-enabled office formats (docm, xlsm, pptm, legacy doc/xls/ppt)
//     are deliberately absent. Files are always served as attachments with nosniff, but
//     leaving active content out removes the stored-XSS path entirely if a future client ever
//     renders a file inline (CWE-79).
//   - docx, xlsx, pptx, odt, ods and odp are accepted only through CheckFile, which proves
//     the archive is that document and holds no macros, ActiveX, OLE objects or external
//     content (documents.go). Check alone refuses them, so a caller that has only the first
//     bytes can never store one unchecked (fail closed).
//
// Dependencies: Go standard library only (net/http for DetectContentType).
package uploads

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
)

// typeRule binds one extension to the sniffed type it must match and the media type stored.
type typeRule struct {
	// sniff is the media type (without parameters) http.DetectContentType must return.
	sniff string
	// canonical is the media type recorded for the file and sent on download.
	canonical string
}

// knownTypes is the complete set of extensions this gateway can ever accept. Text and
// source files sniff as text/plain (the sniffer has no JSON/CSV/Markdown signature), which
// still proves the bytes are text and not a binary in disguise.
var knownTypes = map[string]typeRule{
	".txt":   {"text/plain", "text/plain; charset=utf-8"},
	".md":    {"text/plain", "text/markdown; charset=utf-8"},
	".csv":   {"text/plain", "text/csv; charset=utf-8"},
	".tsv":   {"text/plain", "text/tab-separated-values; charset=utf-8"},
	".json":  {"text/plain", "application/json"},
	".jsonl": {"text/plain", "application/jsonl"},
	".yaml":  {"text/plain", "application/yaml"},
	".yml":   {"text/plain", "application/yaml"},
	".toml":  {"text/plain", "application/toml"},
	".mod":   {"text/plain", "text/plain; charset=utf-8"}, // go.mod, so the project's Go dependencies can be listed (context_deps)
	".ini":   {"text/plain", "text/plain; charset=utf-8"},
	".log":   {"text/plain", "text/plain; charset=utf-8"},
	".py":    {"text/plain", "text/x-python; charset=utf-8"},
	".go":    {"text/plain", "text/x-go; charset=utf-8"},
	".rs":    {"text/plain", "text/x-rust; charset=utf-8"},
	".js":    {"text/plain", "text/plain; charset=utf-8"}, // never served as JavaScript
	".ts":    {"text/plain", "text/plain; charset=utf-8"},
	".c":     {"text/plain", "text/x-c; charset=utf-8"},
	".h":     {"text/plain", "text/x-c; charset=utf-8"},
	".cpp":   {"text/plain", "text/x-c++; charset=utf-8"},
	".hpp":   {"text/plain", "text/x-c++; charset=utf-8"},
	".java":  {"text/plain", "text/x-java; charset=utf-8"},
	".pdf":   {"application/pdf", "application/pdf"},
	".png":   {"image/png", "image/png"},
	".jpg":   {"image/jpeg", "image/jpeg"},
	".jpeg":  {"image/jpeg", "image/jpeg"},
	".gif":   {"image/gif", "image/gif"},
	".webp":  {"image/webp", "image/webp"},
	// Recordings, as input of media tool jobs. An MP3 needs its ID3 tag to be recognised.
	".wav": {"audio/wave", "audio/wav"},
	".mp3": {"audio/mpeg", "audio/mpeg"},
	".zip": {"application/zip", "application/zip"},
	// Office Open XML and OpenDocument: ZIP archives, checked whole by CheckFile (docRules).
	".docx": {"application/zip", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
	".xlsx": {"application/zip", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
	".pptx": {"application/zip", "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
	".odt":  {"application/zip", "application/vnd.oasis.opendocument.text"},
	".ods":  {"application/zip", "application/vnd.oasis.opendocument.spreadsheet"},
	".odp":  {"application/zip", "application/vnd.oasis.opendocument.presentation"},
}

// moreSource are further source, patch and infrastructure files (AUDIT-SEC-12, 2026-12-26), so that kernel patches,
// contracts, firmware, hardware and infrastructure code can be checked in the offline lab.
//
// SECURITY: they must sniff as text and are always stored and sent as text/plain, an attachment with nosniff, so no
// browser runs them (CWE-79, CWE-434). HTML, XML, SVG and template files stay out, and so do scripts that a click or a
// web server can start (shell, batch, PowerShell, PHP, Perl).
var moreSource = []string{".asm", ".cc", ".cjs", ".clj", ".cmake", ".conf", ".cs", ".cxx", ".dart", ".diff",
	".dts", ".dtsi", ".ex", ".exs", ".f90", ".gradle", ".graphql", ".hcl", ".hs", ".hxx", ".ino", ".jl", ".jsx", ".kt", ".kts",
	".ld", ".lua", ".m", ".mjs", ".mk", ".ml", ".move", ".nft", ".nim", ".nix", ".patch", ".proto", ".r",
	".rb", ".rules", ".s", ".scala", ".service", ".sol", ".sql", ".sv", ".swift", ".tf", ".tsx", ".v", ".vhd", ".vhdl",
	".vy", ".zig"}

func init() {
	for _, ext := range moreSource {
		knownTypes[ext] = typeRule{"text/plain", "text/plain; charset=utf-8"}
	}
}

// KnownExtensions lists every extension the policy table supports, sorted.
func KnownExtensions() []string {
	out := make([]string, 0, len(knownTypes))
	for ext := range knownTypes {
		out = append(out, ext)
	}
	sort.Strings(out)
	return out
}

// Policy is an immutable extension allow-list. The zero value refuses everything.
type Policy struct {
	allowed map[string]typeRule
}

// NewPolicy builds a policy from extensions such as ".txt" or "pdf".
//
// Parameters: exts — extensions to enable; empty enables every known extension.
// Returns an error naming the first extension the built-in table does not know.
//
// SECURITY: configuration can only narrow the built-in table, never widen it, so a typo or
// a malicious environment variable cannot enable an unvetted type (deny by default).
func NewPolicy(exts []string) (*Policy, error) {
	p := &Policy{allowed: map[string]typeRule{}}
	if len(exts) == 0 {
		for ext, rule := range knownTypes {
			p.allowed[ext] = rule
		}
		return p, nil
	}
	for _, raw := range exts {
		ext := strings.ToLower(strings.TrimSpace(raw))
		if ext == "" {
			continue
		}
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		rule, ok := knownTypes[ext]
		if !ok {
			return nil, fmt.Errorf("unsupported upload extension %q (supported: %s)", ext, strings.Join(KnownExtensions(), ","))
		}
		p.allowed[ext] = rule
	}
	if len(p.allowed) == 0 {
		return nil, fmt.Errorf("upload extension allow-list is empty")
	}
	return p, nil
}

// Extensions returns the enabled extensions, sorted (for documentation and /v1/capabilities).
func (p *Policy) Extensions() []string {
	out := make([]string, 0, len(p.allowed))
	for ext := range p.allowed {
		out = append(out, ext)
	}
	sort.Strings(out)
	return out
}

// AllowsName reports whether filename's extension is enabled. Used to refuse an upload
// session at creation time, before any bytes are transferred.
func (p *Policy) AllowsName(filename string) bool {
	_, ok := p.allowed[strings.ToLower(path.Ext(filename))]
	return ok
}

// Check validates a file's type from its name and leading bytes.
//
// Parameters: filename — sanitized display name; head — the first bytes of the content
// (http.DetectContentType reads at most 512).
// Returns the canonical media type, or an error wrapping ErrType.
//
// SECURITY: both the extension and the sniffed content must match the same allow-list
// rule (CWE-434). An empty head sniffs as text/plain and is accepted only for text types.
// Document types (docx, odt, ...) are refused here: they need CheckFile, which sees the whole
// file (fail closed for callers that have only the first bytes).
func (p *Policy) Check(filename string, head []byte) (string, error) {
	ext := strings.ToLower(path.Ext(filename))
	if _, doc := docRules[ext]; doc {
		return "", fmt.Errorf("%w: %s files need the whole-file check", ErrType, ext)
	}
	return p.checkHead(ext, head)
}

// checkHead applies the extension and sniffing rule to the first bytes of a file.
func (p *Policy) checkHead(ext string, head []byte) (string, error) {
	rule, ok := p.allowed[ext]
	if !ok {
		return "", fmt.Errorf("%w: extension %q is not allowed", ErrType, ext)
	}
	sniffed := http.DetectContentType(head)
	base, _, _ := strings.Cut(sniffed, ";")
	if strings.TrimSpace(base) != rule.sniff {
		// SECURITY: do not echo the sniffed type back verbatim beyond its base name; it is
		// a fixed string from the standard library, so it is safe to include.
		return "", fmt.Errorf("%w: content looks like %s, not %s", ErrType, strings.TrimSpace(base), ext)
	}
	return rule.canonical, nil
}

// CheckFile validates a file's type from its name, its first bytes and, for Office and
// OpenDocument files, the whole file.
//
// Parameters: filename — sanitized display name; head — the first bytes of the content;
// ra and size — the whole content (read only for document types).
// Returns the canonical media type, or an error wrapping ErrType.
//
// SECURITY: the same allow-list as Check, plus the document structure and active-content
// checks of documents.go (CWE-434, CWE-829, CWE-409).
func (p *Policy) CheckFile(filename string, head []byte, ra io.ReaderAt, size int64) (string, error) {
	ext := strings.ToLower(path.Ext(filename))
	media, err := p.checkHead(ext, head)
	if err != nil {
		return "", err
	}
	if _, doc := docRules[ext]; doc {
		if err := checkDocument(ext, ra, size); err != nil {
			return "", err
		}
	}
	return media, nil
}

// CheckPath is CheckFile for a file on disk; the file is opened only for document types.
func (p *Policy) CheckPath(filename string, head []byte, name string) (string, error) {
	ext := strings.ToLower(path.Ext(filename))
	if _, doc := docRules[ext]; !doc {
		return p.checkHead(ext, head)
	}
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	return p.CheckFile(filename, head, f, st.Size())
}
