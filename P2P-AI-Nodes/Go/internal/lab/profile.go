package lab

// profile.go -- describes the target before any tool runs (ADR-063; docs/features/offline-security-lab.md,
// "Tool selection"). The profile says which languages (GitHub Linguist names), package ecosystems (OSV names),
// infrastructure files and built binaries the target contains, so select.go can pick only the tools that apply
// and say why.
//
// Inputs and trust boundaries: the target tree is the person's own code but still untrusted data (it may be
// hostile on purpose). The profiler only lists names and reads at most a few bytes of a file's head; it never
// executes or parses the target.
//
// Security controls: bounded walk (maxScanFiles files, maxProfileBinaries magic reads, 4 KiB heads; CWE-400,
// CWE-770); symlinks are never followed and only regular files are opened (CWE-59); directories holding
// third-party code are skipped for language counts (they are not the person's code). File lists handed to tools
// are absolute paths under the target, one argv element each (no shell, CWE-78).
// Dependencies: Go standard library only.

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/labreplica"
)

const (
	// maxProfileBinaries bounds how many files have their first bytes read to spot executables.
	maxProfileBinaries = 2000
	// maxFilesPerLanguage bounds the file list kept per language (handed to tools like shellcheck).
	maxFilesPerLanguage = 500
	// maxBinariesKept bounds the binaries handed to per-binary tools (checksec).
	maxBinariesKept  = 50
	profileHeadBytes = 4096
)

// Profile is what the target contains.
type Profile struct {
	Files      int            `json:"files"`
	Languages  map[string]int `json:"languages"`  // Linguist name -> file count
	Ecosystems []string       `json:"ecosystems"` // OSV names, sorted
	IaC        []string       `json:"iac"`        // dockerfile | compose | kubernetes | terraform, sorted
	Binaries   []string       `json:"binaries"`   // ELF executables/libraries (absolute paths), at most maxBinariesKept
	// Captures are HAR recordings of the person's own web app (absolute paths, at most maxCaptures, each at most
	// labreplica.DefaultMaxBytes): the passive web checks read them and the lab can serve one as a replica.
	Captures  []string            `json:"captures"`
	Manifests map[string][]string `json:"-"` // ecosystem -> manifest file names seen (for reasons)
	byLang    map[string][]string // Linguist name -> absolute paths (bounded)
	names     []string            // every file counted in Files, as slash paths below the target
}

// extLanguage maps file extensions to GitHub Linguist language names.
var extLanguage = map[string]string{
	".go": "Go", ".py": "Python", ".pyw": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
	".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".java": "Java",
	".kt": "Kotlin", ".kts": "Kotlin", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++",
	".hpp": "C++", ".hh": "C++", ".cs": "C#", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".swift": "Swift",
	".scala": "Scala", ".sh": "Shell", ".bash": "Shell", ".ps1": "PowerShell", ".psm1": "PowerShell",
	".tf": "HCL", ".hcl": "HCL", ".lua": "Lua", ".dart": "Dart",
}

// nameLanguage maps whole file names to languages (files without a telling extension).
var nameLanguage = map[string]string{"Dockerfile": "Dockerfile", "Containerfile": "Dockerfile"}

// knownLanguage reports whether l is one of the Linguist names the profiler can produce (catalogue validation).
func knownLanguage(l string) bool {
	for _, v := range extLanguage {
		if v == l {
			return true
		}
	}
	for _, v := range nameLanguage {
		if v == l {
			return true
		}
	}
	return false
}

// manifestEcosystem maps package manifest / lock file names to OSV ecosystem names.
var manifestEcosystem = map[string]string{
	"go.mod": "Go", "go.sum": "Go", "requirements.txt": "PyPI", "pyproject.toml": "PyPI", "Pipfile": "PyPI",
	"Pipfile.lock": "PyPI", "poetry.lock": "PyPI", "setup.py": "PyPI", "uv.lock": "PyPI", "package.json": "npm",
	"package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm", "Cargo.toml": "crates.io",
	"Cargo.lock": "crates.io", "pom.xml": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven",
	"Gemfile": "RubyGems", "Gemfile.lock": "RubyGems", "composer.json": "Packagist", "composer.lock": "Packagist",
	"packages.config": "NuGet", "packages.lock.json": "NuGet",
}

// thirdPartyDir names directories whose content is dependencies or VCS data, not the person's code. Unlike
// skipDir (scan.go), build output folders (target, dist, build) are walked here, because that is where the
// person's own binaries are.
var thirdPartyDir = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true,
	"venv": true, "__pycache__": true}

// ProfileTarget walks target and returns its profile.
func ProfileTarget(target string) Profile {
	p := Profile{Languages: map[string]int{}, Manifests: map[string][]string{}, byLang: map[string][]string{}}
	eco, iac := map[string]bool{}, map[string]bool{}
	reads := 0
	_ = filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if p.Files >= maxScanFiles {
			return filepath.SkipAll
		}
		if info.IsDir() {
			if path != target && thirdPartyDir[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		// SECURITY: never follow a symlink and open regular files only (CWE-59).
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil
		}
		p.Files++
		p.names = append(p.names, filepath.ToSlash(relOrDot(target, path)))
		name := info.Name()
		inBuild := underBuildDir(target, path)
		if e, ok := manifestEcosystem[name]; ok && !inBuild {
			eco[e] = true
			if len(p.Manifests[e]) < 5 {
				p.Manifests[e] = append(p.Manifests[e], name)
			}
		}
		lang := nameLanguage[name]
		if lang == "" {
			lang = extLanguage[strings.ToLower(filepath.Ext(name))]
		}
		if lang != "" && !inBuild {
			p.Languages[lang]++
			if len(p.byLang[lang]) < maxFilesPerLanguage {
				p.byLang[lang] = append(p.byLang[lang], path)
			}
		}
		switch {
		case strings.EqualFold(filepath.Ext(name), ".har"):
			// SECURITY: bounded count and size; the loader re-checks the size while reading (CWE-400).
			if len(p.Captures) < maxCaptures && info.Size() <= labreplica.DefaultMaxBytes {
				p.Captures = append(p.Captures, path)
			}
		case lang == "Dockerfile":
			iac["dockerfile"] = true
		case lang == "HCL" && strings.HasSuffix(name, ".tf"):
			iac["terraform"] = true
		case isComposeName(name):
			iac["compose"] = true
		case (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) && reads < maxProfileBinaries:
			reads++
			if looksLikeKubernetes(target, relOrDot(target, path)) {
				iac["kubernetes"] = true
			}
		case lang == "" && maybeBinary(name, info.Mode()) && reads < maxProfileBinaries && info.Size() >= 4 &&
			len(p.Binaries) < maxBinariesKept:
			// Only extension-less, library-like or executable-bit files are worth reading the magic of.
			reads++
			if isELF(target, relOrDot(target, path)) {
				p.Binaries = append(p.Binaries, path)
			}
		}
		return nil
	})
	p.Ecosystems = sortedKeys(eco)
	p.IaC = sortedKeys(iac)
	return p
}

// FilesOf returns the (bounded) absolute paths of the target's files in language lang.
func (p Profile) FilesOf(lang string) []string { return append([]string(nil), p.byLang[lang]...) }

// underBuildDir reports whether path sits under a build-output folder (counted for binaries only).
func underBuildDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "target" || part == "dist" || part == "build" {
			return true
		}
	}
	return false
}

// maybeBinary narrows which files get their magic read: no extension, a library/binary extension, or an
// executable permission bit.
func maybeBinary(name string, mode os.FileMode) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case "", ".so", ".bin", ".out", ".elf":
		return true
	}
	return mode&0o111 != 0
}

func isComposeName(n string) bool {
	switch n {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return true
	}
	return false
}

// readHead returns at most n bytes from the start of rel, a path below dir (bounded read, CWE-400).
//
// SECURITY: os.OpenInRoot refuses "..", absolute paths and links that lead out of dir, also when the file is
// swapped for a link between the walk and this read (CWE-22, CWE-59, CWE-367).
func readHead(dir, rel string, n int) []byte {
	f, err := os.OpenInRoot(dir, rel)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, int64(n)))
	return b
}

// isELF checks the 4-byte ELF magic. PE and Mach-O are not checked by the Linux hardening tools in this image.
func isELF(dir, rel string) bool { return bytes.HasPrefix(readHead(dir, rel, 4), []byte("\x7fELF")) }

// looksLikeKubernetes reports whether a YAML file's head has both top-level apiVersion: and kind: keys.
func looksLikeKubernetes(dir, rel string) bool {
	head := readHead(dir, rel, profileHeadBytes)
	var api, kind bool
	for _, line := range bytes.Split(head, []byte("\n")) {
		api = api || bytes.HasPrefix(line, []byte("apiVersion:"))
		kind = kind || bytes.HasPrefix(line, []byte("kind:"))
	}
	return api && kind
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
