package gateway

// docs_tools.go -- the `offline-docs` sandbox toolkit (0.1.0): one tool, `lookup_docs`, that reads the reference
// documentation of a Python or Go name from what the sandbox image already has, without the internet.
//
// Purpose (docs/features/tool-capability-plan.md, item 13; asked for by the Autopilot thread): small models guess
// library signatures ("json.loads(text, strict)") and then fail on the error. The interpreters in the dev images carry
// their own documentation: Python's pydoc for the standard library and the packages installed in the image, and
// `go doc` for the Go standard library and the project's own Go packages. One call returns the signature and the
// text, so the model can check before it writes. Guide: docs/features/offline-docs.md.
//
// Inputs: {language, name, cwd?, offset?} from a caller or a model (untrusted). The gateway turns them into ONE fixed
// command: python3 -I running the fixed program of that language (docsProgram) with the language, the name and the
// offset as separate arguments. Output: the program prints one line, `LOOKUP {json}`; parseLookupDocs keeps the known
// fields, each checked and bounded.
//
// SECURITY:
//   - Fixed program (ExecFixed, read class, no approval; the exec policy and the role still apply): the caller
//     chooses a language from an allow-list and a name that must match that language's identifier pattern, passed
//     as arguments, never through a shell and never into the program text (CWE-78, CWE-88, CWE-94).
//   - No project code runs. Python: the program removes the workspace from the import path and refuses a name whose
//     module is a file of the workspace before anything is imported (only the standard library and packages of the
//     image can be imported). Go: `go doc` parses source only and runs with GOPROXY=off, GOTOOLCHAIN=local and
//     GOFLAGS cleared, so nothing is downloaded or built (the sandbox has no network anyway). A name can never be read
//     as a flag: Go names start with a letter, digit or underscore and follow "--".
//   - Bounded (CWE-400): at most 6000 characters of text per call (page with offset), 20 s for `go doc`, the sandbox
//     runner's own time, memory and output limits.
//   - The text is untrusted (a docstring of an installed package can say anything): bounded, marked untrusted with
//     the rest of the result, never used as instructions (OWASP LLM01).
//
// Dependencies: none new. python3 is in every sandbox image; go is used when present.

import (
	"encoding/json"
	"regexp"
	"strings"
)

const (
	offlineDocsVersion = "0.1.0"
	// docsMaxChars is the most text one call returns; the tool result also carries the program's raw output, so
	// both fit an agent run's 48 KiB tool result.
	docsMaxChars = 6000
	// docsMaxOffset bounds the paging offset.
	docsMaxOffset = 1 << 20
)

// docsLanguages is the allow-list of languages, sorted.
var docsLanguages = []string{"go", "python"}

var (
	// docsPyNameRe: a dotted Python name, for example json.loads or collections.OrderedDict.move_to_end.
	docsPyNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,7}$`)
	// docsGoNameRe: what `go doc` takes: a package path, optionally with a symbol and a method (encoding/json,
	// json.Marshal, net/http.Client.Do, ./internal/store.Open). It never starts with "-" or "/".
	docsGoNameRe = regexp.MustCompile(`^(?:\./)?[A-Za-z0-9_][A-Za-z0-9_.\-/]{0,199}$`)
)

// The programs (Python 3.9+, standard library only). argv: language, name, offset. Each is sent as ONE argv entry
// (python3 -I -c <program>), so each stays under the runner's 4096 bytes (TestDocsProgramsFitTheRunner).
//
// SECURITY: constants of the gateway, chosen by an allow-listed name; nothing from the caller is put into them.

// docsHead: arguments, the result and its printer. The text is paged by offset and cut to MAX characters.
const docsHead = `
import json, os, sys
lang, name, offset = sys.argv[1], sys.argv[2], int(sys.argv[3])
MAX = 6000
res = {"language": lang, "name": name, "found": False}

def done(text=None):
    if text is not None:
        res["found"] = True
        res["total_chars"] = len(text)
        res["offset"] = offset
        res["text"] = text[offset:offset + MAX]
        res["truncated"] = len(text) > offset + MAX
    print("LOOKUP " + json.dumps(res, ensure_ascii=True))
    sys.exit(0)
`

// docsParts holds the program body of each language.
var docsParts = map[string]string{
	// python: pydoc of a name from the standard library, the builtins or a package installed in the image.
	// SECURITY: the workspace (the current folder) is removed from the import path, and a module found inside it is
	// refused before it is imported, so no project code runs (CWE-94).
	"python": `
import builtins, importlib, importlib.util, inspect, pydoc, sysconfig
cwd = os.path.normcase(os.path.realpath(os.getcwd()))
inside = lambda p: p and (os.path.normcase(os.path.realpath(p)) == cwd or os.path.normcase(os.path.realpath(p)).startswith(cwd + os.sep))
sys.path[:] = [p for p in sys.path if p and not inside(p)]
parts = name.split(".")
obj = None
try:
    spec = importlib.util.find_spec(parts[0])
except (ImportError, ValueError):
    spec = None
if spec is not None:
    places = [spec.origin] if spec.origin not in (None, "built-in", "frozen") else []
    places += list(spec.submodule_search_locations or [])
    if any(inside(p) for p in places):
        res["error"] = "project_module"
        done()
    obj, i = None, 1
    try:
        obj = importlib.import_module(parts[0])
        while i < len(parts):
            try:
                obj = importlib.import_module(".".join(parts[:i + 1]))
            except ImportError:
                break
            i += 1
    except Exception:
        res["error"] = "import_failed"
        done()
    rest = parts[i:]
elif hasattr(builtins, parts[0]):
    obj, rest = getattr(builtins, parts[0]), parts[1:]
else:
    res["error"] = "not_found"
    done()
for a in rest:
    if not hasattr(obj, a):
        res["error"] = "not_found"
        done()
    obj = getattr(obj, a)
res["kind"] = ("module" if inspect.ismodule(obj) else "class" if inspect.isclass(obj)
    else "function" if callable(obj) else "value")
try:
    res["signature"] = (name.split(".")[-1] + str(inspect.signature(obj)))[:500]
except (TypeError, ValueError):
    pass
f = getattr(inspect.getmodule(obj), "__file__", None) or ""
std = os.path.normcase(os.path.realpath(sysconfig.get_paths()["stdlib"]))
res["source"] = "builtin" if not f else ("stdlib" if os.path.normcase(os.path.realpath(f)).startswith(std + os.sep) and "-packages" not in f else "installed")
done(pydoc.render_doc(obj, "%s", renderer=pydoc.plaintext))
`,
	// go: go doc for the standard library or a package of the project, offline.
	"go": `
import shutil, subprocess
go_bin = shutil.which("go")
if not go_bin:
    res["error"] = "missing"
    done()
env = dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", GOTELEMETRY="off", GOFLAGS="", CGO_ENABLED="0")
try:
    p = subprocess.run([go_bin, "doc", "--", name], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, env=env)
except subprocess.TimeoutExpired:
    res["error"] = "timeout"
    done()
if p.returncode != 0 or not p.stdout.strip():
    res["error"] = "not_found"
    done()
lines = [x for x in p.stdout.split("\n") if x.strip()]
if lines and lines[0].startswith("package ") and "." in name.rsplit("/", 1)[-1]:
    lines = lines[1:]
first = lines[0] if lines else ""
res["kind"] = ("package" if first.startswith("package ") else "function" if first.startswith("func ")
    else "type" if first.startswith("type ") else "value")
res["source"] = "go"
done(p.stdout)
`,
}

// docsProgram returns the program for one allow-listed language, or "" for any other.
//
// SECURITY: the language selects a constant; nothing from the caller is put into the program text (CWE-94).
func docsProgram(lang string) string {
	body, known := docsParts[lang]
	if !known {
		return ""
	}
	return docsHead + body
}

func init() {
	toolkitVersions["offline-docs"] = offlineDocsVersion
	spec := sandboxToolSpec{
		tool: workspaceTool{Name: "lookup_docs", Toolkit: "offline-docs", PathArgs: []string{"cwd"}, RootOK: map[string]bool{"cwd": true},
			Desc: "Read the reference documentation of a Python or Go name, offline, from the sandbox image: the signature and the " +
				"help text of a standard library function, class or module, a package installed in the image, or (Go) a " +
				"package of the project. Use it before you call a library function you are not sure about (read only).",
			Params: Map{"type": "object", "additionalProperties": false, "required": []string{"language", "name"}, "properties": Map{
				"language": Map{"type": "string", "enum": docsLanguages, "description": "python or go."},
				"name": Map{"type": "string", "minLength": 1, "maxLength": 200,
					"description": "Python: a dotted name such as json.loads or str.split. Go: a package or symbol such as encoding/json.Marshal or ./internal/store.Open."},
				"cwd":    Map{"type": "string", "maxLength": 4096, "description": "Folder to run in, relative to the workspace root (Go: the module that holds a project package); empty for the root."},
				"offset": Map{"type": "integer", "minimum": 0, "maximum": docsMaxOffset, "description": "First character of the text to return, to read a long page in parts (default 0)."},
			}}},
		args:  map[string]bool{"language": true, "name": true, "cwd": true, "offset": true},
		build: buildLookupDocs,
	}
	// SECURITY: one fixed, read-only program chosen by the gateway: no approval, no caller-chosen program.
	spec.tool.Kind, spec.tool.Exec, spec.tool.ExecFixed = toolKindSandbox, true, true
	sandboxTools[spec.tool.Name] = spec
	workspaceTools[spec.tool.Name] = spec.tool
}

// buildLookupDocs: lookup_docs {language, name, cwd?, offset?}.
//
// SECURITY: the language must be on the allow-list and the name must match that language's pattern; both are
// passed as their own arguments after the program (never interpolated into it, CWE-78, CWE-94).
func buildLookupDocs(args Map) (sandboxStep, *apiErr) {
	lang, _ := args["language"].(string)
	name, _ := args["name"].(string)
	switch lang {
	case "python":
		if !docsPyNameRe.MatchString(name) {
			return sandboxStep{}, badToolArg("name must be a dotted Python name such as json.loads")
		}
	case "go":
		if !docsGoNameRe.MatchString(name) || strings.Contains(name, "..") || strings.Contains(name, "//") {
			return sandboxStep{}, badToolArg("name must be a Go package or symbol such as encoding/json.Marshal")
		}
	default:
		return sandboxStep{}, badToolArg("language must be one of " + strings.Join(docsLanguages, ", "))
	}
	offset := 0
	if v, present := args["offset"]; present && v != nil {
		f, isNum := v.(float64)
		if !isNum || f != float64(int(f)) || f < 0 || f > docsMaxOffset {
			return sandboxStep{}, badToolArg("offset must be a whole number from 0 to 1048576")
		}
		offset = int(f)
	}
	cwd, e := toolCwd(args)
	if e != nil {
		return sandboxStep{}, e
	}
	// -I: isolated mode, so no PYTHON* variables and no user site; the program also drops the workspace itself.
	return sandboxStep{argv: []string{"python3", "-I", "-c", docsProgram(lang), lang, name, itoa(offset)}, cwd: cwd,
		env: Map{"PYTHONDONTWRITEBYTECODE": "1"}}, nil
}

// docsKinds, docsSources and docsErrors are the values parseLookupDocs keeps.
var (
	docsKinds   = map[string]bool{"module": true, "class": true, "function": true, "value": true, "package": true, "type": true}
	docsSources = map[string]bool{"builtin": true, "stdlib": true, "installed": true, "go": true}
	docsErrors  = map[string]bool{"not_found": true, "project_module": true, "import_failed": true, "missing": true, "timeout": true}
)

// parseLookupDocs reads the program's `LOOKUP {json}` line into the tool result, or nil when there is none (the
// program did not finish), so a half answer is never shown as "not found".
//
// SECURITY: the output is untrusted (docstrings, and a runner that could misbehave): only known fields are kept, each
// type-checked, enumerated or bounded; text is cut to docsMaxChars UTF-8-safely (CWE-20, CWE-400).
func parseLookupDocs(stdout string) Map {
	var raw map[string]any
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, "LOOKUP {") || len(line) > 64<<10 {
			continue
		}
		if json.Unmarshal([]byte(line[len("LOOKUP "):]), &raw) == nil {
			break
		}
		raw = nil
	}
	if raw == nil {
		return nil
	}
	found, _ := raw["found"].(bool)
	out := Map{"found": found}
	if l, _ := raw["language"].(string); l == "python" || l == "go" {
		out["language"] = l
	}
	if n, _ := raw["name"].(string); len(n) <= 200 {
		out["name"] = n
	}
	for key, allowed := range map[string]map[string]bool{"kind": docsKinds, "source": docsSources, "error": docsErrors} {
		if v, _ := raw[key].(string); allowed[v] {
			out[key] = v
		}
	}
	if s, _ := raw["signature"].(string); s != "" {
		out["signature"], _ = capUTF8(s, 500)
	}
	if found {
		text, _ := raw["text"].(string)
		text, cut := capUTF8(text, docsMaxChars*4) // characters can be up to 4 bytes
		out["text"] = text
		truncated, _ := raw["truncated"].(bool)
		out["truncated"] = truncated || cut
		for _, k := range []string{"total_chars", "offset"} {
			if f, isNum := raw[k].(float64); isNum && f >= 0 && f <= 1<<30 && f == float64(int(f)) {
				out[k] = int(f)
			}
		}
	}
	return out
}
