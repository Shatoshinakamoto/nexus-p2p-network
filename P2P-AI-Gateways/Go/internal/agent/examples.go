package agent

// examples.go -- (moved from package gateway agent_examples.go by ADR-051 R-3 step 6, 2026-12-12; no behaviour change) one valid
// example call per tool: the data and the lookup. The code that adds examples to tool descriptions stays in gateway.
// Purpose: a small model copies a pattern more reliably than it reads a JSON schema (docs/features/tool-capability-plan.md).
// Security: static operator-authored data, never built from model or node text (CWE-20); the examples only help a model to
// write valid arguments, which agent_args.go still checks. Dependencies: standard library only.

// ToolExamples maps a tool name to one valid arguments object.
var ToolExamples = map[string]Map{
	"read_file":               {"path": "src/main.py"},
	"stat_file":               {"path": "README.md"},
	"file_info":               {"path": "docs/guide.pdf"},
	"extract_text":            {"path": "docs/guide.pdf"},
	"search_text":             {"query": "def parse", "path": "src"},
	"find_files":              {"pattern": "*_test.go"},
	"find_definition":         {"name": "parse_args"},
	"write_file":              {"path": "notes/todo.md", "text": "# To do\n"},
	"make_directory":          {"path": "build/out"},
	"move_path":               {"from": "old_name.py", "to": "new_name.py"},
	"delete_path":             {"path": "build/out.tmp"},
	"replace_in_file":         {"path": "src/calc.py", "old_text": "return a - b", "new_text": "return a + b"},
	"apply_patch":             {"patch": "--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n"},
	"git_blame":               {"path": "src/calc.py", "start_line": float64(1), "end_line": float64(40)},
	"git_grep":                {"pattern": "def add"},
	"diagnostics":             {"checker": "python", "path": "src"},
	"lookup_docs":             {"language": "python", "name": "json.loads"},
	"compose_check":           {"path": "docker-compose.yml"},
	"compose_up_test":         {"path": "docker-compose.yml", "check": Map{"service": "app", "command": []any{"sh", "-c", "wget -qO- http://api:8080/health"}}},
	"workspace_snapshot":      {"label": "before-refactor"},
	"workspace_restore":       {"snapshot_id": "0123456789abcdef"},
	"workspace_snapshot_drop": {"snapshot_id": "0123456789abcdef"},
	"run_command":             {"argv": []any{"python3", "-m", "pytest", "-q"}},
	"run_python":              {"code": "import glob\nprint(len(glob.glob('**/*.py', recursive=True)))"},
	"run_tests":               {"framework": "pytest"},
	"test_matrix":             {"framework": "pytest"},
	"rerun_failures":          {"framework": "pytest", "tests": []any{"tests/test_calc.py::test_add"}},
	"format_check":            {"checker": "go", "path": "cmd"},
	"git_commit":              {"message": "Fix add() to return the sum"},
	"dc_read_file":            {"path": "docs/report.pdf"},
	"dc_get_file_info":        {"path": "data/sales.xlsx"},
	"dc_search":               {"pattern": "TODO", "file_pattern": "*.py"},
	"context_search":          {"query": "where is the config loaded"},
	"context_imports":         {"path": "src/main.py"},
	"context_symbols":         {"name": "parse_args"},
	"suggest_tools":           {"task": "find where a function is defined"},
	"plan_step":               {"step": float64(1), "total": float64(3), "thought": "Read src/calc.py to see how add is written (read_file)."},
	"task_add":                {"title": "Add a test for the parser"},
	"task_update":             {"id": "t3", "status": "done"},
	"memory_put":              {"key": "api.auth", "kind": "decision", "note": "Use bearer tokens for API calls"},
	"memory_delete":           {"key": "api.auth"},
	"space_open":              {"image": "node:22-alpine", "title": "Try the server"},
	"space_exec":              {"space_id": "sp_0123456789abcdef0123456789abcdef", "command": "node server.js", "background": "web"},
	"space_write":             {"space_id": "sp_0123456789abcdef0123456789abcdef", "path": "server.js", "text": "console.log(1)\n"},
	"space_read":              {"space_id": "sp_0123456789abcdef0123456789abcdef", "path": "server.js"},
	"space_page":              {"space_id": "sp_0123456789abcdef0123456789abcdef", "port": 3000.0},
	"space_close":             {"space_id": "sp_0123456789abcdef0123456789abcdef"},
	"web_fetch":               {"url": "https://docs.python.org/3/library/json.html"},
	"web_browse":              {"url": "https://docs.python.org/3/search.html", "steps": []any{Map{"action": "click", "target": "e12"}}},
	"web_search":              {"query": "python json dump indent"},
	"docs_lookup":             {"library": "/psf/requests", "topic": "timeouts"},
	"process_start":           {"argv": []any{"python3", "-u", "-m", "http.server", "8000"}},
	"process_read":            {"proc_id": "p1", "wait_ms": float64(3000)},
	"process_write":           {"proc_id": "p1", "data": "print(1 + 1)\n"},
	"process_stop":            {"proc_id": "p1"},
}

// ToolExample returns the example call of a tool in the shape a model writes ({"name", "arguments"}), or nil.
func ToolExample(name string) Map {
	args, has := ToolExamples[name]
	if !has {
		return nil
	}
	return Map{"name": name, "arguments": args}
}
