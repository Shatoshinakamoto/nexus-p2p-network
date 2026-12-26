/**
 * File: site/tools/lib/api.mjs
 * Purpose: Extract the live HTTP API reference for P2P-AI directly from the Go
 *          gateway, accounts, and federation hub source files so the public
 *          API pages stay synchronized with the real routers:
 *            - `gateway`    (port 8080): `P2P-AI-Gateways/Go/internal/gateway/*.go`
 *            - `accounts`   (port 8081): `P2P-AI-Gateways/Go/internal/accounts/*.go`
 *            - `federation` (port 8082): `P2P-AI-Gateways/Go/internal/gateway/federation_hub.go`
 *
 * Inputs:  Go source files under `P2P-AI-Gateways/Go/internal/{gateway,accounts}/`
 *          (read only) and optional fallback descriptions JSON.
 * Outputs: `{ services, counts }` consumed by `build.mjs`, `apipages.mjs`, and `gen.mjs`.
 *
 * Trust boundary: inputs are repository Go source files parsed strictly as text;
 *          no Go code is compiled or executed. Captured doc comments pass through
 *          `scrubText()` so no local path, email or credential enters public HTML.
 *
 * Security controls:
 *   - CWE-22 (Path Traversal): only fixed directories below the repository root are read.
 *   - CWE-1333 (ReDoS): line-oriented lexical scanning with linear, non-backtracking
 *     regular expressions.
 *   - CWE-200 / CWE-532: doc comments are scrubbed through `scrubText()`; routes under
 *     `/v1/admin/`, `/admin`, `/metrics`, `/v1/hub/`, or wrapped by `withAdmin`/`withHub`
 *     are accurately flagged as management/admin routes (CWE-306 documentation drift).
 *
 * Dependencies: Node standard library (`fs`, `path`), `./scrub.mjs`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { scrubText } from './scrub.mjs';

/** Non-routing helper files under internal/gateway whose switch statements inspect paths for policy/metrics only. */
const SKIP_GATEWAY_FILES = new Set([
  'accounts_accept.go',
  'metrics.go',
  'federation_hub.go', // parsed separately as the federation hub service
]);

/** Map Go `http.Method*` constants to HTTP verbs. */
const GO_METHOD_MAP = {
  MethodGet: 'GET',
  MethodPost: 'POST',
  MethodPut: 'PUT',
  MethodPatch: 'PATCH',
  MethodDelete: 'DELETE',
  MethodHead: 'HEAD',
  MethodOptions: 'OPTIONS',
};

/**
 * Resolve Go compiled path regex variable names to clean documented route templates.
 * Each entry mirrors the exact `regexp.MustCompile(...)` definition in the Go source.
 */
const REGEX_ROUTE_MAP = {
  nodeIDRe: ['/v1/nodes/{id}'],
  keyIDRe: ['/v1/admin/keys/{key_id}'],
  nodeTrustRe: ['/v1/admin/nodes/{node_id}/trust'],
  approvedPeerRe: ['/v1/admin/nodes/approved/{peer_id}'],
  jobIDRe: ['/v1/jobs/{job_id}'],
  fileIDPathRe: ['/v1/files/{file_id}'],
  fileContentPathRe: ['/v1/files/{file_id}/content'],
  fileIDRe: ['/v1/files/{file_id}'],
  workspaceIDRe: ['/v1/workspaces/{workspace_id}'],
  hubMemberPathRe: ['/v1/admin/federation/members/{member_id}'],
  hubTokenPathRe: ['/v1/admin/federation/tokens/{token_id}'],
  hubClusterPathRe: ['/v1/admin/federation/clusters/{cluster}'],
  adminKeyDataRe: ['/v1/admin/keys/{key_id}/data'],
  adminProjectOwnerRe: ['/v1/admin/projects/{project_id}/owner'],
  expIDRe: ['/v1/experimental/experience/{exp_id}'],
  expOriginPathRe: ['/v1/experimental/experience/origin/{origin_id}'],
  modelPathRe: ['/v1/models/{model_id}'],
  nodeFileRe: ['/v1/node/files/{file_id}'],
  sessionPathRe: ['/v1/sessions/{session_id}'],
  snapshotSubRe: ['/v1/projects/{id}/snapshots/{snapshot_id}'],
  checkpointLocalRe: ['/v1/projects/{id}/checkpoints/{checkpoint_id}/local'],
  checkpointPatchRe: ['/v1/projects/{id}/checkpoints/{checkpoint_id}/patch'],
};

/** Prefix context for sub-router files that switch on `sub` or `rest`. */
const SUB_PREFIX_BY_FILE = {
  'projects_api.go': '/v1/projects/{id}',
  'agent_runs_api.go': '/v1/agents/runs/{id}',
  'context_pool.go': '/v1/projects/{id}/context',
  'flow_api.go': '/v1/projects/{id}',
  'drafts.go': '/v1/projects/{id}/drafts/{draft_id}',
  'missions_api.go': '/v1/missions/{id}',
};

/** Friendly titles for P2P-AI route families. */
const FAMILY_TITLES = {
  '/health': 'Health & liveness',
  '/healthz': 'Health & liveness',
  '/metrics': 'Prometheus metrics',
  '/admin': 'Gateway Admin UI',
  '/v1/chat': 'OpenAI-compatible inference',
  '/v1/completions': 'OpenAI-compatible inference',
  '/v1/embeddings': 'OpenAI-compatible embeddings',
  '/v1/models': 'Model catalog & discovery',
  '/api': 'Ollama-compatible inference & models',
  '/v1/nodes': 'Compute node registration & heartbeats',
  '/v1/node': 'Built-in NODE-SPEC peer protocol (port 8090)',
  '/v1/probe': 'Gateway discovery probe',
  '/v1/reach': 'NAT traversal & STUN/rendezvous signaling',
  '/v1/files': 'File attachments',
  '/v1/uploads': 'Resumable chunked uploads',
  '/v1/artifacts': 'Durable artifacts & exports',
  '/v1/exports': 'Workspace & artifact exports',
  '/v1/jobs': 'Inference job status & outputs',
  '/v1/workspaces': 'Sandboxed workspaces',
  '/v1/projects': 'Projects, workspaces, drafts, flows & MCP',
  '/v1/sessions': 'Project sessions',
  '/v1/agents': 'Durable agent runs & approvals',
  '/v1/runs': 'Direct sandbox runs',
  '/v1/missions': 'Autonomous missions & autopilot',
  '/v1/experimental': 'Experimental flags & experience sharing',
  '/v1/selftrain': 'Self-training telemetry',
  '/v1/toolkits': 'Toolkit registry & stats',
  '/v1/peers': 'Peer capabilities',
  '/v1/status': 'Gateway status & usage',
  '/v1/usage': 'Gateway status & usage',
  '/v1/admin/scheduler': 'Admin: scheduler explainability',
  '/v1/admin/nodes': 'Admin: node approval, trust & state',
  '/v1/admin/keys': 'Admin: API key lifecycle & data purge',
  '/v1/admin/models': 'Admin: model catalog',
  '/v1/admin/plans': 'Admin: signed distributed execution plans',
  '/v1/admin/federation': 'Admin: federation hub, members & clusters',
  '/v1/admin/config': 'Admin: configuration schema & validation',
  '/v1/admin/jobs': 'Admin: jobs, audit & usage history',
  '/v1/admin/audit': 'Admin: jobs, audit & usage history',
  '/v1/admin/usage': 'Admin: jobs, audit & usage history',
  '/v1/admin/agents': 'Admin: operator agent runs view',
  '/v1/admin/discovery': 'Admin: discovery & rebalancing',
  '/v1/admin/rebalance': 'Admin: discovery & rebalancing',
  '/v1/admin/projects': 'Admin: orphaned project ownership',
  '/v1/admin/accounts': 'Admin: user accounts & revocations',
  '/v1/admin/revocations': 'Admin: user accounts & revocations',
  '/v1/member': 'Federation member protocol (Ed25519)',
  '/v1/hub': 'Hub audience & revocation sync',
  '/v1/me': 'Authenticated account self-service',
  '/v1/register': 'Account registration & config',
  '/v1/config': 'Account registration & config',
  '/v1/keys': 'JWKS & token verification keys',
  '/.well-known': 'OAuth 2.0 discovery metadata',
  '/authorize': 'OAuth 2.0 & Passkey authorization',
  '/token': 'OAuth 2.0 token & revocation',
  '/revoke': 'OAuth 2.0 token & revocation',
  '/static': 'Account portal static assets',
};

/** Read non-test `.go` files under fixed repo-relative directories into a Map(relPath -> text). */
function readGoDir(repo, relDir, into) {
  const abs = join(repo, relDir);
  if (!existsSync(abs)) return;
  for (const name of readdirSync(abs).sort()) {
    const p = join(abs, name);
    const st = statSync(p);
    if (st.isDirectory()) continue;
    if (!name.endsWith('.go') || name.endsWith('_test.go')) continue;
    // SECURITY: normalise POSIX relative keys and LF newlines across OSes (CWE-22).
    const rel = relative(repo, p).split(sep).join('/');
    into.set(rel, readFileSync(p, 'utf8').replace(/\r\n/g, '\n'));
  }
}

/**
 * Load all Go gateway and accounts source files from the repository.
 * @param {string} repo absolute repository root
 * @returns {Map<string, string>}
 */
export function loadSources(repo) {
  const sources = new Map();
  readGoDir(repo, 'P2P-AI-Gateways/Go/internal/gateway', sources);
  readGoDir(repo, 'P2P-AI-Gateways/Go/internal/accounts', sources);
  return sources;
}

/** Collect Go `//` comment lines directly above `lineIdx` (0-based), ignoring pure blank/branch noise. */
function commentAbove(lines, lineIdx) {
  const out = [];
  for (let j = lineIdx - 1; j >= 0 && j >= lineIdx - 8; j -= 1) {
    const t = lines[j].trim();
    if (t.startsWith('//')) {
      const cleaned = t.replace(/^\/\/\s?/, '').trim();
      if (cleaned) out.unshift(cleaned);
    } else if (t === '' && out.length === 0) {
      continue;
    } else {
      break;
    }
  }
  const joined = scrubText(out.join(' ').trim());
  return joined.length > 360 ? `${joined.slice(0, 357)}…` : joined;
}

/** Also inspect a couple of comment lines immediately inside a `case` block when none precede it. */
function commentInsideCase(lines, lineIdx) {
  const out = [];
  for (let j = lineIdx + 1; j < lines.length && j <= lineIdx + 4; j += 1) {
    const t = lines[j].trim();
    if (t.startsWith('//')) {
      const cleaned = t.replace(/^\/\/\s?/, '').trim();
      if (cleaned) out.push(cleaned);
    } else {
      break;
    }
  }
  const joined = scrubText(out.join(' ').trim());
  return joined.length > 360 ? `${joined.slice(0, 357)}…` : joined;
}

/** Look up a Go doc comment on a function named `func (...) name(...)` across the source map. */
function findHandlerDoc(sources, handlerExpr, fileHint) {
  const clean = handlerExpr.replace(/^.*\./, '').replace(/\(.*$/, '').trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(clean)) return '';
  const re = new RegExp(`^func\\s+(?:\\([^)]*\\)\\s+)?${clean}\\s*\\(`);
  const candidates = fileHint && sources.has(fileHint)
    ? [[fileHint, sources.get(fileHint)], ...sources]
    : [...sources];
  for (const [, text] of candidates) {
    if (!text.includes(`${clean}(`)) continue;
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      if (re.test(lines[i])) {
        const doc = commentAbove(lines, i);
        if (doc) return doc;
      }
    }
  }
  return '';
}

/** Extract all HTTP methods mentioned in a Go `case` condition line. */
function extractMethods(expr) {
  const methods = [];
  const add = (m) => { if (m && !methods.includes(m)) methods.push(m); };
  for (const m of expr.matchAll(/\b(?:m|method|r\.Method)\s*==\s*"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"/g)) {
    add(m[1]);
  }
  for (const m of expr.matchAll(/\bhttp\.(Method(?:Get|Post|Put|Patch|Delete|Head|Options))\b/g)) {
    add(GO_METHOD_MAP[m[1]]);
  }
  return methods;
}

/** Extract exact literal paths and regex-variable paths from a Go `case` line. */
function extractPaths(expr, baseName) {
  const paths = [];
  const add = (p) => {
    if (!p || !p.startsWith('/')) return;
    const norm = p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p;
    if (!paths.includes(norm)) paths.push(norm);
  };

  // Direct equality: `p == "/..."`, `path == "/..."`, `r.URL.Path == "/..."`
  for (const m of expr.matchAll(/\b(?:p|path|r\.URL\.Path)\s*==\s*"(\/[^"]+)"/g)) {
    add(m[1]);
  }

  // `strings.HasPrefix(p, "/v1/node/files/")` style concrete prefix routes (skip broad umbrella dispatchers)
  for (const m of expr.matchAll(/strings\.HasPrefix\(\s*(?:p|path|r\.URL\.Path)\s*,\s*"(\/v1\/node\/files\/)"\s*\)/g)) {
    add('/v1/node/files/{file_id}');
  }
  if (/strings\.HasPrefix\(\s*r\.URL\.Path\s*,\s*"\/v1\/files\/"\s*\)\s*&&\s*strings\.HasSuffix\(\s*r\.URL\.Path\s*,\s*"\/content"\s*\)/.test(expr)) {
    add('/v1/files/{file_id}/content');
  }

  // Known compiled regex matches: `jobIDRe.MatchString(p)` etc.
  for (const m of expr.matchAll(/\b([A-Za-z0-9_]+Re)\.MatchString\(/g)) {
    const mapped = REGEX_ROUTE_MAP[m[1]];
    if (mapped) for (const mp of mapped) add(mp);
  }

  // Sub-router matches: `sub == "/events"`, `rest == "/commit"`, `strings.HasPrefix(sub, "/workspace/tools/")`
  const subPrefix = SUB_PREFIX_BY_FILE[baseName];
  if (subPrefix) {
    for (const m of expr.matchAll(/\b(?:sub|rest)\s*==\s*"(\/[^"]*)"/g)) {
      add(subPrefix + m[1]);
    }
    if (/\b(?:sub|rest)\s*==\s*""/.test(expr)) {
      add(subPrefix);
    }
    for (const m of expr.matchAll(/strings\.HasPrefix\(\s*(?:sub|rest)\s*,\s*"(\/[^"]+)"\s*\)/g)) {
      const seg = m[1];
      if (seg === '/workspace/files/') add(`${subPrefix}/workspace/files/{path}`);
      else if (seg === '/workspace/tools/') add(`${subPrefix}/workspace/tools/{tool}`);
      else if (seg === '/files/') add(`${subPrefix}/files/{path}`);
    }
  }

  return paths;
}

/** Parse Go `HandleFunc("METHOD /path", handler)` registrations (used in accounts service). */
function parseHandleFuncRoutes(file, text, sources) {
  const routes = [];
  const lines = text.split('\n');
  const re = /\.HandleFunc\(\s*"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^"]+)"\s*,\s*([^)]+)\)/;
  for (let i = 0; i < lines.length; i += 1) {
    const m = re.exec(lines[i]);
    if (!m) continue;
    const method = m[1];
    const path = m[2];
    const handlerExpr = m[3].trim();
    const comment = commentAbove(lines, i) || findHandlerDoc(sources, handlerExpr, file);
    const management = path.startsWith('/v1/admin/') || path.startsWith('/v1/hub/')
      || handlerExpr.includes('withAdmin') || handlerExpr.includes('withHub');
    routes.push({
      method,
      path,
      handler: handlerExpr.replace(/^h\./, '').replace(/\([^)]*\)/g, '').trim() || 'handler',
      file,
      line: i + 1,
      fnLine: i + 1,
      comment,
      doc: comment,
      management,
    });
  }
  return routes;
}

/** Parse Go `switch` `case` route blocks in gateway & federation files. */
function parseSwitchRoutes(file, text, sources) {
  const routes = [];
  const baseName = file.split('/').pop();
  const lines = text.split('\n');

  // Track simple enclosing switch method blocks for files like projects_api.go / uploads_api.go / artifacts_api.go.
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed.startsWith('case ')) continue;

    // Join multi-line case condition until ':' (max 4 lines, linear scan CWE-1333).
    let expr = trimmed;
    let endIdx = i;
    while (!expr.endsWith(':') && endIdx + 1 < lines.length && endIdx - i < 4) {
      endIdx += 1;
      expr += ` ${lines[endIdx].trim()}`;
    }

    const methods = extractMethods(expr);
    const paths = extractPaths(expr, baseName);
    if (!paths.length || !methods.length) continue;

    // Inspect the next few lines to find the called handler name and inline comments.
    let handler = baseName.replace(/\.go$/, '');
    for (let j = endIdx + 1; j < Math.min(lines.length, endIdx + 8); j += 1) {
      const hm = /\b(?:g|h|rv)\.([A-Za-z0-9_]+)\s*\(/.exec(lines[j]);
      if (hm && hm[1] !== 'auth' && hm[1] !== 'enforce' && hm[1] !== 'readBody' && hm[1] !== 'readBodyLimit') {
        handler = hm[1];
        break;
      }
      if (lines[j].trim().startsWith('case ') || lines[j].trim() === 'default:') break;
    }

    const comment = commentAbove(lines, i) || commentInsideCase(lines, endIdx) || findHandlerDoc(sources, handler, file);
    for (const method of methods) {
      for (const path of paths) {
        const management = path.startsWith('/v1/admin/') || path === '/admin' || path.startsWith('/admin/')
          || path === '/metrics' || path === '/v1/toolkits/stats';
        routes.push({
          method,
          path,
          handler,
          file,
          line: i + 1,
          fnLine: i + 1,
          comment,
          doc: comment,
          management,
        });
      }
    }
  }

  // Handle structured dispatchers whose method/path are matched in separate switch variables.
  if (baseName === 'uploads_api.go') {
    const addUp = (method, path, line, note) => routes.push({
      method, path, handler: 'handleUploads', file, line, fnLine: line, comment: note, doc: note, management: false,
    });
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    addUp('POST', '/v1/uploads', findLine('p == "/v1/uploads"'), 'Create a resumable multipart upload session with quota and SHA-256 verification.');
    addUp('PUT', '/v1/uploads/{id}/parts/{part}', findLine('part != "" && r.Method == http.MethodPut'), 'Upload one numbered byte chunk into an active upload session.');
    addUp('POST', '/v1/uploads/{id}/complete', findLine('complete && r.Method == http.MethodPost'), 'Finalize an upload session, assemble checksummed blob, and run quarantine validation.');
    addUp('GET', '/v1/uploads/{id}', findLine('!complete && part == "" && r.Method == http.MethodGet'), 'Inspect upload session progress, received parts, and expiry.');
    addUp('DELETE', '/v1/uploads/{id}', findLine('!complete && part == "" && r.Method == http.MethodDelete'), 'Abort and delete an incomplete upload session and its staged parts.');
  } else if (baseName === 'artifacts_api.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    const addArt = (method, path, needle, note) => {
      const ln = findLine(needle);
      routes.push({ method, path, handler: 'handleArtifacts', file, line: ln, fnLine: ln, comment: note, doc: note, management: false });
    };
    addArt('GET', '/v1/artifacts', 'p == "/v1/artifacts"', 'List durable artifacts owned by the authenticated key.');
    addArt('GET', '/v1/artifacts/{id}', '!download && r.Method == http.MethodGet', 'Read artifact metadata, SHA-256 digest, MIME type, and expiry.');
    addArt('GET', '/v1/artifacts/{id}/download', 'download && (r.Method == http.MethodGet', 'Download artifact bytes with ETag and HTTP Range support.');
    addArt('DELETE', '/v1/artifacts/{id}', '!download && r.Method == http.MethodDelete', 'Delete an artifact owned by the caller.');
    addArt('GET', '/v1/jobs/{id}/files', 'jobFilesPathRe', 'List durable artifacts produced by a specific inference or agent job.');
    addArt('POST', '/v1/exports', 'handleExports', 'Create an expiring ZIP export bundle with SHA256SUMS manifest.');
  } else if (baseName === 'projects_api.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    const addPrj = (method, path, needle, note) => {
      const ln = findLine(needle);
      routes.push({ method, path, handler: 'handleProjects', file, line: ln, fnLine: ln, comment: note, doc: note, management: false });
    };
    addPrj('POST', '/v1/projects', 'case http.MethodPost:', 'Create a new persistent project workspace with role-based access control.');
    addPrj('GET', '/v1/projects', 'case http.MethodGet:', 'List projects accessible to the authenticated API key.');
    addPrj('POST', '/v1/projects/{id}/mcp', 'sub == "/mcp"', 'Streamable HTTP Model Context Protocol (MCP) endpoint scoped to this project.');
    addPrj('DELETE', '/v1/projects/{id}/mcp', 'sub == "/mcp"', 'Close an active project MCP session.');
    addPrj('GET', '/v1/projects/{id}/mcp/approvals', 'sub == "/mcp/approvals"', 'List pending MCP tool-execution approvals for this project.');
    addPrj('POST', '/v1/projects/{id}/mcp/approvals', 'sub == "/mcp/approvals"', 'Approve or reject a pending MCP write/exec tool call.');
    addPrj('GET', '/v1/sessions/{id}', 'sessionPathRe', 'Read project session metadata and bound workspace version.');
  } else if (baseName === 'agent_runs_api.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    const addAg = (method, path, needle, note) => {
      const ln = findLine(needle);
      routes.push({ method, path, handler: 'handleAgentRuns', file, line: ln, fnLine: ln, comment: note, doc: note, management: false });
    };
    addAg('POST', '/v1/agents/runs', 'case http.MethodPost:', 'Start a durable agent run with bounded steps, tool policy, and optional approval gate.');
    addAg('GET', '/v1/agents/runs', 'case http.MethodGet:', 'List durable agent runs created by the authenticated API key.');
    addAg('GET', '/v1/agents/bundles', '/v1/agents/bundles', 'List available curated agent tool bundles and their access classes.');
  } else if (baseName === 'drafts.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    const addDr = (method, path, needle, note) => {
      const ln = findLine(needle);
      routes.push({ method, path, handler: 'handleDrafts', file, line: ln, fnLine: ln, comment: note, doc: note, management: false });
    };
    addDr('POST', '/v1/projects/{id}/drafts', 'case http.MethodPost:', 'Create a new signed content-addressed draft line for multi-OS copy sync (ADR-035).');
    addDr('GET', '/v1/projects/{id}/drafts', 'case http.MethodGet:', 'List active draft lines for a project workspace.');
  } else if (baseName === 'missions_api.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    const addMs = (method, path, needle, note, management = false) => {
      const ln = findLine(needle);
      routes.push({ method, path, handler: 'handleMissions', file, line: ln, fnLine: ln, comment: note, doc: note, management });
    };
    addMs('POST', '/v1/admin/experimental', 'adminRoute && m == http.MethodPost', 'Update gateway-wide experimental autopilot and experience-sharing switches.', true);
    addMs('GET', '/v1/projects/{id}/experimental', 'what == "experimental" && r.Method == http.MethodGet', 'Read project-level experimental autopilot and proposal settings.');
    addMs('PUT', '/v1/projects/{id}/experimental', 'what == "experimental" && r.Method == http.MethodPut', 'Update project-level experimental flags (auto_improve, autopilot, share_experience).');
    addMs('GET', '/v1/projects/{id}/proposals', 'what == "proposals" && action == ""', 'List generated improvement proposals for a project.');
    addMs('POST', '/v1/projects/{id}/proposals/{proposal_id}/accept', 'case "accept":', 'Accept a generated project improvement proposal.');
    addMs('POST', '/v1/projects/{id}/proposals/{proposal_id}/dismiss', 'case "dismiss":', 'Dismiss a generated project improvement proposal.');
    addMs('POST', '/v1/projects/{id}/proposals/{proposal_id}/snooze', 'case "snooze":', 'Snooze a generated project improvement proposal.');
    addMs('POST', '/v1/missions/{id}/pause', 'case "/pause":', 'Pause a running autonomous mission between cycles.');
    addMs('POST', '/v1/missions/{id}/resume', 'case "/resume":', 'Resume a paused autonomous mission.');
    addMs('POST', '/v1/missions/{id}/stop', 'case "/stop":', 'Stop an autonomous mission and finalize its dossier.');
  } else if (baseName === 'admin_data_api.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    const addAd = (method, path, needle, note) => {
      const ln = findLine(needle);
      routes.push({ method, path, handler: 'handleAdminData', file, line: ln, fnLine: ln, comment: note, doc: note, management: true });
    };
    addAd('GET', '/v1/admin/keys/{key_id}/data', 'case http.MethodGet:', 'Summarize stored files, artifacts, and projects owned by an API key.');
    addAd('DELETE', '/v1/admin/keys/{key_id}/data', 'case http.MethodDelete:', 'Purge stored files, artifacts, and job outputs for an API key.');
    addAd('POST', '/v1/admin/projects/{project_id}/owner', 'adminProjectOwnerRe', 'Transfer ownership of an orphaned project to an active key.');
  } else if (baseName === 'selftrain_api.go') {
    const findLine = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
    routes.push({
      method: 'GET', path: '/v1/selftrain', handler: 'handleSelfTrain', file,
      line: findLine('!admin && m == http.MethodGet'), fnLine: findLine('!admin && m == http.MethodGet'),
      comment: 'Read self-training status and opt-in metrics.', doc: 'Read self-training status and opt-in metrics.', management: false,
    });
    routes.push({
      method: 'POST', path: '/v1/admin/selftrain', handler: 'handleSelfTrain', file,
      line: findLine('admin && m == http.MethodPost'), fnLine: findLine('admin && m == http.MethodPost'),
      comment: 'Configure gateway self-training policy (admin only).', doc: 'Configure gateway self-training policy (admin only).', management: true,
    });
  } else if (baseName === 'api_models.go') {
    const ln = Math.max(1, lines.findIndex((l) => l.includes('modelPathRe')) + 1);
    routes.push({
      method: 'GET', path: '/v1/models/{model_id}', handler: 'routeAPI', file, line: ln, fnLine: ln,
      comment: 'Retrieve details and capabilities for a single model ID from online P2P nodes.',
      doc: 'Retrieve details and capabilities for a single model ID from online P2P nodes.', management: false,
    });
  } else if (baseName === 'experience_api.go') {
    const ln1 = Math.max(1, lines.findIndex((l) => l.includes('expIDRe')) + 1);
    const ln2 = Math.max(1, lines.findIndex((l) => l.includes('expOriginPathRe')) + 1);
    routes.push({
      method: 'DELETE', path: '/v1/experimental/experience/{exp_id}', handler: 'handleExperience', file, line: ln1, fnLine: ln1,
      comment: 'Delete a stored experience hint by SHA-256 ID.', doc: 'Delete a stored experience hint by SHA-256 ID.', management: false,
    });
    routes.push({
      method: 'DELETE', path: '/v1/experimental/experience/origin/{origin_id}', handler: 'handleExperience', file, line: ln2, fnLine: ln2,
      comment: 'Purge imported experience hints originating from a specific federated member gateway.',
      doc: 'Purge imported experience hints originating from a specific federated member gateway.', management: true,
    });
  }

  return routes;
}

/** Group path into a logical API family key. */
function familyOf(path) {
  const seg = path.split('/').filter(Boolean);
  if (!seg.length) return '/';
  if (seg[0] === 'v1' && seg[1] === 'admin') return `/v1/admin/${seg[2] || ''}`;
  if (seg[0] === 'v1') return `/v1/${seg[1] || ''}`;
  if (seg[0] === 'api') return '/api';
  if (seg[0] === 'admin') return '/admin';
  return `/${seg[0]}`;
}

/** Friendly display title for a family key. */
function familyTitle(key) {
  if (FAMILY_TITLES[key]) return FAMILY_TITLES[key];
  const last = key.split('/').filter(Boolean).pop() || key;
  return last.charAt(0).toUpperCase() + last.slice(1).replace(/-/g, ' ');
}

/** Deduplicate routes by `METHOD path`, preferring richer comments, and sort cleanly. */
function finalizeRoutes(rawRoutes, svcId, fallback) {
  const byKey = new Map();
  for (const r of rawRoutes) {
    const key = `${r.method} ${r.path}`;
    const existing = byKey.get(key);
    if (!existing || ((!existing.doc || existing.doc.length < 10) && r.doc && r.doc.length > (existing.doc || '').length)) {
      byKey.set(key, {
        ...r,
        key,
        family: familyOf(r.path),
        fallback: (fallback && fallback[svcId] && fallback[svcId][key]) || '',
        body: null,
        query: null,
        policy: null,
      });
    }
  }
  const list = [...byKey.values()].sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  const families = [];
  for (const r of list) {
    let f = families.find((x) => x.key === r.family);
    if (!f) { f = { key: r.family, title: familyTitle(r.family), routes: [] }; families.push(f); }
    f.routes.push(r);
  }
  return { routes: list, families };
}

/**
 * Extract all HTTP API routes for P2P-AI's three Go services:
 * `gateway` (port 8080), `accounts` (port 8081), and `federation` (port 8082).
 *
 * @param {string} repo absolute repository root
 * @param {object} [fallback] optional `{ gateway: {...}, accounts: {...}, federation: {...} }`
 * @param {Map<string,string>} [preloaded] optional output of `loadSources(repo)`
 * @returns {{ services: Array<object>, counts: { gateway: number, accounts: number, federation: number } }}
 */
export function extractApi(repo, fallback = {}, preloaded = null) {
  const sources = preloaded || loadSources(repo);

  const gwRaw = [];
  const accRaw = [];
  const fedRaw = [];

  for (const [file, text] of sources) {
    const baseName = file.split('/').pop();
    if (file.startsWith('P2P-AI-Gateways/Go/internal/accounts/')) {
      accRaw.push(...parseHandleFuncRoutes(file, text, sources));
    } else if (baseName === 'federation_hub.go') {
      fedRaw.push(...parseSwitchRoutes(file, text, sources));
    } else if (file.startsWith('P2P-AI-Gateways/Go/internal/gateway/') && !SKIP_GATEWAY_FILES.has(baseName)) {
      gwRaw.push(...parseSwitchRoutes(file, text, sources));
    }
  }

  const gw = finalizeRoutes(gwRaw, 'gateway', fallback);
  const acc = finalizeRoutes(accRaw, 'accounts', fallback);
  const fed = finalizeRoutes(fedRaw, 'federation', fallback);

  // SECURITY: fail loudly if Go router extraction silently drops routes (CWE-306 documentation drift).
  if (gw.routes.length < 30) throw new Error(`api.mjs: only ${gw.routes.length} gateway routes parsed`);
  if (acc.routes.length < 10) throw new Error(`api.mjs: only ${acc.routes.length} accounts routes parsed`);
  if (fed.routes.length < 8) throw new Error(`api.mjs: only ${fed.routes.length} federation routes parsed`);

  const services = [
    {
      id: 'gateway',
      title: 'Gateway',
      // Default of GATEWAY_LISTEN; the node port has no default and is set with GATEWAY_NODE_LISTEN.
      base: 'http://127.0.0.1:8080',
      where: 'http://127.0.0.1:8080',
      file: 'P2P-AI-Gateways/Go/internal/gateway/server.go',
      blurb: 'The Go gateway: chat in the OpenAI and Ollama form, files, workspaces, agent runs, MCP and the admin routes. Nodes attach on a second port.',
      ...gw,
    },
    {
      id: 'accounts',
      title: 'Accounts',
      // Default of ACCOUNTS_LISTEN (internal/accounts/config.go); api-pages.test.mjs compares it with the source.
      base: 'http://127.0.0.1:8095',
      where: 'http://127.0.0.1:8095',
      file: 'P2P-AI-Gateways/Go/internal/accounts/server.go',
      blurb: 'The account service: sign-in with OAuth 2.0, passkeys and one-time codes, sessions, public signing keys and the administration of accounts.',
      ...acc,
    },
    {
      id: 'federation',
      title: 'Federation Hub',
      // GATEWAY_FEDERATION_HUB_LISTEN has no default and speaks HTTPS only; the admin routes answer on the gateway port.
      base: 'http://127.0.0.1:8080',
      where: 'set by GATEWAY_FEDERATION_HUB_LISTEN (HTTPS)',
      file: 'P2P-AI-Gateways/Go/internal/gateway/federation_hub.go',
      blurb: 'Several gateways that work together: member gateways join and report to the hub, and an admin manages members, tokens and clusters.',
      ...fed,
    },
  ];

  return {
    services,
    counts: {
      gateway: gw.routes.length,
      accounts: acc.routes.length,
      federation: fed.routes.length,
    },
  };
}
