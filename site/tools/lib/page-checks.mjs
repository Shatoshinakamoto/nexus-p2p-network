/**
 * File: site/tools/lib/page-checks.mjs
 * Purpose: The rules for the hand-written pages of the documentation site (`site/content/**.page`, without the lab
 *          pages, which are generated). The rules exist because earlier pages named commands, options and figures that
 *          the code does not have. Used by check-pages.mjs (one page while writing), check.mjs (all pages) and
 *          page-checks.test.mjs.
 * Inputs:  the page files and the repository files they name. All read only.
 * Outputs: lists of problems. This file writes nothing and starts nothing.
 * Security controls:
 *   - CWE-1104 / NIST SP 800-53 SA-11 (honest claims): a guide needs an "honest" box; a command, an option of a Go
 *     program, a script, an HTTP route and an environment variable must exist in the source; words that promise too
 *     much are refused.
 *   - CWE-200: a private repository may not be named, and only loopback or example addresses may appear.
 *   - CWE-798: a long random-looking value after "token", "key" or "Bearer" is refused; examples use placeholders.
 *   - CWE-1333: the patterns have no nested repeats; a page may have at most 128 KiB (CWE-400).
 * Dependencies: Node.js built-in modules, ecosystem.mjs, goflags.mjs, envscan.mjs, api.mjs.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { hidePrivate } from '../ecosystem.mjs';
import { extractApi } from './api.mjs';
import { scanEnv } from './envscan.mjs';
import { goFlags, goPrograms } from './goflags.mjs';

/** Pages without the plain-words and honest-status boxes: lists, figures and credits, not guides. */
const NO_BOXES = /^(index\.page|[a-z-]+\/index\.page|learn\/(credits|glossary)\.page|(reference|test-history|roadmap)\/.*)$/;
const MAX_PAGE = 128 * 1024;

/** Words that promise more than a test can show, and other wording the pages avoid. */
const WORDING = [
  [/[—–]/, 'a long dash (use a comma, a full stop or brackets)'],
  [/\b(guarantee[sd]?|unbreakable|military-grade|bulletproof|state-of-the-art|cutting-edge|revolutionary|seamless(?:ly)?|blazing|world-class|game-?chang\w*|zero mocks|zero-trust|tamper-proof)\b/i, 'wording that promises too much'],
  [/\b(certified|compliant)\b/i, 'a compliance claim (needs a formal assessment)'],
  [/\b(?:SHP|LTX|FQK|CSH|NBS|ENW|NR|LIC|PRC-[A-Z])-[A-Z]?\d+/, 'a plan row id in the text (put it in code marks or leave it out)'],
];

/** The prose of a page: code blocks, code words and link targets removed. */
const strip = (body) => body.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '').replace(/\]\([^)\s]*\)/g, ']');

/** Go files of the servers, joined: a path that is not in the public API list must at least stand there. */
function serverSource(repoDir) {
  const out = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) { if (!['vendor', 'node_modules', 'testdata'].includes(e.name)) walk(p); } else if (e.name.endsWith('.go') && !e.name.endsWith('_test.go') && statSync(p).size < 2 * 1024 * 1024) out.push(readFileSync(p, 'utf8'));
    }
  };
  for (const d of ['P2P-AI-Gateways/Go', 'P2P-AI-Nodes/Go']) if (existsSync(join(repoDir, d))) walk(join(repoDir, d));
  return out.join('\n');
}

/**
 * Everything the text rules compare with, read once.
 * @param {string} repoDir repository root
 * @returns {{repoDir: string, scripts: Set<string>, programs: Map<string, Set<string>>, env: Set<string>, routes: RegExp[], server: string}}
 */
export function readKnown(repoDir) {
  const scripts = new Set();
  for (const f of ['P2P-AI-Web', 'P2P-AI-Desktop', 'P2P-AI-Nodes/TypeScript', 'P2P-AI-Clients/TypeScript', 'site/tools', 'decentralized/web']) {
    const p = join(repoDir, f, 'package.json');
    if (existsSync(p)) for (const n of Object.keys(JSON.parse(readFileSync(p, 'utf8')).scripts || {})) scripts.add(n);
  }
  const programs = new Map([...goPrograms(repoDir).keys()].map((n) => [n, new Set(goFlags(repoDir, n).map((f) => f.name))]));
  // SECURITY: a route pattern is escaped before it becomes a regular expression; a placeholder stands for one part (CWE-1333).
  const routes = extractApi(repoDir, {}).services.flatMap((s) => s.routes.map((r) => new RegExp(`^${r.path.split('/').map((x) => (/^[:{*]/.test(x) ? '[^/]+' : x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/')}/?$`)));
  return { repoDir, scripts, programs, env: new Set(scanEnv(repoDir).keys()), routes, server: serverSource(repoDir) };
}

/**
 * Problems in the text of one page.
 * @param {{file: string, body: string, meta: object}} page file relative to site/content
 * @param {ReturnType<typeof readKnown>} known
 * @returns {string[]}
 */
export function textProblems(page, known) {
  const bad = []; const { body, meta, file } = page;
  const text = `${meta.title}\n${meta.description}\n${meta.status_note || ''}\n${strip(body)}`;
  if (body.length > MAX_PAGE) return ['the page is larger than 128 KiB'];
  for (const [re, why] of WORDING) { const m = re.exec(text); if (m) bad.push(`${why}: "${m[0]}"`); }
  if (hidePrivate(body) !== body) bad.push('names a private repository');
  if (!NO_BOXES.test(file)) {
    if (!/^:::plain/m.test(body)) bad.push('has no ":::plain" box (the subject in plain words)');
    if (!/^:::honest/m.test(body)) bad.push('has no ":::honest" box (what does not work or was not tried)');
    if (/^(learn|examples)\//.test(file) && !meta.status) bad.push('has no status in its header');
    if (file.startsWith('learn/') && !body.includes('](repo:') && !/```gen (flags|routes|env|source)/.test(body)) bad.push('links to no source file');
  }
  // Addresses: only this computer, the reserved example ranges, and the well-known cloud metadata address (it is refused by
  // several parts of the network, and the pages say so).
  for (const m of body.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)) {
    if (!/^(127\.0\.0\.\d+|0\.0\.0\.0|169\.254\.169\.254|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$/.test(m[0])) bad.push(`network address ${m[0]} (use 127.0.0.1 or an example address)`);
  }
  // SECURITY: a value that looks like a real secret must not be published (CWE-798).
  const sec = /\b(?:token|secret|password|bearer|api[_-]?key)\b["']?\s*[:= ]\s*["']?([A-Za-z0-9+/_-]{32,})/i.exec(body);
  if (sec && !/PLACEHOLDER|EXAMPLE|PUT-A|YOUR/i.test(sec[1])) bad.push('holds a value that looks like a real token or key');
  const code = [...body.matchAll(/```(?!gen|mermaid)[^\n]*\n([\s\S]*?)```/g)].map((m) => m[1]).join('\n') + '\n' + [...body.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]).join('\n');
  // A command can go on over several lines that end with a backslash (sh) or a backtick (PowerShell).
  for (const line of code.replace(/[\\`]\n\s*/g, ' ').split('\n')) {
    if (/^\s*#/.test(line)) continue;
    for (const m of line.matchAll(/\bnpm run ([a-z][A-Za-z0-9:_-]*)/g)) if (!known.scripts.has(m[1])) bad.push(`npm script does not exist: ${m[1]}`);
    for (const m of line.matchAll(/\b(?:node|python3|python|bash|sh)(?: -I)? ((?:\.\.?\/)*[A-Za-z0-9_][A-Za-z0-9_/.-]*\.(?:mjs|js|py|sh|ts))\b/g)) {
      const p = m[1].replace(/^(\.\.?\/)+/, '');
      if (!['', 'site/', 'site/examples/files/', 'P2P-AI-Gateways/Go/', 'P2P-AI-Nodes/Go/', 'P2P-AI-Nodes/', 'P2P-AI-Web/', 'P2P-AI-Desktop/', 'deploy/volunteer/', 'decentralized/web/'].some((d) => existsSync(join(known.repoDir, d + p)))) bad.push(`script does not exist: ${m[1]}`);
    }
    for (const m of line.matchAll(/\.\/cmd\/([a-z0-9-]+)/g)) if (!known.programs.has(m[1])) bad.push(`there is no Go program "${m[1]}"`);
    // Options of our own Go programs: only the part of the line that belongs to the program (up to a pipe or a next command).
    for (const m of line.matchAll(/(?:^|[\s/;&|(])(p2p[a-z-]*|sched-replay|engine-replay|federation-hub)(?:\.exe)?((?:\s+[^|;&]*)?)/g)) {
      const flags = known.programs.get(m[1]);
      if (!flags) continue;
      for (const f of m[2].matchAll(/(?:^|\s)--?([a-z][a-z0-9-]*)/g)) if (!flags.has(f[1]) && !['h', 'help'].includes(f[1])) bad.push(`${m[1]} has no option --${f[1]}`);
    }
    for (const m of line.matchAll(/\b(GET|POST|PUT|PATCH|DELETE) (\/[A-Za-z0-9_{}:/.*-]+)/g)) {
      const path = m[2].replace(/[.*]+$/, '');
      if (known.routes.some((re) => re.test(path)) || known.server.includes(path.split(/[:{]/)[0].replace(/(.)\/$/, '$1'))) continue;
      bad.push(`no server answers ${m[1]} ${path}`);
    }
  }
  for (const m of body.matchAll(/\b((?:GATEWAY|P2P|FEDERATION|STUN|WINBOX)_[A-Z0-9_]{2,})\b/g)) {
    // P2P_KEY is the name that the pages use for the reader's own key in a shell example.
    if (m[1] !== 'P2P_KEY' && !known.env.has(m[1]) && !known.server.includes(m[1])) bad.push(`environment variable is not read anywhere: ${m[1]}`);
  }
  const words = strip(body).split(/\s+/).filter((w) => /[a-z]/i.test(w)).length;
  if (words > 2200) bad.push(`${words} words: split the page`);
  return [...new Set(bad)];
}

/**
 * The hand-written pages (lab pages are generated from their specs and have their own check).
 * @param {string} siteDir site folder
 * @returns {{file: string, meta: object, body: string}[]}
 */
export function handWritten(siteDir) {
  const root = join(siteDir, 'content'); const out = [];
  const walk = (dir, rel) => {
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (r !== 'lab' && r !== 'transcripts') walk(join(dir, e.name), r); } else if (e.name.endsWith('.page')) {
        const raw = readFileSync(join(dir, e.name), 'utf8').replace(/\r\n/g, '\n'); const end = raw.startsWith('---\n') ? raw.indexOf('\n---\n', 4) : -1;
        const meta = {};
        for (const line of end > 0 ? raw.slice(4, end).split('\n') : []) { const i = line.indexOf(':'); if (i > 0) meta[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
        out.push({ file: r, meta, body: end > 0 ? raw.slice(end + 5) : raw });
      }
    }
  };
  walk(root, '');
  return out;
}

/**
 * Checks the text of all hand-written pages, or of one.
 * @param {{siteDir: string, repoDir: string, only?: string}} opts `only` is a page such as "learn/glossary"
 * @returns {{checked: string[], problems: {file: string, msg: string}[]}}
 */
export function checkPages({ siteDir, repoDir, only = '' }) {
  const list = handWritten(siteDir).filter((p) => !only || p.file === `${only}.page`);
  const problems = [];
  if (only && !list.length) problems.push({ file: only, msg: 'no such page' });
  // Without a page there is nothing to compare, and the repository's sources need not be there (a stand-in site in a test).
  if (!list.length) return { checked: [], problems };
  const known = readKnown(repoDir);
  for (const p of list) for (const msg of textProblems(p, known)) problems.push({ file: p.file, msg });
  return { checked: list.map((p) => p.file), problems };
}
