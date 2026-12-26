#!/usr/bin/env node
/**
 * File: site/tools/check.mjs
 * Purpose: Check the built site before it is committed or deployed. The build
 *          can only be trusted to be public if this passes:
 *
 *            1. links      every relative link and image points at a file that
 *                          exists, and every #anchor exists on its target page
 *            2. policy     no page carries an inline script, an inline style, a
 *                          style attribute or an event-handler attribute, and
 *                          nothing is loaded from another origin (the site is
 *                          served with `script-src 'self'; style-src 'self'`)
 *            3. privacy    no e-mail address, machine name, user-name path,
 *                          private network address or credential-shaped string
 *                          appears in any published file
 *            4. structure  every page has a title, one main heading and a language
 *            5. headers    vercel.json lets pages connect to this site only, and every redirect leads to a page
 *            6. ecosystem  links to the other NEXUS sites follow tools/ecosystem.json
 *            7. labs       every Visual Lab spec is sound, its generated scene and page
 *                          files are current, and the source it cites exists
 *            8. diagrams   every diagram was drawn at build time; one that failed
 *                          would be shown to readers as its raw source text
 *            9. pages      the hand-written pages name only commands, options, routes, scripts and
 *                          environment variables that exist (tools/lib/page-checks.mjs)
 *
 * Usage:   node check.mjs [--links-only] [--json]
 * Exit codes: 0 no problem found; 1 at least one problem (each is printed with
 *             the file it is in); 2 the site has not been built.
 *
 * Inputs:  the files under site/ (read only). Nothing is fetched from the network.
 * Trust boundary: the scanned files were produced from repository documents that
 *          were written for a private repository; this is the last gate before
 *          they become public (CWE-200, CWE-532).
 *
 * Security controls: read-only; linear regular expressions on one line at a
 *          time (CWE-1333); findings print the pattern NAME and a short masked
 *          sample, never a whole secret (CWE-532).
 *
 * Dependencies: Node standard library only.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkEcosystem } from './ecosystem.mjs';
import { checkLabs, loadSpecs } from './labs.mjs';
import { syncLabPages } from './lab-pages.mjs';
import { validateSpec } from '../assets/lab/studio-model.js';
import { checkPages } from './lib/page-checks.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = new Set(process.argv.slice(2));
const problems = [];
const add = (kind, file, msg) => problems.push({ kind, file, msg });

/** Folders that are sources or tools, not part of the published site. */
const NOT_PUBLISHED = new Set(['tools', 'content', 'node_modules']);

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (dir === SITE && NOT_PUBLISHED.has(name)) continue;
    if (name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
}

if (!existsSync(join(SITE, '.generated.json'))) { console.error('check.mjs: the site has not been built (run: node build.mjs)'); process.exit(2); }
const files = walk(SITE);
const rel = (p) => relative(SITE, p).split(sep).join('/');
const htmlFiles = files.filter((f) => f.endsWith('.html'));

/* ---------------------------------------------------------------- 1. links and anchors */

/** ids defined in an HTML file (cached). */
const idCache = new Map();
function idsOf(file) {
  if (!idCache.has(file)) {
    const ids = new Set();
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(/\sid="([^"]+)"/g)) ids.add(m[1]);
    idCache.set(file, ids);
  }
  return idCache.get(file);
}

const decode = (s) => s.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>');
let linkCount = 0;
for (const file of htmlFiles) {
  const text = readFileSync(file, 'utf8');
  // Example apps are separate little sites with their own base; they are checked like pages too.
  for (const m of text.matchAll(/\s(href|src)="([^"]*)"/g)) {
    const raw = decode(m[2]);
    if (!raw || raw.startsWith('data:')) continue;
    if (/^(https?:|mailto:)/i.test(raw)) {
      // SECURITY: a page may LINK to another origin (an <a>), but may not LOAD from one.
      if (m[1] === 'src') add('policy', rel(file), `loads a resource from another origin: ${raw.slice(0, 80)}`);
      continue;
    }
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) { add('policy', rel(file), `link with a scheme that is not allowed: ${raw.slice(0, 60)}`); continue; }
    linkCount += 1;
    const [pathPart, frag] = raw.split('#');
    const path = pathPart.split('?')[0];
    let target = file;
    if (path) {
      let decoded = path;
      try { decoded = decodeURIComponent(path); } catch { /* keep */ }
      target = path.startsWith('/') ? join(SITE, decoded) : resolve(dirname(file), decoded);
      if (!target.startsWith(SITE)) { add('links', rel(file), `link leaves the site: ${raw}`); continue; }
      if (existsSync(target) && statSync(target).isDirectory()) target = join(target, 'index.html');
      if (!existsSync(target)) { add('links', rel(file), `broken link: ${raw}`); continue; }
    }
    if (frag && target.endsWith('.html')) {
      let id = frag;
      try { id = decodeURIComponent(frag); } catch { /* keep */ }
      if (!idsOf(target).has(id)) add('anchors', rel(file), `anchor not found: ${raw}`);
    }
  }
  // <link rel=stylesheet> to another origin
  for (const m of text.matchAll(/<link\b[^>]*href="(https?:)?\/\/[^"]*"[^>]*>/gi)) add('policy', rel(file), `loads a stylesheet or icon from another origin: ${m[0].slice(0, 80)}`);
}

/* ---------------------------------------------------------------- 2. content security policy cleanliness */

if (!args.has('--links-only')) {
  for (const file of htmlFiles) {
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(/<script\b([^>]*)>/gi)) if (!/\ssrc=/.test(m[1])) add('policy', rel(file), 'inline <script> element');
    if (/<style[\s>]/i.test(text)) add('policy', rel(file), 'inline <style> element');
    // Attributes are looked for inside tags only, so prose such as `style="..."` in a code sample (escaped) does not match.
    for (const m of text.matchAll(/<[a-zA-Z][^<>]*?\s(style|on[a-z]+)\s*=\s*["'][^<>]*>/g)) {
      add('policy', rel(file), `${m[1] === 'style' ? 'style attribute' : `event-handler attribute ${m[1]}`}: ${m[0].slice(0, 70)}`);
    }
    if (/javascript:/i.test(text.replace(/<code[\s\S]*?<\/code>/g, '').replace(/<textarea[\s\S]*?<\/textarea>/g, ''))) add('policy', rel(file), 'javascript: URL');
    /* ---- 4. structure ---- */
    if (!/<html lang="[a-z-]+"/.test(text)) add('structure', rel(file), 'missing lang attribute');
    if (!/<title>[^<]+<\/title>/.test(text)) add('structure', rel(file), 'missing <title>');
    const h1 = (text.match(/<h1[\s>]/g) || []).length;
    if (h1 !== 1 && !rel(file).startsWith('examples/apps/')) add('structure', rel(file), `expected one <h1>, found ${h1}`);
  }
}

/* ---------------------------------------------------------------- 3. privacy and secrets */

/**
 * Patterns that must not appear in a public file. `allow` lists exact matches
 * that are known to be harmless examples; every entry has its reason.
 */
const SCRUB = [
  { name: 'e-mail address', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
    allow: [/^noreply@/, /@example\.(com|org|net)$/, /@users\.noreply\.github\.com$/, /^git@github\.com$/, /^release@nexusengine\.dev$/, /\.(png|jpg|svg|js|css|json)$/i, /^[0-9a-f]+@[0-9a-z.:-]+$/i, /@(v?\d|latest|sha256)/, /^support@(anthropic|github)\.com$/] },
  { name: 'machine name', re: /\bSatoshiNakamoto\b/g, allow: [] },
  { name: 'Windows user folder', re: /[A-Z]:\\Users\\[A-Za-z0-9._-]+/g, allow: [/\\Users\\(me|you|user|alice|bob|name|USERNAME|<[^>]*>|%USERNAME%|Public)$/i] },
  { name: 'home folder with a user name', re: /\/(?:home|Users)\/[A-Za-z][A-Za-z0-9._-]+/g, allow: [/\/(home|Users)\/(user|me|you|alice|bob|name|nexus|runner|username|USER|linuxbrew|vscode|node|ubuntu)$/] },
  { name: 'private network address', re: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
    allow: [/^10\.20\.0\.1[25]$/ /* example addresses in a design note */, /^192\.168\.[01]\.\d+$/ /* textbook examples */, /^10\.0\.0\.\d+$/ /* textbook examples */, /^172\.16\.0\.0$/ /* name of the reserved range in a rule (RFC 1918) */] },
  { name: 'private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g, allow: [] },
  { name: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, allow: [] },
  { name: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/g, allow: [] },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, allow: [] },
  { name: 'API key shaped string', re: /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{24,}\b/g, allow: [/^sk-(ant-)?x+$/i, /^sk-\.\.\./, /^sk-(your|test|example|local|nexus)/i] },
  { name: 'long bearer token', re: /Bearer [A-Za-z0-9._~+/-]{40,}/g, allow: [] },
  { name: 'support ticket id', re: /submission `?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, allow: [] },
];
const mask = (s) => (s.length <= 10 ? s : `${s.slice(0, 6)}…${s.slice(-3)}`);

if (!args.has('--links-only')) {
  for (const file of files) {
    if (!/\.(html|js|mjs|css|json|svg|xml|txt|md)$/.test(file)) continue;
    if (rel(file).startsWith('vendor/')) continue;                       // third-party library, reviewed separately
    const text = readFileSync(file, 'utf8');
    for (const rule of SCRUB) {
      rule.re.lastIndex = 0;
      const seen = new Set();
      for (const m of text.matchAll(rule.re)) {
        const hit = m[0];
        if (seen.has(hit) || rule.allow.some((a) => a.test(hit))) continue;
        seen.add(hit);
        add('privacy', rel(file), `${rule.name}: ${mask(hit)}`);
      }
    }
  }
}

/* ---------------------------------------------------------------- 5. response headers */

const vercel = JSON.parse(readFileSync(join(SITE, 'vercel.json'), 'utf8'));
const base = (vercel.headers || []).find((h) => h.source === '/(.*)');
const csp = base && (base.headers.find((h) => h.key === 'Content-Security-Policy') || {}).value;
if (!csp) add('headers', 'vercel.json', 'no Content-Security-Policy for /(.*)');
else {
  const dir = (name) => (csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name} `)) || '').slice(name.length + 1).split(/\s+/).filter(Boolean);
  // SECURITY: these assertions keep a later edit from quietly loosening the policy.
  if (dir('script-src').join(' ') !== "'self'") add('headers', 'vercel.json', `script-src must be 'self' only, found: ${dir('script-src').join(' ')}`);
  if (dir('style-src').join(' ') !== "'self'") add('headers', 'vercel.json', `style-src must be 'self' only, found: ${dir('style-src').join(' ')}`);
  // No page talks to another address. The servers of this repository send no cross-origin permission, so the loopback
  // entries that an older version had could not make a page work.
  if (dir('connect-src').join(' ') !== "'self'") add('headers', 'vercel.json', `connect-src must be 'self' only, found: ${dir('connect-src').join(' ')}`);
  if (!dir('frame-ancestors').includes("'none'")) add('headers', 'vercel.json', "frame-ancestors must be 'none' for pages");
}
// SECURITY: a rule for a sub-folder may only be stricter: today the diagram files are the one place with a rule of their
// own, and it allows no script and no connection at all (CWE-693, CWE-1021).
for (const h of (vercel.headers || []).filter((x) => x !== base)) {
  const own = (h.headers.find((x) => x.key === 'Content-Security-Policy') || {}).value;
  if (own && !own.startsWith("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")) add('headers', 'vercel.json', `${h.source} loosens the Content-Security-Policy`);
  if (h.headers.some((x) => x.key === 'X-Frame-Options' && x.value !== 'DENY')) add('headers', 'vercel.json', `${h.source} allows framing`);
}
// A redirect to a page of this site has to lead somewhere.
for (const r of vercel.redirects || []) {
  const to = r.destination;
  if (!to.startsWith('/') || /[$:]/.test(to)) continue;
  if (!existsSync(join(SITE, to.endsWith('/') ? `${to}index.html` : to))) add('links', 'vercel.json', `redirect to a page that does not exist: ${to}`);
}

/* ---------------------------------------------------------------- 6. links to the other NEXUS sites */

if (!args.has('--links-only')) {
  // Links to the other NEXUS sites follow tools/ecosystem.json: this site keeps the pages it promises, links only
  // to pages the other sites promise, and never links to a private repository.
  // SECURITY: the manifest is validated inside checkEcosystem; a bad manifest stops the check (fail closed).
  const eco = checkEcosystem(SITE, 'p2p');
  for (const p of eco.problems) add(p.kind, p.file, p.msg);
}

/* ---------------------------------------------------------------- 7. Visual Lab specs */

// Every Visual Lab that has a spec is checked: its shape, its worked examples, that every slider and
// case changes the result, its generated scene files, and that every source file and name it cites exists
// in this repository (see labs.mjs). Its page file must match the spec byte for byte (see lab-pages.mjs).
// LAB_STRICT also refuses a lab that still uses one of the two old generic engines, whose numbers were
// not taken from any code. It stays off until every such lab is converted or removed.
// SECURITY: a lab that cites code which does not exist, or whose model breaks, fails the check (SSDF PW.7).
if (!args.has('--links-only')) {
  const LAB_STRICT = false;
  const labs = await checkLabs({ siteDir: SITE, repoDir: resolve(SITE, '..'), strict: LAB_STRICT });
  for (const p of labs.problems) add('labs', `assets/lab/specs/${p.lab}.js`, p.message);
  const entries = await loadSpecs(SITE);
  let stale = [];
  // A spec that cannot be written as a page (a line break in its title, say) is a problem, not a crash.
  try { stale = syncLabPages({ siteDir: SITE, entries, valid: (spec) => validateSpec(spec).length === 0 }).stale; } catch (e) { add('labs', 'content/lab', String(e.message).slice(0, 160)); }
  for (const id of stale) add('labs', `content/lab/${id}.page`, 'the page file is missing or out of date (run the site build)');
}

/* ---------------------------------------------------------------- 8. diagrams that were not drawn */

if (!args.has('--links-only')) {
  // The build leaves `diagrams/<hash>.failed` beside a diagram it could not draw, and the page then shows the
  // diagram's source text. That is a fault on a public page, so it fails the check. Fix the Mermaid block in the
  // document it comes from (the mark holds the parser's message and the first lines of the block) and rebuild.
  // SECURITY: only the first two lines of the mark are printed, cut to 240 characters (CWE-117).
  const dir = join(SITE, 'diagrams');
  if (existsSync(dir)) {
    for (const name of readdirSync(dir).filter((n) => n.endsWith('.failed')).sort()) {
      const note = readFileSync(join(dir, name), 'utf8').split('\n').slice(0, 2).join(' | ').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 240);
      add('diagram', `diagrams/${name}`, `this diagram could not be drawn and shows as raw text: ${note}`);
    }
  }
}

/* ---------------------------------------------------------------- 9. hand-written pages */

if (!args.has('--links-only')) for (const p of checkPages({ siteDir: SITE, repoDir: resolve(SITE, '..') }).problems) add('pages', `content/${p.file}`, p.msg);

/* ---------------------------------------------------------------- report */

if (args.has('--json')) console.log(JSON.stringify({ files: files.length, pages: htmlFiles.length, links: linkCount, problems }, null, 1));
else {
  const kinds = {};
  for (const p of problems) kinds[p.kind] = (kinds[p.kind] || 0) + 1;
  for (const p of problems.slice(0, 200)) console.log(`${p.kind.padEnd(9)} ${p.file}: ${p.msg}`);
  if (problems.length > 200) console.log(`… and ${problems.length - 200} more`);
  console.log(`checked ${files.length} files, ${htmlFiles.length} pages, ${linkCount} internal links: ${problems.length ? `${problems.length} problem(s) ${JSON.stringify(kinds)}` : 'no problems'}`);
}
process.exit(problems.length ? 1 : 0);
