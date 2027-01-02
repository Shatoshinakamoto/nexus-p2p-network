#!/usr/bin/env node
/**
 * File: site/tools/build.mjs
 * Purpose: Build the public P2P-AI documentation site into static files under
 *          `site/`. Vercel serves that folder directly with strict CSP headers
 *          (`script-src 'self'; style-src 'self'`), and the same files work
 *          locally from `python3 -m http.server`.
 *
 * What it builds:
 *   1. Hand-written pages        `site/content/**.page`         -> `site/<path>.html`
 *   2. Repository documents      allow-listed `docs/**` & specs -> `site/reference/**.html`
 *   3. Live HTTP API reference   Go gateway, accounts, hub      -> `site/api/{gateway,accounts,federation}.html`
 *   4. Benchmarks, TestHistory & Roadmap tables/charts from `HistoryTest/` & `NEXT_TODO.md`
 *   5. Mermaid diagrams          -> `site/diagrams/*.svg` (pre-rendered dark & light)
 *   6. Client JSON datasets      -> `site/assets/search-index.json`, `site/assets/history-runs.json`
 *   7. `site/sitemap.xml` and `site/.generated.json` manifest (for safe stale-file cleanup)
 *
 * Usage:   node build.mjs [--no-diagrams] [--quiet]
 *          node build.mjs --page <section>/<id>   render one hand-written page as a trial and write nothing
 * Exit codes: 0 built; 1 a page failed to build; 2 wrong usage.
 *
 * Trust boundary: every input is a file inside this repository. Public output
 *          is governed by the allow-list in `lib/docs.mjs`, redacted through
 *          `lib/scrub.mjs`, and audited again by `tools/check.mjs`.
 *
 * Security controls:
 *   - CWE-79 / CSP: zero inline scripts, zero inline styles, zero event handlers;
 *     all text escaped by `lib/md.mjs` and build generators.
 *   - CWE-22: emitted and pruned paths are resolved and strictly constrained
 *     inside `site/`.
 *   - CWE-78: `git` invoked via `execFileSync` with fixed argv array (no shell).
 *   - CWE-200 / CWE-532: allow-list publishing + mandatory `scrubText()` redaction.
 *
 * Dependencies: see `site/tools/package.json` (all pinned, build time only).
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeRenderer, esc, escAttr } from './lib/md.mjs';
import { renderPage, rootOf } from './lib/shell.mjs';
import { loadEcosystem, ecoHome, ecoCredits, ecoLabs, hidePrivate, unlinkUnlisted } from './ecosystem.mjs';
import { extractApi, loadSources } from './lib/api.mjs';
import { collectDocs, deniedList, docResolvers, relUrl, REFERENCE_GROUPS } from './lib/docs.mjs';
import { loadRoadmap, roadmapGenerators } from './lib/roadmap.mjs';
import { scanEnv } from './lib/envscan.mjs';
import { makeGenerators, statusBadge, snippet } from './lib/gen.mjs';
import { apiServicePage } from './lib/apipages.mjs';
import { renderDiagrams, failedDiagrams } from './lib/mermaid.mjs';
import { loadBenchmarks, benchmarkGenerators } from './lib/benchmarks.mjs';
import { loadTestHistory, testHistoryGenerators } from './lib/test-history.mjs';
import { loadSpecs, writeWrappers } from './labs.mjs';
import { syncLabPages, labSpecHtml } from './lab-pages.mjs';
import { validateSpec } from '../assets/lab/studio-model.js';

const TOOLS = dirname(fileURLToPath(import.meta.url));
const SITE = resolve(TOOLS, '..');
const REPO = resolve(SITE, '..');
const CONTENT = join(SITE, 'content');
const REPO_URL = 'https://github.com/Shatoshinakamoto/nexus-p2p-network';
const PUBLIC_URL = 'https://p2p-ai-docs.vercel.app';
const args = new Set(process.argv.slice(2));
// A trial render of one page for its writer: links, generators, facts and transcripts are checked, no file is written.
// SECURITY: the name is compared with the loaded pages and never used as a path (CWE-22).
const TRIAL = args.has('--page') ? String(process.argv[process.argv.indexOf('--page') + 1] || '') : '';
if (args.has('--page') && !/^[a-z-]+\/[a-z0-9-]+$/.test(TRIAL)) { console.error('usage: node build.mjs [--no-diagrams] [--quiet] | --page <section>/<id>'); process.exit(2); }
const QUIET = args.has('--quiet') || !!TRIAL;
const log = (...a) => { if (!QUIET) console.log(...a); };
const warnings = [];
const warn = (m) => { warnings.push(m); };

/** The shared list of public NEXUS sites (validated on load); this site's id in it is `p2p`. */
const ECO = loadEcosystem();
const ECO_ID = 'p2p';

const SITE_INFO = {
  eco: ECO,
  ecoId: ECO_ID,
  name: 'NEXUS P2P Network',
  description: 'NEXUS P2P Network: peer-to-peer AI inference network with federated Go gateways, multi-language compute nodes, NEXUS Engine routing, universal sandboxes, and C++20 distributed sharded execution.',
  repo: REPO_URL,
  nav: [
    { title: 'Learn', url: 'learn/index.html', match: 'learn' },
    { title: 'Tutorials', url: 'tutorials/index.html', match: 'tutorials' },
    { title: 'Examples', url: 'examples/index.html', match: 'examples' },
    { title: 'Visual Lab', url: 'lab/index.html', match: 'lab' },
    { title: 'Gallery', url: 'gallery/index.html', match: 'gallery' },
    { title: 'API', url: 'api/index.html', match: 'api' },
    { title: 'Benchmarks', url: 'benchmarks/index.html', match: 'benchmarks' },
    { title: 'TestHistory', url: 'test-history/index.html', match: 'test-history' },
    { title: 'Reference', url: 'reference/index.html', match: 'reference' },
    { title: 'Roadmap', url: 'roadmap/index.html', match: 'roadmap' },
  ],
};

/* ------------------------------------------------------------------ helpers */

/** Run git with a fixed argument list (no shell, CWE-78). Returns '' when git is unavailable. */
function git(...argv) {
  try { return execFileSync('git', ['-C', REPO, ...argv], { encoding: 'utf8', timeout: 20000 }).trim(); } catch { return ''; }
}

/** Parse the `--- key: value ---` block at the top of a `.page` file (CRLF normalized). */
function frontMatter(raw, file) {
  const text = raw.replace(/\r\n/g, '\n');
  if (!text.startsWith('---\n')) return { meta: {}, body: text };
  const end = text.indexOf('\n---\n', 4);
  if (end === -1) throw new Error(`${file}: front matter is not closed`);
  const meta = {};
  for (const line of text.slice(4, end).split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const i = line.indexOf(':');
    if (i === -1) throw new Error(`${file}: bad front matter line: ${line}`);
    // A value in double quotes, as in YAML, is the text between them. Without this the quotes stood in the page title.
    meta[line.slice(0, i).trim()] = line.slice(i + 1).trim().replace(/^"(.*)"$/, '$1');
  }
  return { meta, body: text.slice(end + 5) };
}

/** Recursively list files below a folder matching suffix `ext`, normalized to POSIX slashes. */
function walk(dir, ext, base = dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, ext, base, out);
    else if (name.endsWith(ext)) out.push(relative(base, p).split(sep).join('/'));
  }
  return out;
}

/** Visible text of an HTML fragment, for the client search index. */
function plainText(html) {
  return html.replace(/<(script|style|svg|math)[\s\S]*?<\/\1>/g, ' ').replace(/<textarea[\s\S]*?<\/textarea>/g, ' ')
    .replace(/<[^>]+>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ').trim();
}

/* ------------------------------------------------------------------ inputs */

log('reading the P2P-AI repository …');
const sources = loadSources(REPO);
const fallbackPath = join(CONTENT, 'api-descriptions.json');
const fallbackDescriptions = existsSync(fallbackPath) ? JSON.parse(readFileSync(fallbackPath, 'utf8')) : {};
const api = extractApi(REPO, fallbackDescriptions, sources);
const roadmap = loadRoadmap(REPO);
const benchmarks = loadBenchmarks(REPO);
const testHistory = loadTestHistory(REPO);
const envVars = scanEnv(REPO);
const docs = collectDocs(REPO);
const published = new Map(docs.map((d) => [d.src, d.url]));
const screenshots = new Set(existsSync(join(SITE, 'screenshots')) ? readdirSync(join(SITE, 'screenshots')) : []);
const galleryPath = join(CONTENT, 'gallery.json');
const gallery = existsSync(galleryPath) ? JSON.parse(readFileSync(galleryPath, 'utf8')) : [];

const transcriptsById = new Map();
const transcriptsByRoute = new Map();
for (const f of walk(join(CONTENT, 'transcripts'), '.json')) {
  const t = JSON.parse(readFileSync(join(CONTENT, 'transcripts', f), 'utf8'));
  transcriptsById.set(t.id, t);
  const key = `${t.method} ${t.route || t.path}`;
  if (!transcriptsByRoute.has(key) && t.target) transcriptsByRoute.set(`${t.target}:${key}`, t);
}
const transcriptsFor = (svc) => ({ byId: transcriptsById, byRoute: { get: (k) => transcriptsByRoute.get(`${svc}:${k}`) } });

/* ------------------------------------------------------------------ site pages */

const sectionConfig = new Map();
for (const f of walk(CONTENT, '_section.json')) {
  sectionConfig.set(f.split('/')[0], JSON.parse(readFileSync(join(CONTENT, f), 'utf8')));
}

// Visual Labs that have a spec (assets/lab/specs/<id>.js): their two scene files and their page file are
// generated from the spec before the pages are read, so a lab page can only say what its model says.
// SECURITY: a spec that fails its shape check gets no page here; check-labs.mjs reports it (fail closed).
const LAB_SPEC_ENTRIES = await loadSpecs(SITE);
const labSpecOk = (spec) => validateSpec(spec).length === 0;
/** @type {Map<string, object>} valid lab specs by lab id */
const LAB_SPECS = new Map(LAB_SPEC_ENTRIES.filter((e) => !e.error && e.spec && e.spec.id === e.id && labSpecOk(e.spec)).map((e) => [e.id, e.spec]));
if (!TRIAL) {
  writeWrappers(SITE);
  syncLabPages({ siteDir: SITE, entries: LAB_SPEC_ENTRIES, write: true, valid: labSpecOk });
}

/** @type {Array<object>} every page of the site: hand-written, API reference, and rendered repository docs */
const pages = [];
for (const f of walk(CONTENT, '.page')) {
  const { meta, body } = frontMatter(readFileSync(join(CONTENT, f), 'utf8'), f);
  const url = f.replace(/\.page$/, '.html');
  const section = url.includes('/') ? url.split('/')[0] : '';
  const cfg = sectionConfig.get(section) || {};
  pages.push({
    kind: 'page',
    file: f,
    url,
    section,
    body,
    meta,
    isIndex: posix.basename(url) === 'index.html',
    title: meta.title || '',
    description: meta.description || '',
    group: meta.group || '',
    order: meta.order ? Number(meta.order) : 500,
    layout: meta.layout || cfg.layout || 'doc',
    status: meta.status || '',
    kicker: meta.kicker || '',
    hidden: meta.hidden === 'true',
  });
}

// Generated API service pages participate in navigation & search identically to hand-written pages.
const apiOrder = { gateway: 10, accounts: 20, federation: 30 };
for (const svc of api.services) {
  pages.push({
    kind: 'api',
    svc,
    url: `api/${svc.id}.html`,
    section: 'api',
    group: 'Services',
    order: apiOrder[svc.id] || 40,
    title: `${svc.title} API`,
    description: `${svc.routes.length} routes: ${svc.blurb}`,
    layout: 'doc',
    meta: {},
  });
}

for (const d of docs) {
  pages.push({
    kind: 'doc',
    doc: d,
    url: d.url,
    section: 'reference',
    group: d.group,
    title: d.title,
    description: '',
    layout: 'doc',
    meta: {},
    order: 500,
  });
}

for (const g of REFERENCE_GROUPS) {
  if (docs.some((d) => d.group === g.key)) {
    pages.push({
      kind: 'ref-index',
      refGroup: g,
      url: `reference/${g.key}/index.html`,
      section: 'reference',
      group: g.key,
      isIndex: true,
      title: g.title,
      description: g.blurb,
      layout: 'doc',
      meta: {},
      order: 0,
    });
  }
}

for (const p of pages) {
  const cfg = sectionConfig.get(p.section) || {};
  const gi = (cfg.groups || []).indexOf(p.group);
  p.sort = (gi === -1 ? 999 : gi) * 100000 + p.order * 100;
}
const byUrl = new Map(pages.map((p) => [p.url, p]));
if (byUrl.size !== pages.length) throw new Error('build.mjs: two pages share one URL');

/* ------------------------------------------------------------------ sidebars */

function sectionSidebar(section) {
  const cfg = sectionConfig.get(section) || {};
  const list = pages.filter((p) => p.section === section && !p.hidden).sort((a, b) => a.sort - b.sort || a.title.localeCompare(b.title));
  const index = list.find((p) => p.isIndex && p.url === `${section}/index.html`);
  const groups = [];
  if (index) groups.push({ title: cfg.title || section, items: [{ title: 'Overview', url: index.url }], open: true });
  for (const p of list) {
    if (p === index) continue;
    const name = p.group || 'More';
    let g = groups.find((x) => x.title === name);
    if (!g) { g = { title: name, items: [] }; groups.push(g); }
    g.items.push({ title: p.meta.nav || p.title, url: p.url });
  }
  return groups;
}

function referenceSidebar(group) {
  const out = [{ title: 'Reference', items: [{ title: 'All groups', url: 'reference/index.html' }], open: true }];
  for (const g of REFERENCE_GROUPS) {
    const list = docs.filter((d) => d.group === g.key);
    if (!list.length) continue;
    if (g.key !== group) { out.push({ title: `${g.title} (${list.length})`, url: `reference/${g.key}/index.html` }); continue; }
    const subs = new Map();
    for (const d of list) { if (!subs.has(d.sub)) subs.set(d.sub, []); subs.get(d.sub).push(d); }
    for (const [sub, ds] of [...subs].sort((a, b) => a[0].localeCompare(b[0]))) {
      ds.sort((a, b) => a.label.localeCompare(b.label));
      const items = ds.map((d) => ({ title: d.label, url: d.url }));
      if (!sub) items.unshift({ title: `${g.title}: overview`, url: `reference/${g.key}/index.html` });
      out.push({ title: sub ? `${g.title} / ${sub.replace(/-/g, ' ')}` : g.title, items, open: true });
    }
  }
  return out;
}

const sidebarCache = new Map();
function sidebarFor(page) {
  const key = page.section === 'reference' ? `reference:${page.kind === 'page' ? '' : page.group}` : page.section;
  if (!sidebarCache.has(key)) {
    sidebarCache.set(
      key,
      page.section === 'reference'
        ? referenceSidebar(page.kind === 'page' ? '' : page.group)
        : sectionSidebar(page.section),
    );
  }
  return sidebarCache.get(key);
}

/* ------------------------------------------------------------------ facts and generators */

// At publish time Vercel may give no usable git history; it names the commit in VERCEL_GIT_COMMIT_SHA.
// SECURITY: only a hexadecimal object name is accepted from the environment before it is written into pages (CWE-79).
const publishedSha = /^[0-9a-f]{40}$/.test(process.env.VERCEL_GIT_COMMIT_SHA || '') ? process.env.VERCEL_GIT_COMMIT_SHA.slice(0, 9) : '';
const commit = git('rev-parse', '--short', 'HEAD') || publishedSha || 'unknown';
const commitDate = git('show', '-s', '--format=%cs', 'HEAD') || '';
const labPages = pages.filter((p) => p.section === 'lab' && !p.isIndex);

const routesTotal = api.counts.gateway + api.counts.accounts + api.counts.federation;
const facts = {
  'routes.gateway': api.counts.gateway,
  'routes.accounts': api.counts.accounts,
  'routes.federation': api.counts.federation,
  'routes.total': routesTotal,
  'docs.count': docs.length,
  'env.count': envVars.size,
  'lab.scenes': labPages.length,
  'tutorials.count': pages.filter((p) => p.section === 'tutorials' && !p.isIndex).length,
  'learn.count': pages.filter((p) => p.section === 'learn' && !p.isIndex).length,
  'examples.count': pages.filter((p) => p.section === 'examples' && !p.isIndex).length,
  'benchmarks.runs': benchmarks.benchRuns.length,
  'history.runs': testHistory.runs.length,
  'history.areas': testHistory.areas.length,
  'tests.runs': testHistory.runs.length,
  'tests.pass': testHistory.verdicts.pass || 0,
  'tests.fail': testHistory.verdicts.fail || 0,
  'tests.partial': testHistory.verdicts.partial || 0,
  'tests.invalid': testHistory.verdicts.invalid || 0,
  'roadmap.adr039.done': roadmap.adr039Totals.verified,
  'roadmap.adr039.total': roadmap.adr039Totals.total,
  'roadmap.adr038.done': roadmap.adr038Totals.verified,
  'roadmap.adr038.total': roadmap.adr038Totals.total,
  'roadmap.master.done': roadmap.masterPhaseTotals.verified,
  'roadmap.master.total': roadmap.masterPhaseTotals.total,
  'roadmap.cpp.done': roadmap.cppTodoTotals.verified,
  'roadmap.cpp.total': roadmap.cppTodoTotals.total,
  'screenshots.count': gallery.length,
  'build.commit': commit,
  'build.date': commitDate,
};

/** Replace `{{fact}}` placeholders; fail loudly on unknown keys so no stale count ships. */
function substitute(text, file) {
  return text.replace(/\{\{([a-zA-Z0-9_.]+)\}\}/g, (_m, k) => {
    if (!(k in facts)) throw new Error(`${file}: unknown fact {{${k}}}`);
    return String(facts[k]);
  });
}
// The title and the description of a page may name facts too. They are used in the page head, the search index and the lists.
for (const p of pages) if (p.kind === 'page') { p.title = substitute(p.title, p.file); p.description = substitute(p.description, p.file); }

const ctx = {
  repo: REPO,
  repoUrl: REPO_URL,
  sources,
  api,
  roadmap,
  benchmarks,
  testHistory,
  docs,
  published,
  pages,
  gallery,
  env: envVars,
  transcripts: transcriptsById,
  denied: deniedList(),
};

const baseGen = makeGenerators(ctx);
const extraGens = {
  ...benchmarkGenerators(ctx),
  ...testHistoryGenerators(ctx),
  ...roadmapGenerators(ctx),
};

const gen = (name, info, body, env) => {
  if (name in extraGens) return extraGens[name](info, body, env);
  // Cards and tables for the other NEXUS sites, from the shared manifest (so every site lists the same facts).
  if (name === 'ecosystem') return ecoHome(ECO, ECO_ID, rootOf(env.pageUrl));
  if (name === 'ecosystem-credits') return ecoCredits(ECO, ECO_ID, rootOf(env.pageUrl));
  if (name === 'ecosystem-labs') return ecoLabs(ECO, ECO_ID);
  if (name === 'lab-spec') {
    // ```gen lab-spec <lab id>   -> the whole body of a lab page, taken from the lab's spec.
    // SECURITY: the id is looked up in the map of loaded specs, never used as a path (CWE-22); the HTML
    // is built with every spec value escaped (CWE-79, see lab-pages.mjs).
    const spec = LAB_SPECS.get(info._[2] || '');
    if (!spec) throw new Error(`gen lab-spec: there is no valid lab spec named "${String(info._[2] || '').slice(0, 80)}"`);
    env.needsLab = true;
    env.labScenes.push(spec.id);
    return labSpecHtml(spec, REPO_URL);
  }
  if (name === 'lab-list') {
    const list = labPages.filter((p) => !info.group || p.group === info.group).sort((a, b) => a.sort - b.sort || a.title.localeCompare(b.title));
    return `<div class="cards lab-cards">${list.map((p) => `<a class="card card-lab" href="${escAttr(relUrl(env.pageUrl, p.url))}" data-scene-thumb="${escAttr(p.meta.scene || '')}">` +
      `<span class="card-kicker">${esc(p.group || 'Scene')}</span><span class="card-title">${esc(p.title)}</span><span class="card-text">${esc(p.description)}</span></a>`).join('')}</div>`;
  }
  if (name === 'build-stamp') {
    return `<p id="build">Built from the NEXUS P2P Network repository at commit <code>${esc(commit)}</code>${commitDate ? ` (${esc(commitDate)})` : ''}. ` +
      `${routesTotal} Go HTTP routes (${api.counts.gateway} gateway, ${api.counts.accounts} accounts, ${api.counts.federation} federation), ` +
      `${docs.length} repository documents, ${envVars.size} environment variable names, ${benchmarks.benchRuns.length} benchmark/perf runs, ` +
      `and ${testHistory.runs.length} archived HistoryTest runs were indexed from that commit.</p>\n`;
  }
  return baseGen(name, info, body, env);
};

/* ------------------------------------------------------------------ rendering */

const mdPage = makeRenderer({ html: true, math: true });
const mdDoc = makeRenderer({ html: false, math: 'tolerant' });
const allDiagrams = new Map();
let failed = args.has('--no-diagrams') ? null : failedDiagrams(join(SITE, 'diagrams'));

function pageResolvers(page) {
  const root = rootOf(page.url);
  return {
    root,
    pageUrl: page.url,
    resolveLink(href) {
      if (!href) return { href: '#' };
      if (href.startsWith('#')) return { href };
      if (/^(https?:|mailto:)/i.test(href)) return { href, external: true };
      if (href.startsWith('repo:')) {
        const [p, frag = ''] = href.slice(5).split('#');
        const abs = join(REPO, p);
        if (!existsSync(abs)) throw new Error(`${page.file}: repo: link to a missing path: ${p}`);
        const kind = statSync(abs).isDirectory() ? 'tree' : 'blob';
        return { href: `${REPO_URL}/${kind}/main/${p}${frag ? `#${frag}` : ''}`, external: true, source: true };
      }
      if (href.startsWith('doc:')) {
        const [p, frag = ''] = href.slice(4).split('#');
        if (!published.has(p)) throw new Error(`${page.file}: doc: link to an unpublished document: ${p}`);
        return { href: relUrl(page.url, published.get(p)) + (frag ? `#${frag}` : '') };
      }
      // SECURITY: reject unsafe schemes such as javascript:, data:, file: (CWE-79, CWE-601).
      if (/^[a-z][a-z0-9+.-]*:/i.test(href)) throw new Error(`${page.file}: link scheme not allowed: ${href}`);
      if (href.startsWith('/')) return { href: root + href.slice(1) };
      return { href };
    },
    resolveImage(src) {
      if (/^https?:/i.test(src)) throw new Error(`${page.file}: remote image not allowed: ${src}`);
      return src.startsWith('/') ? root + src.slice(1) : src;
    },
  };
}

function metaBox(page) {
  const m = page.meta;
  const root = rootOf(page.url);
  const links = [];
  if (m.lab) {
    for (const scene of m.lab.split(',').map((s) => s.trim()).filter(Boolean)) {
      const lp = byUrl.get(`lab/${scene}.html`);
      if (!lp) throw new Error(`${page.file}: lab scene page not found: ${scene}`);
      links.push(`<a class="pill pill-lab" href="${escAttr(root + lp.url)}">Interactive 3D Lab: ${esc(lp.title)}</a>`);
    }
  }
  if (m.ref) {
    for (const ref of m.ref.split(',').map((s) => s.trim()).filter(Boolean)) {
      if (!published.has(ref)) throw new Error(`${page.file}: ref is not a published document: ${ref}`);
      const d = docs.find((x) => x.src === ref);
      links.push(`<a class="pill" href="${escAttr(root + d.url)}">Reference: ${esc(d.label)}</a>`);
    }
  }
  if (m.api) {
    const [svc, prefix] = m.api.includes(' ') ? m.api.split(' ') : ['gateway', m.api];
    const service = api.services.find((s) => s.id === svc);
    const fam = service && service.families.find((f) => f.routes.some((r) => r.path.startsWith(prefix)));
    if (!fam) throw new Error(`${page.file}: api: no ${svc} routes under ${prefix}`);
    links.push(`<a class="pill" href="${escAttr(`${root}api/${svc}.html#family-${fam.key.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase()}`)}">API routes: ${esc(fam.title)}</a>`);
  }
  if (m.tutorial) {
    const tp = byUrl.get(`tutorials/${m.tutorial}.html`);
    if (!tp) throw new Error(`${page.file}: tutorial not found: ${m.tutorial}`);
    links.push(`<a class="pill" href="${escAttr(root + tp.url)}">Tutorial: ${esc(tp.title)}</a>`);
  }
  if (!m.status && !links.length) return '';
  const status = m.status ? `<p class="meta-status">${statusBadge(m.status)}${m.status_note ? ` <span class="meta-note">${snippet(m.status_note)}</span>` : ''}</p>` : '';
  return `<div class="page-meta">${status}${links.length ? `<p class="meta-links">${links.join('')}</p>` : ''}</div>\n`;
}

function renderOne(page) {
  if (page.kind === 'page') {
    const env = { ...pageResolvers(page), transcripts: transcriptsById, gen, failedDiagrams: failed || undefined };
    let html = mdPage.render(substitute(page.body, page.file), env);
    if (!page.title) page.title = env.h1 || page.url;
    const box = metaBox(page);
    if (box) html = html.includes('</h1>') ? html.replace('</h1>', `</h1>\n${box}`) : box + html;
    for (const [h, c] of env.mermaid) allDiagrams.set(h, c);
    for (const id of env.missingTranscripts) warn(`${page.file}: transcript not recorded: ${id}`);
    const scripts = [...(page.meta.scripts ? page.meta.scripts.split(',').map((s) => s.trim()).filter(Boolean) : [])];
    if (env.needsLab) scripts.push('assets/lab/boot.js');
    if (html.includes('data-api-tools') || html.includes('data-filter-table')) scripts.push('assets/tables.js');
    if (html.includes('data-history-explorer')) scripts.push('assets/history-explorer.js');
    return { html, toc: env.toc, scripts, diagrams: [...env.mermaid.keys()] };
  }
  if (page.kind === 'doc') {
    const d = page.doc;
    const r = docResolvers(d, published, { repo: REPO, repoUrl: REPO_URL, screenshots, warn });
    const env = { ...r, pageUrl: d.url, failedDiagrams: failed || undefined };
    let html = mdDoc.render(d.text, env);
    let toc = env.toc;
    // Enforce exactly one <h1> per page for accessibility and check.mjs structure validation.
    const h1s = (html.match(/<h1[ >]/g) || []).length;
    if (h1s !== 1) {
      if (h1s > 1) html = html.replace(/<(\/?)h([1-5])([ >])/g, (_m, slash, n, end) => `<${slash}h${Number(n) + 1}${end}`);
      html = `<h1>${esc(d.title)}</h1>\n${html}`;
      toc = [...html.matchAll(/<h([23]) id="([^"]+)">([\s\S]*?)<\/h\1>/g)].map((m) => ({
        level: Number(m[1]),
        id: m[2],
        text: m[3].replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&'),
      }));
    }
    for (const [h, c] of env.mermaid) allDiagrams.set(h, c);
    return { html, toc, scripts: [], diagrams: [...env.mermaid.keys()], source: d.src };
  }
  if (page.kind === 'api') {
    const learnLinks = new Map();
    for (const p of pages) {
      if (p.kind !== 'page' || !p.meta.api) continue;
      const [svc, prefix] = p.meta.api.includes(' ') ? p.meta.api.split(' ') : ['gateway', p.meta.api];
      if (svc !== page.svc.id) continue;
      const fam = page.svc.families.find((f) => f.routes.some((r) => r.path.startsWith(prefix)));
      if (fam && !learnLinks.has(fam.key)) learnLinks.set(fam.key, { url: p.url, title: p.title });
    }
    const out = apiServicePage(page.svc, { repoUrl: REPO_URL, transcripts: transcriptsFor(page.svc.id), learnLinks, root: rootOf(page.url) });
    return { html: out.html, toc: out.toc, scripts: ['assets/tables.js'], diagrams: [], extraText: out.text };
  }
  if (page.kind === 'ref-index') {
    const g = page.refGroup;
    const list = docs.filter((d) => d.group === g.key).sort((a, b) => (a.sub || '').localeCompare(b.sub || '') || a.label.localeCompare(b.label));
    let html = `<h1>${esc(g.title)} <span class="count">${list.length}</span></h1>\n<p class="lead">${esc(g.blurb)}</p>\n` +
      `<p>Rendered from the NEXUS P2P Network repository's own allow-listed Markdown documentation with privacy scrubbing enabled.</p>\n`;
    let sub = null;
    for (const d of list) {
      if (d.sub !== sub) {
        if (sub !== null) html += '</ul>\n';
        sub = d.sub;
        html += `${sub ? `<h2 id="${escAttr(sub.replace(/[^a-z0-9]+/g, '-'))}">${esc(sub.replace(/-/g, ' '))}</h2>\n` : ''}<ul class="page-list">\n`;
      }
      html += `<li><a href="${escAttr(relUrl(page.url, d.url))}">${esc(d.title)}</a> <span class="muted"><code>${esc(d.src)}</code></span></li>\n`;
    }
    html += '</ul>\n';
    return { html, toc: [], scripts: [], diagrams: [] };
  }
  throw new Error(`build.mjs: unknown page kind ${page.kind}`);
}

if (TRIAL) {
  const page = pages.find((p) => p.file === `${TRIAL}.page`);
  if (!page) { console.error(`build.mjs: no such page: ${TRIAL}`); process.exit(2); }
  const bad = [];
  try {
    const { html, toc } = renderOne(page);
    const targets = new Set([...pages.map((p) => p.url), ...pages.map((p) => p.url.replace(/index\.html$/, ''))]);
    const own = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]).concat(toc.map((t) => t.id)));
    for (const m of html.matchAll(/\s(?:href|src)="([^"#]*)(?:#([^"]*))?"/g)) {
      if (/^(https?:|mailto:|data:)/.test(m[1])) continue;
      if (!m[1]) { if (m[2] && !own.has(m[2])) bad.push(`link to a heading that is not on this page: #${m[2]}`); continue; }
      const url = posix.normalize(posix.join(posix.dirname(page.url), m[1]));
      // A new diagram is drawn by the next full build; check.mjs then looks for the picture itself.
      if (/^diagrams\/[0-9a-f]{16}-(light|dark)\.svg$/.test(url) || targets.has(url) || existsSync(join(SITE, url))) continue;
      bad.push(`link to a page that does not exist: ${m[1]}`);
    }
  } catch (err) { bad.push(String(err.message)); }
  bad.push(...warnings.filter((w) => w.startsWith(page.file)));
  for (const b of new Set(bad)) console.log(`${page.file}: ${b.replace(`${page.file}: `, '')}`);
  process.exit(bad.length ? 1 : 0);
}

log(`rendering ${pages.length} pages …`);
const rendered = new Map();
for (const page of pages) {
  try {
    rendered.set(page.url, renderOne(page));
  } catch (err) {
    console.error(`BUILD FAILED in ${page.file || page.url}: ${err.message}`);
    process.exit(1);
  }
}

/* ------------------------------------------------------------------ diagrams */

if (!args.has('--no-diagrams')) {
  // The publishing machine has no browser. A diagram that has no committed picture is shown there as its source
  // text instead of stopping the publish. Everywhere else a missing browser still fails the build.
  let res; const undrawn = new Set();
  try {
    res = await renderDiagrams(allDiagrams, join(SITE, 'diagrams'));
  } catch (err) {
    if (process.env.VERCEL !== '1') throw err;
    for (const hash of allDiagrams.keys()) if (!existsSync(join(SITE, 'diagrams', `${hash}-dark.svg`))) undrawn.add(hash);
    res = { rendered: 0, cached: allDiagrams.size - undrawn.size, failed: [] };
    warn(`no browser: ${undrawn.size} new diagram(s) are shown as their source`);
  }
  log(`diagrams: ${allDiagrams.size} total, ${res.rendered} rendered now, ${res.cached} from cache, ${res.failed.length} failed`);
  const nowFailed = new Set([...failedDiagrams(join(SITE, 'diagrams')), ...undrawn]);
  const changed = [...nowFailed].some((h) => !failed.has(h)) || [...failed].some((h) => !nowFailed.has(h));
  failed = nowFailed;
  for (const f of res.failed) warn(`diagram ${f.hash} could not be rendered: ${f.error}`);
  if (changed) {
    for (const page of pages) {
      const r = rendered.get(page.url);
      if (r.diagrams.some((h) => failed.has(h))) rendered.set(page.url, renderOne(page));
    }
  }
}

/* ------------------------------------------------------------------ write */

const written = [];
function emit(rel, raw) {
  const out = resolve(SITE, rel);
  // SECURITY: the name of a private repository never leaves the repository through a page or a data file (CWE-200).
  // A repository document may link to any repository; on the site only the public ones keep their link.
  const content = hidePrivate(rel.startsWith('reference/') ? unlinkUnlisted(raw) : raw);
  // SECURITY: output path must stay strictly inside site/ (CWE-22).
  if (!out.startsWith(SITE + sep)) throw new Error(`build.mjs: output path escapes site/: ${rel}`);
  mkdirSync(dirname(out), { recursive: true });
  if (!existsSync(out) || readFileSync(out, 'utf8') !== content) writeFileSync(out, content);
  written.push(rel);
}

const searchIndex = [];
const SECTION_LABEL = {
  '': 'Home',
  learn: 'Learn',
  tutorials: 'Tutorial',
  examples: 'Example',
  lab: 'Visual Lab',
  gallery: 'Gallery',
  api: 'API',
  benchmarks: 'Benchmarks',
  'test-history': 'TestHistory',
  reference: 'Reference',
  roadmap: 'Roadmap',
};

for (const page of pages) {
  const r = rendered.get(page.url);
  const groups = sidebarFor(page);
  const flat = groups.flatMap((g) => g.items || []);
  const at = flat.findIndex((i) => i.url === page.url);
  const crumbs = [];
  if (page.section) {
    crumbs.push({
      title: SECTION_LABEL[page.section] === 'Tutorial' ? 'Tutorials' : SECTION_LABEL[page.section] === 'Example' ? 'Examples' : SECTION_LABEL[page.section],
      url: `${page.section}/index.html`,
    });
  }
  if (page.kind === 'doc' || page.kind === 'ref-index') {
    const g = REFERENCE_GROUPS.find((x) => x.key === page.group);
    if (g && page.kind === 'doc') crumbs.push({ title: g.title, url: `reference/${g.key}/index.html` });
  } else if (page.group && !page.isIndex) {
    crumbs.push({ title: page.group });
  }
  if (!page.isIndex || page.kind === 'ref-index') crumbs.push({ title: page.title });

  const html = renderPage({
    url: page.url,
    title: page.title,
    description: page.description,
    layout: page.layout,
    html: r.html,
    toc: r.toc,
    section: page.section,
    scripts: [...new Set(r.scripts)],
    source: r.source,
    crumbs: page.url === 'index.html' ? [] : crumbs,
    prev: at > 0 ? flat[at - 1] : null,
    next: at !== -1 && at < flat.length - 1 ? flat[at + 1] : null,
    showToc: page.meta.toc !== 'false',
  }, SITE_INFO, groups);
  emit(page.url, html);

  const text = plainText(r.html) + (r.extraText ? ` ${r.extraText}` : '');
  const ids = new Set(text.match(/\b(?:(?:GATEWAY|P2P|NODE|OLLAMA|FEDERATION|STUN|WINBOX|NEXUS)_[A-Z0-9_]+|ADR-\d{3}|P[0-4]\.\d+|\/(?:v1|api|admin)\/[A-Za-z0-9_/:{}.-]+|[a-z0-9]+(?:_[a-z0-9]+)+)\b/g) || []);
  searchIndex.push({
    u: page.url,
    t: page.title,
    s: SECTION_LABEL[page.section] || '',
    d: page.description || '',
    h: r.toc.map((x) => x.text).join(' · ').slice(0, 1200),
    x: text.slice(0, 1800),
    k: [...ids].join(' ').slice(0, 6000),
  });
}

emit('assets/search-index.json', JSON.stringify(searchIndex));
emit('assets/history-runs.json', testHistory.clientJson);
emit('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${
  pages.map((p) => `  <url><loc>${PUBLIC_URL}/${p.url === 'index.html' ? '' : p.url.replace(/(^|\/)index\.html$/, '$1')}</loc></url>`).join('\n')}\n</urlset>\n`);

for (const name of existsSync(join(SITE, 'diagrams')) ? readdirSync(join(SITE, 'diagrams')) : []) {
  if (name.endsWith('.svg')) written.push(`diagrams/${name}`);
}

// Prune stale generated files recorded by an earlier build.
const manifestPath = join(SITE, '.generated.json');
const previous = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')).files : [];
const now = new Set(written);
let removed = 0;
for (const rel of previous) {
  const abs = resolve(SITE, rel);
  // SECURITY: delete only inside site/ and only files recorded by build.mjs (CWE-22).
  if (!now.has(rel) && abs.startsWith(SITE + sep) && existsSync(abs) && /\.(html|svg|json|xml)$/.test(rel)) {
    rmSync(abs);
    removed += 1;
  }
}
writeFileSync(manifestPath, `${JSON.stringify({ note: 'Files written by site/tools/build.mjs. Do not edit by hand; edit sources and rebuild.', files: [...now].sort() }, null, 1)}\n`);

for (const w of warnings) console.warn(`warning: ${w}`);
console.log(`built ${pages.length} pages (${pages.filter((p) => p.kind === 'page').length} hand-written, ${docs.length} repo docs, ${api.services.length} API pages), ` +
  `${allDiagrams.size} diagrams, ${searchIndex.length} search entries, ${removed} stale files removed, ${warnings.length} warnings`);
