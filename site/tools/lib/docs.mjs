/**
 * File: site/tools/lib/docs.mjs
 * Purpose: Allow-list collector and link/image resolver for repository Markdown
 *          documentation published under `site/reference/`. Ensures only
 *          approved documentation folders and top-level specs are published,
 *          and passes every document through `scrubText()` before rendering.
 *
 * Inputs:  repository tree (read only).
 * Outputs: `collectDocs(repo)`, `deniedList()`, `relUrl()`, `docResolvers()`,
 *          and `REFERENCE_GROUPS`.
 *
 * Trust boundary: repository docs may contain local developer paths, machine
 *          identifiers, or internal notes. Every document enters `scrubText()`
 *          before rendering, and sensitive files (`DOCUMENTATION.md`,
 *          `docs/SECURITY-LOG.md`, `docs/history/`) are explicitly denied.
 *
 * Security controls:
 *   - CWE-200 / CWE-532: strict allow-list of publishable folders and files,
 *     explicit deny-list for internal security logs/history and 5.4 MB monolith,
 *     plus mandatory `scrubText()` redaction before HTML rendering.
 *   - CWE-22 (Path Traversal): relative link targets are normalized and bound
 *     to stay strictly inside the repository root.
 *   - CWE-79 / CWE-601: only safe relative links, `http:`, `https:`, and `mailto:`
 *     schemes survive; remote images are refused (`img-src 'self'`).
 *
 * Dependencies: Node standard library (`fs`, `path`), `./scrub.mjs`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { scrubText } from './scrub.mjs';

/** Reference groups in sidebar order: key -> title and one-line description. */
export const REFERENCE_GROUPS = [
  { key: 'features', title: 'Features', blurb: 'What each part does, how it is built, how it is kept safe and which run tested it.' },
  { key: 'commands', title: 'Commands', blurb: 'Programs and scripts with every option, exit code and examples.' },
  { key: 'configuration', title: 'Configuration', blurb: 'Compose files and settings: every key, its default and its effect on safety.' },
  { key: 'files', title: 'Files', blurb: 'Lists, schemas and policies, and why each entry is there.' },
  { key: 'api', title: 'API guides', blurb: 'The HTTP routes of every service in words, with examples.' },
  { key: 'tutorials', title: 'Repository tutorials', blurb: 'Step-by-step texts that lie beside the code.' },
  { key: 'policies', title: 'Policies', blurb: 'Rules for a public network: misuse, trust and privacy.' },
  { key: 'testing', title: 'Test plans', blurb: 'Checks that need more than one computer, Windows or a long time.' },
  { key: 'specs', title: 'Specifications', blurb: 'How gateway and nodes talk to each other, and the runtime for split models.' },
  { key: 'project', title: 'Project', blurb: 'Overview, build, deployment, status, plan and decisions.' },
];

/**
 * Folders below `docs/` whose Markdown files are published (strict allow-list).
 * SECURITY: any folder not listed here (such as `docs/history/`) is never published (CWE-200).
 */
const PUBLISHED_DOC_DIRS = [
  'features',
  'commands',
  'configuration',
  'files',
  'api',
  'tutorials',
  'policies',
  'testing',
];

/**
 * Explicit deny-list kept out of public builds (documented on the publication report).
 * Each entry: [repo-relative prefix, reason].
 */
const DENY = [
  ['DOCUMENTATION.md', '5.4 MB auto-generated monolith; individual docs are published instead'],
  ['docs/SECURITY-LOG.md', 'internal security log with unresolved findings and accepted risks'],
  ['docs/history/', 'internal historical working logs and superseded drafts'],
  ['P2P-AI-Distributed/CPP/docs/SECURITY-LOG.md', 'internal C++ runtime security log'],
];

/** Top-level & curated repository documents published under `reference/project/`. */
const PROJECT_DOCS = {
  'README.md': ['readme', 'Repository README'],
  'BUILD.md': ['build', 'Build Guide'],
  'DEPLOYMENT.md': ['deployment', 'Deployment Guide'],
  'STATUS.md': ['status', 'Project Status & Handoff Log'],
  'NEXT_TODO.md': ['next-todo', 'Master Engineering TODO (P0–P4)'],
  'dockers.md': ['dockers', 'Docker Stacks & Profiles'],
  'tutorial.md': ['tutorial', 'Repository Tutorial'],
  'docs/README.md': ['docs-index', 'Documentation Index'],
  'docs/CHANGELOG.md': ['changelog', 'Changelog'],
  'docs/DECISIONS.md': ['decisions', 'Architecture Decision Records (ADRs)'],
  'docs/MASTER-TODO.md': ['master-todo', 'Master To-Do & Goals'],
  'docs/universal-architecture.md': ['universal-architecture', 'Universal Architecture'],
  'docs/protocol-and-api.md': ['protocol-and-api', 'Protocol & API Overview'],
  'docs/security-model.md': ['security-model', 'Security Model'],
  'docs/production-readiness.md': ['production-readiness', 'Production Readiness'],
  'docs/platform-roadmap.md': ['platform-roadmap', 'Platform Roadmap'],
  'docs/glossary.md': ['glossary', 'Glossary'],
  'docs/build-matrix.md': ['build-matrix', 'Build Matrix'],
  'docs/DISTRIBUTED_MODEL_GUIDE.md': ['distributed-model-guide', 'Distributed Model Guide'],
  'docs/FRONTEND_ARCHITECTURE.md': ['frontend-architecture', 'Frontend Architecture'],
  'docs/GO_FILE_AGENT_HERMES_API.md': ['go-file-agent-hermes-api', 'Go File / Agent / Hermes API Spec'],
  'docs/REQUIREMENTS_TRACEABILITY.md': ['requirements-traceability', 'Requirements Traceability'],
  'docs/SECURITY.md': ['security-policy', 'Security Policy'],
  'docs/user-guide.md': ['user-guide', 'User Guide'],
  'docs/public-network.md': ['public-network', 'Public Network Architecture'],
  'docs/run-without-the-app.md': ['run-without-the-app', 'Run Without the Desktop App'],
  'docs/BEGINNERS_GUIDE.md': ['beginners-guide', 'Beginners Guide'],
  'HistoryTest/README.md': ['history-test-rules', 'HistoryTest Archive Rules'],
};

/** Normative component specifications published under `reference/specs/`. */
const SPEC_DOCS = {
  'P2P-AI-Gateways/SPEC.md': ['gateway-spec', 'Gateway Specification'],
  'P2P-AI-Nodes/spec/NODE-SPEC.md': ['node-spec', 'NODE-SPEC Protocol Specification'],
};

/** Additional redactions layered with `scrubText()` (CWE-200). */
export function redact(text) {
  let out = scrubText(text);
  // SECURITY: strip local file:// URIs that might contain workstation folder names (CWE-200).
  out = out.replace(/file:\/\/\/[A-Za-z]:\/Users\/[^/\s)]+\//gi, '/');
  out = out.replace(/file:\/\/\/(?:home|Users)\/[^/\s)]+\//g, '/');
  return out;
}

/** URL-safe lower-case slug for a file or folder name. */
function slug(name) {
  return name.toLowerCase().replace(/\.md$/, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'page';
}

/** Recursively list `.md` files below a repo-relative folder. */
function walk(repo, dir, out) {
  const abs = join(repo, dir);
  if (!existsSync(abs)) return out;
  for (const name of readdirSync(abs).sort()) {
    const rel = posix.join(dir, name);
    const st = statSync(join(repo, rel));
    if (st.isDirectory()) walk(repo, rel, out);
    else if (name.endsWith('.md')) out.push(rel);
  }
  return out;
}

/** First `# heading` of a Markdown text (outside fenced code), or ''. */
function firstHeading(text) {
  let fenced = false;
  for (const line of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) { fenced = !fenced; continue; }
    if (fenced) continue;
    const m = /^#\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) return m[1].replace(/[`*_]/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').trim();
  }
  return '';
}

/** Short sidebar label from a long document title. */
function shortTitle(title) {
  let t = title.replace(/^(feature (specification|documentation)|command|configuration|specification|design|plan)\s*:\s*/i, '');
  t = t.replace(/\s*\((?:P2P-AI-[^)]*|docs\/[^)]*|scripts\/[^)]*)\)\s*$/i, '').trim();
  if (t.length > 58) {
    const cut = t.split(/:\s| — | – /)[0].trim();
    if (cut.length >= 10) t = cut;
  }
  return t.length > 66 ? `${t.slice(0, 63)}…` : t;
}

/**
 * Collect all allow-listed P2P-AI repository documents with mandatory `scrubText()` redaction.
 * @param {string} repo absolute repository root
 * @returns {Array<{src:string,url:string,group:string,sub:string,title:string,label:string,text:string}>}
 */
export function collectDocs(repo) {
  const out = [];
  const denied = (p) => DENY.some(([prefix]) => p === prefix || p.startsWith(prefix));

  // 1. Allow-listed subdirectories under docs/
  for (const dir of PUBLISHED_DOC_DIRS) {
    for (const src of walk(repo, posix.join('docs', dir), [])) {
      if (denied(src)) continue;
      const parts = src.split('/').slice(2);
      const file = parts.pop();
      const sub = parts.map(slug).join('/');
      const url = posix.join('reference', dir, sub, `${slug(file)}.html`);
      out.push({ src, url, group: dir, sub });
    }
  }

  // 2. Normative specs (Gateway SPEC, NODE-SPEC) + C++ distributed docs
  for (const [src, [name, label]] of Object.entries(SPEC_DOCS)) {
    if (!denied(src) && existsSync(join(repo, src))) {
      out.push({ src, url: `reference/specs/${name}.html`, group: 'specs', sub: '', label });
    }
  }
  const cppDocsDir = 'P2P-AI-Distributed/CPP/docs';
  if (existsSync(join(repo, cppDocsDir))) {
    for (const name of readdirSync(join(repo, cppDocsDir)).sort()) {
      if (!name.endsWith('.md')) continue;
      const src = posix.join(cppDocsDir, name);
      if (denied(src)) continue;
      const st = statSync(join(repo, src));
      if (!st.isFile()) continue;
      out.push({
        src,
        url: posix.join('reference', 'specs', 'distributed-cpp', `${slug(name)}.html`),
        group: 'specs',
        sub: 'distributed-cpp',
      });
    }
  }

  // 3. Curated top-level & project docs
  for (const [src, [name, label]] of Object.entries(PROJECT_DOCS)) {
    if (!denied(src) && existsSync(join(repo, src))) {
      out.push({ src, url: `reference/project/${name}.html`, group: 'project', sub: '', label });
    }
  }

  const seen = new Map();
  for (const d of out) {
    if (seen.has(d.url)) throw new Error(`docs.mjs: two documents map to ${d.url}: ${seen.get(d.url)} and ${d.src}`);
    seen.set(d.url, d.src);
    // SECURITY: scrub every repository document before Markdown rendering (CWE-200, CWE-532).
    d.text = redact(readFileSync(join(repo, d.src), 'utf8').replace(/\r\n/g, '\n'));
    d.title = redact(firstHeading(d.text) || d.label || d.src.split('/').pop().replace(/\.md$/, ''));
    d.label = redact(d.label || shortTitle(d.title));
  }
  return out;
}

/** Withheld files and reasons for the publication report. */
export function deniedList() {
  return DENY.map(([path, reason]) => ({ path, reason }));
}

/** Relative URL from one site page to another (both site-root relative, POSIX slashes). */
export function relUrl(fromUrl, toUrl) {
  const from = fromUrl.split('/').slice(0, -1);
  const to = toUrl.split('/');
  let i = 0;
  while (i < from.length && i < to.length - 1 && from[i] === to[i]) i += 1;
  return '../'.repeat(from.length - i) + to.slice(i).join('/');
}

/**
 * Link and image resolvers for one rendered repository document.
 * @param {object} doc         entry from `collectDocs`
 * @param {Map<string,string>} published  repo path -> site URL
 * @param {object} ctx         `{ repo, repoUrl, screenshots: Set<string>, warn: (msg) => void }`
 */
export function docResolvers(doc, published, ctx) {
  const dir = posix.dirname(doc.src);
  const root = '../'.repeat(doc.url.split('/').length - 1);

  /** Normalized repo path for a relative target, or null if it traverses outside repo root (CWE-22). */
  const toRepoPath = (target) => {
    const p = target.startsWith('/') ? posix.normalize(target.slice(1)) : posix.normalize(posix.join(dir, target));
    if (p.startsWith('..') || p.startsWith('/')) return null;
    return p.replace(/\/$/, '');
  };

  /** Map legacy renamed section anchors in repo docs to their current heading slugs. */
  const RENAMED_FRAGMENTS = new Map([
    ['#other-gateway-languages', '#other-gateway-languages-removed'],
    [
      '#adr-030--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge',
      '#adr-031--ship-the-go-gateway-only-retire-the-python-typescript-and-rust-gateways-and-nodebridge',
    ],
  ]);
  const mapFrag = (f) => RENAMED_FRAGMENTS.get(f) || f;

  const resolveLink = (href) => {
    if (!href) return { href: '#' };
    if (href.startsWith('#')) return { href: mapFrag(href) };
    if (/^(https?:|mailto:)/i.test(href)) return { href, external: true };
    // SECURITY: disallow javascript:, data:, file:, vbscript: and other schemes (CWE-79, CWE-601).
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return { href: '#' };
    let target = href; let frag = '';
    const hash = target.indexOf('#');
    if (hash !== -1) { frag = mapFrag(target.slice(hash)); target = target.slice(0, hash); }
    const q = target.indexOf('?');
    if (q !== -1) target = target.slice(0, q);
    let decoded = target;
    try { decoded = decodeURIComponent(target); } catch { /* keep as written */ }
    const p = toRepoPath(decoded);
    if (p === null) return { href: '#' };
    if (published.has(p)) return { href: relUrl(doc.url, published.get(p)) + frag };
    const abs = join(ctx.repo, p);
    if (!existsSync(abs)) {
      ctx.warn(`${doc.src}: link target not found: ${href}`);
      return { href: `${ctx.repoUrl}/blob/main/${encodeURI(p)}${frag}`, external: true, source: true };
    }
    const kind = statSync(abs).isDirectory() ? 'tree' : 'blob';
    return { href: `${ctx.repoUrl}/${kind}/main/${encodeURI(p)}${frag}`, external: true, source: true };
  };

  const resolveImage = (src) => {
    if (/^https?:/i.test(src)) return null; // CSP img-src 'self'
    const base = posix.basename(src.split('?')[0]);
    if (ctx.screenshots && ctx.screenshots.has(base)) return `${root}screenshots/${base}`;
    return null;
  };

  return { resolveLink, resolveImage, root };
}
