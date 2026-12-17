/**
 * File: site/tools/lib/shell.mjs
 * Purpose: The HTML page frame of the P2P-AI documentation site: header with
 *          primary navigation, section sidebar, "on this page" TOC, breadcrumbs,
 *          previous/next links, client-side search dialog, and footer. Every
 *          generated page passes through `renderPage`, keeping the chrome
 *          identical site-wide.
 *
 * Inputs:  a page object ({ url, title, description, layout, html, toc, ... }),
 *          sidebar groups for its section, and site configuration.
 * Outputs: one complete UTF-8 HTML5 document string.
 *
 * Trust boundary: page metadata and navigation titles are escaped with `esc` /
 *          `escAttr`; pre-rendered HTML bodies arrive from `lib/md.mjs` and
 *          build-time generators.
 *
 * Security controls:
 *   - CWE-79: every dynamic value in markup or attributes is escaped.
 *   - Strict CSP (`script-src 'self'; style-src 'self'`): zero inline scripts,
 *     zero inline styles, zero event-handler attributes. All scripts are
 *     same-origin files loaded as ES modules (except `theme.js`, loaded early
 *     to prevent dark/light flash).
 *   - All internal URLs are relative (`rootOf(url)`), so the static site works
 *     equally on Vercel and via local `python3 -m http.server`.
 *
 * Dependencies: `./md.mjs` (`esc`, `escAttr`).
 */

import { esc, escAttr } from './md.mjs';

/** Relative prefix from a page URL (e.g. "learn/architecture.html") back to the site root. */
export function rootOf(url) {
  const depth = url.split('/').length - 1;
  return depth === 0 ? '' : '../'.repeat(depth);
}

/** Inline stroke SVG icons (sized by CSS; zero external requests). */
const ICON = {
  search: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  theme: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>',
  menu: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
  logo: (root) => `<img src="${escAttr(root)}assets/logo.png" alt="" width="28" height="28" class="logo-mark">`,
};

/**
 * Sidebar HTML for a section.
 * @param {Array<{title:string, url?:string, open?:boolean, items?:Array<{title:string,url:string}>}>} groups
 * @param {string} current URL of the page being rendered
 * @param {string} root relative prefix to the site root
 */
function sidebar(groups, current, root) {
  if (!groups || !groups.length) return '';
  const parts = groups.map((g) => {
    if (!g.items || !g.items.length) {
      return g.url ? `<a class="side-link" href="${escAttr(root + g.url)}"${g.url === current ? ' aria-current="page"' : ''}>${esc(g.title)}</a>` : '';
    }
    const open = g.open !== false && (g.items.some((i) => i.url === current) || groups.length <= 8 || g.open === true);
    const items = g.items.map((i) =>
      `<li><a href="${escAttr(root + i.url)}"${i.url === current ? ' aria-current="page"' : ''}>${esc(i.title)}</a></li>`).join('');
    return `<details class="side-group"${open ? ' open' : ''}><summary>${esc(g.title)} <span class="count">${g.items.length}</span></summary><ul>${items}</ul></details>`;
  }).join('\n');
  return `<nav class="side" id="side" aria-label="Section">${parts}</nav>`;
}

/** "On this page" TOC from collected h2 / h3 headings. */
function toc(entries) {
  const list = (entries || []).filter((e) => e.level === 2 || e.level === 3);
  if (list.length < 3) return '';
  const items = list.map((e) => `<li class="toc-l${e.level}"><a href="#${escAttr(e.id)}">${esc(e.text)}</a></li>`).join('');
  return `<nav class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ul>${items}</ul></nav>`;
}

/**
 * Render one complete HTML document.
 * @param {object} page    `{ url, title, description, layout: 'doc'|'wide'|'app', html, toc, section, prev, next, source, scripts, crumbs, showToc }`
 * @param {object} site    `{ name, description, nav: [{title,url,match}], repo }`
 * @param {Array}  groups  sidebar groups for the page's section
 * @returns {string} HTML5 document
 */
export function renderPage(page, site, groups) {
  const root = rootOf(page.url);
  const nav = site.nav.map((n) => {
    const here = page.section === n.match;
    return `<a href="${escAttr(root + n.url)}"${here ? ' aria-current="true"' : ''}>${esc(n.title)}</a>`;
  }).join('');
  const side = page.layout === 'wide' ? '' : sidebar(groups, page.url, root);
  const tocHtml = page.layout === 'doc' && page.showToc !== false ? toc(page.toc) : '';
  const scripts = ['assets/site.js', ...(page.scripts || [])]
    .map((s) => `<script type="module" src="${escAttr(root + s)}"></script>`).join('\n');
  const crumbs = (page.crumbs || []).map((c) => (c.url
    ? `<a href="${escAttr(root + c.url)}">${esc(c.title)}</a>`
    : `<span>${esc(c.title)}</span>`)).join('<span class="sep">/</span>');
  const pager = (page.prev || page.next) ? `<nav class="pager" aria-label="Previous and next page">` +
    (page.prev ? `<a class="pager-prev" href="${escAttr(root + page.prev.url)}"><span>Previous</span>${esc(page.prev.title)}</a>` : '<span></span>') +
    (page.next ? `<a class="pager-next" href="${escAttr(root + page.next.url)}"><span>Next</span>${esc(page.next.title)}</a>` : '<span></span>') +
    `</nav>` : '';
  const source = page.source
    ? `<p class="page-source">Rendered from <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${site.repo}/blob/main/${page.source}`)}"><code>${esc(page.source)}</code></a> in the NEXUS P2P Network repository.</p>`
    : '';
  const title = page.url === 'index.html' ? `${site.name}: ${page.title}` : `${page.title} · ${site.name}`;
  const logoHtml = ICON.logo(root);

  return `<!doctype html>
<html lang="en" data-theme="dark" data-layout="${escAttr(page.layout)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${escAttr(page.description || site.description)}">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#0b0f17">
<meta property="og:title" content="${escAttr(page.title)}">
<meta property="og:description" content="${escAttr(page.description || site.description)}">
<meta property="og:type" content="website">
<link rel="icon" href="${root}favicon.png" type="image/png">
<link rel="icon" href="${root}favicon.ico" sizes="any">
<link rel="stylesheet" href="${root}assets/site.css">
<script src="${root}assets/theme.js"></script>
</head>
<body data-root="${escAttr(root)}" data-section="${escAttr(page.section || '')}"${side ? '' : ' data-noside'}${tocHtml ? '' : ' data-notoc'}>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="top-in">
    <a class="brand" href="${root}index.html">${logoHtml}<span class="brand-name">NEXUS <span>P2P Network</span></span></a>
    <button class="icon-btn nav-toggle" type="button" aria-expanded="false" aria-controls="primary" aria-label="Menu">${ICON.menu}</button>
    <nav class="primary" id="primary" aria-label="Primary">${nav}</nav>
    <div class="top-tools">
      <button class="search-btn" type="button" data-search-open aria-label="Search the site"><span class="search-ico">${ICON.search}</span><span class="search-txt">Search</span><kbd>/</kbd></button>
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Switch between dark and light theme">${ICON.theme}</button>
      <a class="gh" rel="noopener noreferrer" href="${escAttr(site.repo)}">GitHub</a>
    </div>
  </div>
</header>
<div class="shell">
${side}
<main id="main" class="main">
${side ? '<button class="btn side-toggle" type="button" aria-expanded="false" aria-controls="side">Pages in this section</button>' : ''}
${crumbs ? `<p class="crumbs">${crumbs}</p>` : ''}
<article class="content prose">
${page.html}
</article>
${source}
${pager}
</main>
${tocHtml}
</div>
<footer class="foot">
  <div class="foot-in">
    <div class="foot-col"><p class="foot-brand">${logoHtml} NEXUS P2P Network</p>
      <p>Peer-to-peer AI inference, federated Go gateways, multi-language compute nodes, NEXUS Engine routing, universal sandboxes, and C++20 distributed sharded execution. Licensed Apache-2.0.</p>
      <p class="foot-meta">This site is completely static: no cookies, no third-party origins, and strict loopback-only live panels. <a href="${root}roadmap/index.html">Roadmap &amp; build details</a>.</p></div>
    <div class="foot-col"><p class="foot-h">Learn</p><a href="${root}learn/index.html">Architecture guides</a><a href="${root}tutorials/index.html">Tutorials</a><a href="${root}examples/index.html">Examples</a><a href="${root}lab/index.html">Visual Lab</a></div>
    <div class="foot-col"><p class="foot-h">API &amp; Docs</p><a href="${root}api/index.html">HTTP API overview</a><a href="${root}api/gateway.html">Gateway API</a><a href="${root}api/accounts.html">Accounts API</a><a href="${root}api/federation.html">Federation Hub API</a></div>
    <div class="foot-col"><p class="foot-h">Project</p><a href="${root}benchmarks/index.html">Benchmarks</a><a href="${root}test-history/index.html">TestHistory archive</a><a href="${root}reference/index.html">Reference docs</a><a href="${root}roadmap/index.html">Roadmap</a><a href="${root}gallery/index.html">Screenshots</a><a href="${root}learn/credits.html">Credits &amp; licences</a></div>
    <div class="foot-col"><p class="foot-h">NEXUS Ecosystem</p><a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">NEXUS Engine (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-engine">NEXUS Engine (GitHub)</a><a rel="noopener noreferrer" href="https://nexus-database-docs.vercel.app/">NEXUS Database (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-database">NEXUS Database (GitHub)</a><a rel="noopener noreferrer" href="https://nexus-p2p-ide-docs.vercel.app/">NEXUS P2P IDE (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-ide">NEXUS P2P IDE (GitHub)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-private">NEXUS P2P Private (GitHub)</a></div>
  </div>
</footer>
<dialog class="search-dialog" id="search-dialog" aria-label="Search">
  <form method="dialog" class="search-form"><input type="search" id="search-input" placeholder="Search guides, API routes, env vars, ADRs, HistoryTest…" autocomplete="off" spellcheck="false" aria-label="Search query"><button class="btn" value="close">Close</button></form>
  <div class="search-results" id="search-results" role="listbox" aria-label="Results"></div>
  <p class="search-hint">Type at least two letters. Enter opens the first result. Search runs locally in your browser on an index from this site.</p>
</dialog>
${scripts}
</body>
</html>
`;
}
