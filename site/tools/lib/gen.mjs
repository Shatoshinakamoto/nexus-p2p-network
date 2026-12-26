/**
 * File: site/tools/lib/gen.mjs
 * Purpose: Build-time HTML generators for P2P-AI site pages. A page embeds
 *          fenced ` ```gen <name> [key=value ...] ` blocks to render live
 *          tables, code snippets, route summaries, environment variable
 *          indexes, and reference listings directly from repository sources.
 *
 * Supported generators in this module:
 *   - `pages`            (section, group, style)
 *   - `source`           (path, from, to, lang, title)
 *   - `env-index`, `env` (prefix, names)
 *   - `reference-groups`
 *   - `doc-list`         (group)
 *   - `api-summary`      (Gateway, Accounts, and Federation Hub route table)
 *   - `routes`           (service=gateway|accounts|federation, prefix)
 *   - `status-legend`
 *   - `roadmap-tracks`   (cross-track M# / E# / P# milestone overview table)
 *   - `publication-report`
 *   - `transcript`       (id)
 *   - `flags`            (program, cmd, names: the options of a Go program, read from its source)
 *
 * Inputs:  build context from `build.mjs` (`repo`, `repoUrl`, `api`, `docs`,
 *          `pages`, `env`, `transcripts`, `denied`).
 * Outputs: CSP-safe HTML strings.
 *
 * Security controls:
 *   - CWE-79: every dynamic value is escaped via `esc`/`escAttr`; inline
 *     snippets use markdown-it with `html: false` and scheme validation.
 *   - CWE-22 (Path Traversal): `gen source` normalizes paths and enforces a
 *     strict prefix allow-list plus deny-list for dotfiles, `.env`, keys, and
 *     credentials.
 *   - CWE-200: source snippets pass through `scrubText()` before highlighting.
 *
 * Dependencies: `markdown-it`, Node standard library (`fs`, `path`), `./md.mjs`,
 *               `./docs.mjs`, `./roadmap.mjs`, `./scrub.mjs`.
 */

import MarkdownIt from 'markdown-it';
import { existsSync, readFileSync } from 'node:fs';
import { join, posix } from 'node:path';
import { esc, escAttr, highlight } from './md.mjs';
import { STATUS } from './roadmap.mjs';
import { relUrl, REFERENCE_GROUPS } from './docs.mjs';
import { scrubText } from './scrub.mjs';
import { goFlags } from './goflags.mjs';

const snippetMd = new MarkdownIt({ html: false, linkify: false });
const defaultSnippetLink = snippetMd.renderer.rules.link_open || ((t, i, o, e, self) => self.renderToken(t, i, o));
snippetMd.renderer.rules.link_open = (tokens, idx, o, env, self) => {
  const t = tokens[idx];
  const href = t.attrGet('href') || '';
  if (env && env.resolveLink) {
    const res = env.resolveLink(href);
    t.attrSet('href', res.href);
    if (res.external || res.source) t.attrSet('rel', 'noopener noreferrer');
    if (res.source) t.attrSet('class', 'src-link');
  } else if (!/^(https?:|mailto:)/i.test(href)) {
    // SECURITY: neutralize relative or unsafe schemes when no resolver is bound (CWE-79).
    t.attrSet('href', '#');
    t.attrSet('data-dead', '');
  } else {
    t.attrSet('rel', 'noopener noreferrer');
  }
  return defaultSnippetLink(tokens, idx, o, env, self);
};

/** Render a short Markdown snippet to inline HTML (raw HTML disabled). */
export function snippet(text, env) {
  return snippetMd.renderInline(String(text || ''), env || {});
}

/** Render a multi-paragraph doc comment safely (raw HTML disabled). */
export function docBlock(text) {
  const src = String(text || '').replace(/^#+\s+(.+)$/gm, '**$1.**');
  return snippetMd.render(src);
}

/** Stable anchor id of a route on the API reference page. */
export function routeAnchor(method, path) {
  return `${method.toLowerCase()}-${path.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase()}`;
}

/** Status badge in the site's vocabulary. */
export function statusBadge(key) {
  const s = STATUS.find((x) => x.key === key);
  return s ? `<span class="status status-${s.key}" title="${escAttr(s.pageHelp)}">${esc(s.page)}</span>` : '';
}

/**
 * Files `gen source` may display.
 * SECURITY: strict prefix allow-list + sensitive-filename deny-list (CWE-22, CWE-200).
 */
const SOURCE_PREFIXES = [
  'P2P-AI-Gateways/',
  'P2P-AI-Nodes/',
  'P2P-AI-Distributed/',
  'P2P-AI-Clients/',
  'P2P-AI-Web/',
  'P2P-AI-Desktop/',
  'decentralized/',
  'protocol/',
  'deploy/',
  'scripts/',
  'site/examples/',
  'docs/',
  'docker-compose.yml',
  'docker-compose.direct.yml',
];
const SOURCE_DENY = /(^|\/)\.|\.env|\.pem$|\.key$|\.pk8$|\.p12$|secret|credential|token\.json|SECURITY-LOG\.md/i;

/**
 * Create the core generator dispatcher used by `build.mjs`.
 * @param {object} ctx build context
 * @returns {(name: string, info: object, body: string, env?: object) => string}
 */
export function makeGenerators(ctx) {
  const need = (cond, msg) => { if (!cond) throw new Error(`gen: ${msg}`); };

  const G = {
    /** Cards or list of pages in a section (optionally filtered by sidebar group). */
    pages(info, _b, env) {
      const list = ctx.pages.filter((p) => p.section === info.section && !p.isIndex && (!info.group || p.group === info.group) && !p.hidden);
      need(list.length, `no pages in section ${info.section}${info.group ? ` group ${info.group}` : ''}`);
      list.sort((a, b) => a.sort - b.sort || a.title.localeCompare(b.title));
      if (info.style === 'list') {
        return `<ul class="page-list">${list.map((p) => `<li><a href="${escAttr(relUrl(env.pageUrl, p.url))}">${esc(p.title)}</a>${p.description ? ` <span class="muted">${esc(p.description)}</span>` : ''}</li>`).join('')}</ul>`;
      }
      return `<div class="cards">${list.map((p) => `<a class="card" href="${escAttr(relUrl(env.pageUrl, p.url))}">` +
        `${p.kicker ? `<span class="card-kicker">${esc(p.kicker)}</span>` : ''}<span class="card-title">${esc(p.title)}</span>` +
        `<span class="card-text">${esc(p.description || '')}</span>${p.status ? statusBadge(p.status) : ''}</a>`).join('')}</div>`;
    },

    /** Display a real source file (or line range) from the allow-listed repository folders. */
    source(info) {
      const path = posix.normalize(info.path || '');
      // SECURITY: enforce prefix allow-list and refuse path traversal or key/env files (CWE-22, CWE-200).
      need(!path.startsWith('..') && !path.startsWith('/') && SOURCE_PREFIXES.some((p) => path === p || path.startsWith(p)), `source path not allowed: ${path}`);
      need(!SOURCE_DENY.test(path), `source path refused: ${path}`);
      const abs = join(ctx.repo, path);
      need(existsSync(abs), `source file not found: ${path}`);
      let lines = scrubText(readFileSync(abs, 'utf8')).replace(/\n$/, '').split('\n');
      const from = info.from ? Math.max(1, Number(info.from)) : 1;
      const to = info.to ? Math.min(lines.length, Number(info.to)) : lines.length;
      lines = lines.slice(from - 1, to);
      const ext = path.split('.').pop();
      const lang = info.lang || ext;
      const title = info.title || path.replace(/^site\//, '');
      const range = info.from ? `#L${from}-L${to}` : '';
      return `<div class="code code-file" data-lang="${escAttr(lang)}" data-title="${escAttr(title)}"><div class="code-title">${esc(title)}` +
        `${info.from ? ` <span class="muted">lines ${from} to ${to}</span>` : ''}</div>` +
        `<button class="copy" type="button" data-copy aria-label="Copy code">Copy</button>` +
        `<pre><code class="hljs">${highlight(lines.join('\n'), lang)}</code></pre></div>` +
        `<p class="src-note">Read at build time from <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${path}${range}`)}"><code>${esc(path)}</code></a>.</p>\n`;
    },

    /** Summary table of Gateway, Accounts, and Federation Hub services and route counts. */
    'api-summary': (_i, _b, env) => {
      const total = ctx.api.services.reduce((n, s) => n + s.routes.length, 0);
      const rows = ctx.api.services.map((svc) => {
        const mgmt = svc.routes.filter((r) => r.management).length;
        const page = relUrl(env.pageUrl, `api/${svc.id}.html`);
        return `<tr>` +
          `<td><a href="${escAttr(page)}"><strong>${esc(svc.title)}</strong></a></td>` +
          `<td><code>${esc(svc.where)}</code></td>` +
          `<td class="num"><strong>${svc.routes.length}</strong></td>` +
          `<td class="num">${mgmt}</td>` +
          `<td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${svc.file}`)}"><code>${esc(svc.file)}</code></a></td>` +
          `</tr>`;
      }).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr>` +
        `<th>Service</th><th>Address</th><th>Routes</th><th>Need an admin or service key</th><th>Source</th>` +
        `</tr></thead><tbody>${rows}` +
        `<tr class="total"><td colspan="2"><strong>All services</strong></td><td class="num"><strong>${total}</strong></td>` +
        `<td class="num">${ctx.api.services.reduce((n, s) => n + s.routes.filter((r) => r.management).length, 0)}</td><td></td></tr>` +
        `</tbody></table></div>\n`;
    },

    /** Routes of one service (`gateway` | `accounts` | `federation`), optionally filtered by comma-separated `prefix`. */
    routes(info, _b, env) {
      const svc = ctx.api.services.find((s) => s.id === (info.service || 'gateway'));
      need(svc, `unknown service ${info.service}`);
      const prefixes = String(info.prefix || '').split(',').map((s) => s.trim()).filter(Boolean);
      const list = prefixes.length
        ? svc.routes.filter((r) => prefixes.some((p) => r.path === p || r.path.startsWith(p)))
        : svc.routes;
      need(list.length, `no ${svc.id} routes match prefix "${info.prefix || ''}"`);
      const page = relUrl(env.pageUrl, `api/${svc.id}.html`);
      const rows = list.map((r) => {
        const text = (r.doc || r.fallback || r.comment || '').split('\n')[0];
        return `<tr><td><span class="verb verb-${r.method.toLowerCase()}">${r.method}</span></td>` +
          `<td><a href="${escAttr(`${page}#${routeAnchor(r.method, r.path)}`)}"><code>${esc(r.path)}</code></a></td>` +
          `<td>${r.management ? '<span class="chip chip-warn">admin</span>' : '<span class="chip">see page</span>'}</td>` +
          `<td>${snippet(text)}</td></tr>`;
      }).join('');
      return `<div class="table-wrap"><table class="fields routes-table"><thead><tr>` +
        `<th>Method</th><th>Path on ${esc(svc.title)}</th><th>Access</th><th>Purpose</th>` +
        `</tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /**
     * Options of one Go program, read from its `flag` calls: `flags program=p2preach [cmd="p2preach serve"] [names=a,b]`.
     * `cmd` is the text of flag.NewFlagSet, or `shared` for options that several sub-commands take.
     */
    flags(info) {
      const names = String(info.names || '').split(',').map((s) => s.trim()).filter(Boolean);
      const all = goFlags(ctx.repo, String(info.program || ''));
      for (const n of names) need(all.some((f) => f.name === n), `${info.program} has no option "${n.slice(0, 60)}"`);
      const list = all.filter((f) => (!info.cmd || f.cmd.trim() === (info.cmd === 'shared' ? '' : info.cmd)) && (!names.length || names.includes(f.name)));
      need(list.length, `no options of ${info.program} match cmd "${info.cmd || ''}"`);
      // A named option that belongs to another command group must stop the build. It used to vanish from the page unseen.
      for (const n of names) need(list.some((f) => f.name === n), `option "${n.slice(0, 60)}" of ${info.program} is not under cmd "${info.cmd || ''}"`);
      if (names.length) list.sort((a, b) => names.indexOf(a.name) - names.indexOf(b.name));
      // The help text can hold a plan row id in brackets, which says nothing to a reader of the site.
      const clean = (t) => scrubText(t).replace(/ ?\((?:[A-Z]{2,}[A-Z0-9-]*-[A-Z]?\d+[a-z]?(?:, )?)+\)/g, '').replace(/%%/g, '%');
      const rows = list.map((f) => `<tr><td><code>--${esc(f.name)}</code></td><td>${esc(f.kind)}</td>` +
        `<td>${f.def && f.def !== '""' ? `<code>${esc(f.def)}</code>` : '<span class="muted">none</span>'}</td>` +
        `<td>${esc(clean(f.help))} <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f.file}#L${f.line}`)}">source</a></td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Option</th><th>Takes</th><th>Default in the code</th><th>What it does</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Filtered environment variable table by prefix or exact names. */
    env(info) {
      const prefixes = String(info.prefix || '').split(',').map((s) => s.trim()).filter(Boolean);
      const names = String(info.names || '').split(',').map((s) => s.trim()).filter(Boolean);
      const list = [...ctx.env].filter(([n]) => names.includes(n) || prefixes.some((p) => n.startsWith(p)));
      need(list.length, `no environment variables match ${info.prefix || info.names}`);
      const rows = list.map(([n, e]) => `<tr><td><code>${esc(n)}</code>${e.testOnly ? '<br><span class="chip">tests only</span>' : ''}</td><td>${snippet(e.doc)}</td>` +
        `<td>${e.files.slice(0, 3).map((f) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f.file}#L${f.line}`)}"><code>${esc(f.file)}:${f.line}</code></a>`).join('<br>')}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Variable</th><th>Comment at first use</th><th>Read in</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Complete environment-variable index grouped by family prefix (`GATEWAY_*`, `P2P_*`, etc.). */
    'env-index': () => {
      const fam = new Map();
      for (const [n, e] of ctx.env) {
        const k = n.split('_')[0];
        if (!fam.has(k)) fam.set(k, []);
        fam.get(k).push([n, e]);
      }
      let html = '';
      for (const [k, list] of fam) {
        const rows = list.map(([n, e]) => `<tr id="${escAttr(n.toLowerCase())}"><td><code>${esc(n)}</code>${e.testOnly ? '<br><span class="chip">tests only</span>' : ''}</td><td>${snippet(e.doc)}</td>` +
          `<td>${e.files.slice(0, 4).map((f) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f.file}#L${f.line}`)}"><code>${esc(f.file)}:${f.line}</code></a>`).join('<br>')}</td></tr>`).join('');
        html += `<h3 id="${escAttr(k.toLowerCase())}">${esc(k)}_* <span class="count">${list.length}</span></h3>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Variable</th><th>Comment at first use</th><th>Read in</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }
      return html;
    },

    /** Reference documents of one group. */
    'doc-list': (info, _b, env) => {
      const list = ctx.docs.filter((d) => !info.group || d.group === info.group).sort((a, b) => a.label.localeCompare(b.label));
      need(list.length, `no documents in group ${info.group}`);
      return `<ul class="page-list">${list.map((d) => `<li><a href="${escAttr(relUrl(env.pageUrl, d.url))}">${esc(d.title)}</a> <span class="muted"><code>${esc(d.src)}</code></span></li>`).join('')}</ul>`;
    },

    /** Link cards to every populated reference group. */
    'reference-groups': (_i, _b, env) => `<div class="cards">${REFERENCE_GROUPS.map((g) => {
      const n = ctx.docs.filter((d) => d.group === g.key).length;
      return n ? `<a class="card" href="${escAttr(relUrl(env.pageUrl, `reference/${g.key}/index.html`))}"><span class="card-kicker">${n} document${n === 1 ? '' : 's'}</span><span class="card-title">${esc(g.title)}</span><span class="card-text">${esc(g.blurb)}</span></a>` : '';
    }).join('')}</div>`,

    /** Legend of the status vocabulary. */
    'status-legend': () => `<div class="table-wrap"><table class="fields"><thead><tr><th>Mark</th><th>What it means</th></tr></thead><tbody>${
      STATUS.map((s) => `<tr><td>${statusBadge(s.key)}</td><td>${esc(s.pageHelp)}</td></tr>`).join('')}</tbody></table></div>\n`,

    /** Cross-track overview table covering P0–P4, ADR-039 M0–M12, ADR-038 E0a–E11, ADR-032/037, and C++20 M0–M8. */
    'roadmap-tracks': (_i, _b, env) => {
      const rm = ctx.roadmap;
      const mv = relUrl(env.pageUrl, 'roadmap/milestones-and-m-variants.html');
      const idx = relUrl(env.pageUrl, 'roadmap/index.html');
      const rows = [
        [
          'Main plan',
          'NEXT_TODO.md',
          `${rm.totals.verified} done / ${rm.totals.partial} partly / ${rm.totals.planned} open`,
          `${idx}#phase-p0`,
        ],
        [
          'One node for several gateways (ADR-039)',
          'docs/features/multi-upstream-dev-orchestrators-plan.md',
          `${rm.adr039Totals.verified} built / ${rm.adr039Totals.planned} planned`,
          `${mv}#adr-039-multi-upstream`,
        ],
        [
          'NEXUS runtime on the network (ADR-038)',
          'docs/features/nexus-network-runtime-plan.md',
          `${rm.adr038Totals.verified} built / ${rm.adr038Totals.planned} planned`,
          `${mv}#adr-038-nexus-runtime`,
        ],
        [
          'Public directory and address servers (ADR-032, ADR-037)',
          'docs/features/master-gateway-design.md',
          `${rm.masterPhaseTotals.verified} built / ${rm.masterPhaseTotals.blocked} waiting`,
          `${mv}#adr-032-master-gateway`,
        ],
        [
          'Runtime for split models',
          'P2P-AI-Distributed/CPP/docs/{ROADMAP,TODO}.md',
          `${rm.cppTodoTotals.verified} done / ${rm.cppTodoTotals.partial} partly / ${rm.cppTodoTotals.planned} open`,
          `${mv}#cpp-distributed-roadmap`,
        ],
      ];
      return `<div class="table-wrap"><table class="fields"><thead><tr>` +
        `<th>Plan</th><th>File</th><th>State</th><th></th>` +
        `</tr></thead><tbody>${rows.map(([name, src, tally, href]) => (
          `<tr><td><strong>${esc(name)}</strong></td><td><code>${esc(src)}</code></td><td>${esc(tally)}</td>` +
          `<td><a href="${escAttr(href)}">Open</a></td></tr>`
        )).join('')}</tbody></table></div>\n`;
    },

    /** Publication transparency report (what is published vs withheld). */
    'publication-report': () => {
      const by = REFERENCE_GROUPS.map((g) => `<tr><td>${esc(g.title)}</td><td class="num">${ctx.docs.filter((d) => d.group === g.key).length}</td></tr>`).join('');
      const denied = ctx.denied.map((d) => `<tr><td><code>${esc(d.path)}</code></td><td>${esc(d.reason)}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Published reference group</th><th>Documents</th></tr></thead><tbody>${by}</tbody></table></div>` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Kept out of public build</th><th>Reason</th></tr></thead><tbody>${denied}` +
        `<tr><td><code>HistoryTest/runs/*/logs/</code></td><td>raw unredacted execution logs; only scrubbed run summaries, verdicts, and benchmark JSON metrics are published</td></tr></tbody></table></div>\n`;
    },

    /** Screenshot gallery. */
    gallery(info, _b, env) {
      const list = (ctx.gallery || []).filter((g) => !info.group || g.group === info.group);
      need(list.length, `no screenshots in group ${info.group || 'all'}`);
      return `<div class="gallery">${list.map((g) => `<figure class="shot"><a href="${escAttr(`${env.root}screenshots/${g.file}`)}"><img src="${escAttr(`${env.root}screenshots/${g.file}`)}" alt="${escAttr(g.title)}" loading="lazy" decoding="async"></a>` +
        `<figcaption><strong>${esc(g.title)}</strong> ${esc(g.caption)}</figcaption></figure>`).join('')}</div>\n`;
    },

    /** Recorded HTTP transcript block. */
    transcript(info) {
      const t = ctx.transcripts && ctx.transcripts.get(info.id);
      need(t, `transcript ${info.id} not recorded`);
      return transcriptBlock(t);
    },
  };

  return (name, info, body, env) => {
    const fn = G[name];
    if (!fn) throw new Error(`gen: unknown generator "${name}"`);
    return fn(info, body, env || {});
  };
}

/** Recorded HTTP transcript as a formatted HTML block. */
export function transcriptBlock(t) {
  const req = t.request_body ? `<p class="live-meta">Request body</p><pre><code class="hljs">${highlight(t.request_body, 'json')}</code></pre>` : '';
  return `<div class="transcript"><p class="transcript-head"><span class="verb verb-${escAttr(t.method.toLowerCase())}">${esc(t.method)}</span> <code>${esc(t.path)}</code> ` +
    `<span class="chip chip-real">recorded from a real run</span></p>${req}` +
    `<p class="live-meta">Response: HTTP ${esc(String(t.status))} in ${esc(String(t.ms))} ms${t.model ? ` · model <code>${esc(t.model)}</code>` : ''} · recorded ${esc(t.recorded_at)} at commit <code>${esc(t.commit)}</code></p>` +
    (t.note ? `<p class="live-meta">${esc(t.note)}</p>` : '') +
    `<pre><code class="hljs">${highlight(t.body_text, t.stream ? 'plaintext' : 'json')}</code></pre></div>\n`;
}
