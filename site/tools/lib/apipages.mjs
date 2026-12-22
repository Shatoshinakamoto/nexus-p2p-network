/**
 * File: site/tools/lib/apipages.mjs
 * Purpose: Render the HTTP API reference pages for P2P-AI (`api/gateway.html`,
 *          `api/accounts.html`, `api/federation.html`). Every route extracted
 *          from the Go routers receives a filterable entry, access badge, source
 *          link and a curl command for the reader's own server. The pages do not call a server
 *          themselves: the servers send no cross-origin permission, so a browser would refuse the answer.
 *
 * Inputs:  a service object from `lib/api.mjs` and context (`repoUrl`, `transcripts`,
 *          `learnLinks`, `root`).
 * Outputs: `{ html, toc, text }` for `build.mjs`.
 *
 * Trust boundary: descriptions come from Go source comments already scrubbed by
 *          `scrubText()` in `lib/api.mjs`, and every value is escaped with `esc` /
 *          `escAttr` or rendered via markdown-it with raw HTML disabled.
 *
 * Security controls:
 *   - CWE-79 / CSP (`script-src 'self'; style-src 'self'`): zero inline scripts,
 *     zero inline styles, strict escaping on all dynamic text and attributes.
 *   - CWE-306: admin/management routes clearly display access-control requirements
 *     and never embed real bearer/admin keys in request templates.
 *
 * Dependencies: `./md.mjs` (`esc`, `escAttr`, `curlBlock`), `./gen.mjs`.
 */

import { esc, escAttr, curlBlock } from './md.mjs';
import { docBlock, snippet, routeAnchor, transcriptBlock } from './gen.mjs';

/** Small request bodies for the routes that a reader tries first. Placeholders only, no credentials (CWE-798). */
const BODIES = {
  '/v1/chat/completions': { model: 'llama3.2:1b', messages: [{ role: 'user', content: 'In one sentence, what is a peer-to-peer network?' }] },
  '/api/chat': { model: 'llama3.2:1b', messages: [{ role: 'user', content: 'Say hello.' }], stream: false },
  '/api/generate': { model: 'llama3.2:1b', prompt: 'The capital of France is', stream: false },
  '/v1/embeddings': { model: 'nomic-embed-text', input: ['one text', 'another text'] },
  '/v1/admin/scheduler/explain': { model: 'llama3.2:1b', min_trust: 'private' },
};

/** Routes that other programs of the network speak with signed messages. A curl command would not get past the signature. */
const MACHINE_ROUTES = /^\/v1\/(node|nodes|member)(\/|$)/;

/**
 * Name of the shell variable that stands for the key of a route, or '' when the example sends none.
 * @param {{id: string}} svc service
 * @param {{path: string, management: boolean}} route route
 * @returns {string} variable name; the text of the page says what to put into it
 */
export function keyVariable(svc, route) {
  if (svc.id === 'accounts') {
    if (route.path.startsWith('/v1/hub/')) return 'HUB_KEY';
    if (route.management) return 'ADMIN_KEY';
    return route.path === '/v1/me' || route.path.startsWith('/v1/me/') ? 'ACCESS_TOKEN' : '';
  }
  if (route.path === '/health' || route.path === '/admin' || route.path.startsWith('/admin/')) return '';
  if (route.path === '/metrics') return 'METRICS_TOKEN';
  return route.management ? 'GATEWAY_ADMIN_KEY' : 'P2P_KEY';
}

/**
 * The example for one route.
 * @param {{id: string, base: string}} svc service
 * @param {{method: string, path: string, management: boolean}} route route
 * @param {string|null} recorded request body of a recorded example, if there is one
 * @returns {string} HTML
 */
export function callExample(svc, route, recorded) {
  if (MACHINE_ROUTES.test(route.path)) {
    return '<p>Nodes and member gateways use this route with signed messages, so there is no curl example.</p>';
  }
  const writes = ['POST', 'PUT', 'PATCH'].includes(route.method);
  const known = recorded || (BODIES[route.path] ? JSON.stringify(BODIES[route.path]) : '');
  const body = writes ? known || '@request.json' : null;
  return `<h4>Call it on your own computer</h4>${curlBlock({
    method: route.method,
    url: `${svc.base}${route.path}`,
    key: keyVariable(svc, route),
    body,
    note: body === '@request.json' ? 'request.json is a file that you write. The handler linked below reads its fields.' : '',
  })}`;
}

/** First sentence of a Go comment, bounded for the collapsed route summary row. */
function firstSentence(text) {
  const line = String(text || '').split('\n').find((l) => l.trim()) || '';
  const cut = /^(.*?[.!?])(\s|$)/.exec(line);
  const s = (cut ? cut[1] : line).replace(/^`(GET|POST|DELETE|PUT|PATCH|HEAD) [^`]+`\s*(\([^)]*\))?\s*[:\-]?\s*/, '');
  return s.length > 190 ? `${s.slice(0, 187)}…` : s;
}

/**
 * Render one P2P-AI service API page (`gateway`, `accounts`, or `federation`).
 * @param {object} svc  service object returned by `extractApi`
 * @param {object} ctx  `{ repoUrl, transcripts, learnLinks, root }`
 * @returns {{ html: string, toc: Array<object>, text: string }}
 */
export function apiServicePage(svc, ctx) {
  const toc = [];
  const text = [];
  const mgmtCount = svc.routes.filter((r) => r.management).length;
  let html = `<h1>${esc(svc.title)} API <span class="count">${svc.routes.length} routes</span></h1>\n` +
    `<p class="lead">${esc(svc.blurb)} Address: <code>${esc(svc.where)}</code>. ` +
    `The list is read from the Go source, starting at <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${svc.file}`)}"><code>${esc(svc.file)}</code></a>, each time the site is built.</p>\n` +
    `<p>The curl commands expect your key in a shell variable, for example <code>P2P_KEY</code> for a user key and <code>GATEWAY_ADMIN_KEY</code> for the admin key. ` +
    'This page does not call your server: it sends no permission for pages of other addresses, so a browser would not show the answer.</p>\n' +
    `<div class="api-tools" data-api-tools>` +
    `<label class="api-filter"><span class="sr">Filter routes</span><input type="search" data-api-filter placeholder="Filter ${svc.routes.length} routes by path, method, or keyword (e.g. scheduler, drafts, POST /v1)" autocomplete="off" spellcheck="false"></label>` +
    `<span class="api-toggles" role="group" aria-label="Access filter"><button type="button" class="btn btn-small is-on" data-api-access="all">All</button>` +
    (mgmtCount
      ? `<button type="button" class="btn btn-small" data-api-access="open">Standard / API key (${svc.routes.length - mgmtCount})</button>` +
        `<button type="button" class="btn btn-small" data-api-access="mgmt">Admin / Management (${mgmtCount})</button>`
      : '') +
    `</span><button type="button" class="btn btn-small" data-api-expand>Expand all</button>` +
    `<span class="api-count" data-api-count role="status" aria-live="polite"></span></div>\n`;

  for (const fam of svc.families) {
    const famId = `family-${fam.key.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'root'}`;
    toc.push({ level: 2, id: famId, text: `${fam.title} (${fam.routes.length})` });
    const learn = ctx.learnLinks && ctx.learnLinks.get(fam.key);
    html += `<section class="api-family" data-api-family><h2 id="${famId}">${esc(fam.title)} <span class="count">${fam.routes.length}</span></h2>\n` +
      `<p class="api-family-meta"><code>${esc(fam.key)}</code>${learn ? ` · explained in <a href="${escAttr(ctx.root + learn.url)}">${esc(learn.title)}</a>` : ''}</p>\n`;

    for (const r of fam.routes) {
      const id = routeAnchor(r.method, r.path);
      const summary = firstSentence(r.doc || r.fallback || r.comment);
      const chips = [
        r.management ? '<span class="chip chip-warn">admin</span>' : '',
        r.path.startsWith('/v1/node/') ? '<span class="chip">node port :8090</span>' : '',
        r.path.startsWith('/v1/member/') ? '<span class="chip">Ed25519 member</span>' : '',
      ].join('');
      const rec = ctx.transcripts && ctx.transcripts.byRoute ? ctx.transcripts.byRoute.get(r.key) : null;

      let body = '';
      if (r.doc) body += `<div class="route-doc">${docBlock(r.doc)}</div>`;
      else if (r.fallback || r.comment) body += `<div class="route-doc"><p>${snippet(r.fallback || r.comment)}</p></div>`;
      else body += '<div class="route-doc"><p class="muted">The source has no comment for this route. The handler linked below shows its fields.</p></div>';

      if (r.management) body += '<p class="route-access"><strong>Access:</strong> needs an admin or service key.</p>';
      if (rec) body += `<h4>Recorded example</h4>${transcriptBlock(rec)}`;
      body += callExample(svc, r, rec && rec.request_body);
      body += `<p class="route-src">Handler <code>${esc(r.handler)}</code> in ` +
        `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${r.file}#L${r.line}`)}"><code>${esc(r.file)}:${r.line}</code></a>.</p>`;

      html += `<details class="route" id="${id}" data-route data-method="${r.method}" data-access="${r.management ? 'mgmt' : 'open'}" data-text="${escAttr(`${r.method} ${r.path} ${summary} ${r.handler}`.toLowerCase())}">` +
        `<summary><span class="verb verb-${r.method.toLowerCase()}">${r.method}</span><code class="route-path">${esc(r.path)}</code>` +
        `<span class="route-chips">${chips}</span><span class="route-sum">${snippet(summary)}</span></summary>` +
        `<div class="route-body">${body}</div></details>\n`;
      text.push(`${r.method} ${r.path} ${summary}`);
    }
    html += '</section>\n';
  }
  return { html, toc, text: text.join('\n') };
}
