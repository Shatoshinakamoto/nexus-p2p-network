/**
 * File: site/tools/api-pages.test.mjs
 * Purpose: Tests of the API pages: every route gets a curl command or a reason why there is none, the printed addresses
 *          are the defaults of the Go source, and no page of the site offers to call a server from the browser.
 * Run:     node --test site/tools/*.test.mjs
 * Security: checks that no command holds a key (CWE-798), that values are escaped (CWE-79) and that the pages may
 *          connect to this site only (CWE-693). No network, no program is started.
 * Dependencies: Node.js built-in modules.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractApi } from './lib/api.mjs';
import { apiServicePage, callExample, keyVariable } from './lib/apipages.mjs';
import { curlBlock, makeRenderer } from './lib/md.mjs';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const api = extractApi(REPO, {});
const read = (p) => readFileSync(join(REPO, p), 'utf8');

test('the addresses are the defaults of the Go source', () => {
  const [gateway, accounts] = api.services;
  assert.ok(read('P2P-AI-Gateways/Go/internal/gateway/config.go').includes(`Listen: "${gateway.base.replace('http://', '')}"`));
  assert.ok(read('P2P-AI-Gateways/Go/internal/accounts/config.go').includes(`getenv("ACCOUNTS_LISTEN"), "${accounts.base.replace('http://', '')}"`));
});

test('every route has a curl command or a reason why there is none', () => {
  for (const svc of api.services) {
    for (const r of svc.routes) {
      const html = callExample(svc, r, null);
      if (/^\/v1\/(node|nodes|member)\//.test(r.path)) assert.match(html, /signed messages/);
      else assert.ok(html.includes('curl') && html.includes(r.path.split('{')[0]), `${r.method} ${r.path}`);
    }
  }
});

test('a command names a variable for the key and never holds one', () => {
  const [gateway, accounts] = api.services;
  assert.equal(keyVariable(gateway, { path: '/health', management: false }), '');
  assert.equal(keyVariable(gateway, { path: '/v1/models', management: false }), 'P2P_KEY');
  assert.equal(keyVariable(gateway, { path: '/v1/admin/keys', management: true }), 'GATEWAY_ADMIN_KEY');
  assert.equal(keyVariable(accounts, { path: '/v1/me', management: false }), 'ACCESS_TOKEN');
  const html = curlBlock({ method: 'POST', url: 'http://127.0.0.1:8080/x', key: 'P2P_KEY', body: '{"a":"it\'s <b>"}' });
  assert.ok(html.includes('$P2P_KEY') || html.includes('P2P_KEY</span>'));
  assert.ok(!html.includes('<b>'), 'the body is escaped');
  assert.ok(html.replace(/<[^>]+>/g, '').replace(/&#x27;|&#39;/g, "'").includes("it'\\''s"), 'a quote in the body stays inside the shell quotes');
});

test('no page offers to call a server from the browser', () => {
  for (const svc of api.services) assert.ok(!/data-live|live\.js|<form/.test(apiServicePage(svc, { repoUrl: 'https://example.org', root: '../' }).html));
  assert.throws(() => makeRenderer({ html: true, math: true }).render('```live GET gateway /health\n```', {}), /live blocks are not available/);
  const vercel = JSON.parse(read('site/vercel.json'));
  for (const h of vercel.headers.flatMap((x) => x.headers).filter((x) => x.key === 'Content-Security-Policy')) assert.ok(!/https?:/.test(h.value), h.value);
});
