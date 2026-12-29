/**
 * File: site/tools/page-checks.test.mjs
 * Purpose: Tests of the rules for hand-written pages and of the reader for the options of Go programs. The rules must
 *          refuse what the code does not have, and must leave a true page alone.
 * Run:     node --test site/tools/*.test.mjs
 * Security: no network, no program is started; hostile text is only passed to pure functions (CWE-1333, CWE-22).
 * Dependencies: Node.js built-in modules.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { goFlags, goPrograms, goString } from './lib/goflags.mjs';
import { makeGenerators } from './lib/gen.mjs';
import { readKnown, textProblems } from './lib/page-checks.mjs';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const known = readKnown(REPO);
const page = (body, meta = {}) => ({ file: 'learn/x.page', meta: { title: 'T', description: 'D', status: 'tested', ...meta }, body: `:::plain\nA\n:::\n\n:::honest\nB\n:::\n\n[code](repo:README.md)\n\n${body}` });
const has = (body, part) => assert.ok(textProblems(page(body), known).some((m) => m.includes(part)), `${part} expected in ${JSON.stringify(textProblems(page(body), known))}`);
const clean = (body) => assert.deepEqual(textProblems(page(body), known), []);

test('options of the Go programs are read from their source', () => {
  const programs = goPrograms(REPO);
  for (const n of ['p2pnode', 'p2preach', 'p2pshare', 'gateway']) assert.ok(programs.has(n), n);
  const node = goFlags(REPO, 'p2pnode');
  assert.ok(node.some((f) => f.name === 'config' && f.cmd === 'p2pnode' && f.help === 'config file'));
  const reach = goFlags(REPO, 'p2preach');
  assert.ok(reach.some((f) => f.name === 'stun' && f.cmd.startsWith('natcheck')));
  assert.ok(reach.length > 80);
  for (const f of [...node, ...reach]) assert.ok(f.line > 0 && f.file.endsWith('.go') && !f.file.endsWith('_test.go'));
  // Options whose name is put together from a constant and a word, and options that a small helper function registers.
  for (const n of ['teleport-op', 'teleport-into', 'teleport-clone', 'teleport-max-mb', 'teleport-yes']) assert.equal(node.filter((f) => f.name === n).length, 1, n);
  assert.ok(node.find((f) => f.name === 'teleport-op').help.length > 10);
});

test('a program is found by name only, never by a path', () => {
  for (const n of ['../../../etc', 'p2pnode/../p2preach', '', 'nope']) assert.throws(() => goFlags(REPO, n), /no Go program/);
});

test('Go string literals are joined, other expressions are left alone', () => {
  assert.equal(goString('"a "+\n  "b\\n"'), 'a b\n');
  assert.equal(goString('`x "y"`'), 'x "y"');
  assert.equal(goString('"a"+name'), null);
  assert.equal(goString(''), null);
});

test('commands, options, routes, scripts and variables that exist are accepted', () => {
  clean('```sh\np2preach natcheck --stun 192.0.2.1:3478\ncurl -s http://127.0.0.1:8080/v1/models\npython3 scripts/p2p.py --help\n```\n\n`GET /v1/models` and `GATEWAY_ADMIN_KEY`.');
});

test('commands, options, routes, scripts and variables that do not exist are refused', () => {
  has('`p2preach natcheck --make-coffee`', 'p2preach has no option --make-coffee');
  has('```sh\np2pnode --config a.json \\\n  --make-tea\n```', 'p2pnode has no option --make-tea');
  has('`python3 scripts/not_there.py`', 'script does not exist');
  has('`npm run not-there`', 'npm script does not exist');
  has('`go build ./cmd/not-there`', 'there is no Go program');
  has('`GET /v1/not/there/at/all`', 'no server answers');
  has('`GATEWAY_NOT_THERE_AT_ALL`', 'environment variable is not read anywhere');
});

test('wording, private names, addresses and secrets are refused', () => {
  has('It is fast \u2014 very fast.', 'a long dash');
  has('Seamlessly routed.', 'promises too much');
  has('It is FIPS compliant.', 'compliance claim');
  has('See nexus-p2p-private.', 'private repository');
  has('Use 10.1.2.3.', 'network address 10.1.2.3');
  has('```sh\ncurl -H "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789ABCD"\n```', 'real token or key');
  clean('```sh\ncurl -H "Authorization: Bearer $P2P_KEY" http://127.0.0.1:8080/v1/models\n```');
});

test('a guide without its boxes, status or a source link is refused', () => {
  const bad = textProblems({ file: 'learn/x.page', meta: { title: 'T', description: 'D' }, body: 'Text.' }, known);
  for (const part of [':::plain', ':::honest', 'no status', 'no source file']) assert.ok(bad.some((m) => m.includes(part)), part);
  assert.deepEqual(textProblems({ file: 'learn/index.page', meta: { title: 'T', description: 'D' }, body: 'Text.' }, known), []);
});

test('a very long hostile page is answered at once', () => {
  const t = Date.now();
  assert.deepEqual(textProblems(page('`'.repeat(200000)), known), ['the page is larger than 128 KiB']);
  textProblems(page('p2preach --a '.repeat(9000)), known);
  textProblems(page('`GET /'.repeat(20000)), known);
  assert.ok(Date.now() - t < 3000);
});

test('a named option of another command group stops the build instead of vanishing from the page', () => {
  const gen = makeGenerators({ repo: REPO, repoUrl: 'https://example.invalid' });
  const all = goFlags(REPO, 'p2preach').filter((f) => f.cmd.trim());
  const one = all[0];
  const other = all.find((f) => f.cmd !== one.cmd && !all.some((g) => g.name === f.name && g.cmd === one.cmd));
  const build = (names) => gen('flags', { program: 'p2preach', cmd: one.cmd.trim(), names }, '', { pageUrl: 'learn/x.html' });
  assert.ok(build(one.name).includes(`--${one.name}`));
  assert.throws(() => build(`${one.name},${other.name}`), /is not under cmd/);
});
