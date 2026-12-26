/*
 * File:     site/examples/apps/peer-mesh-console/app.js
 * Purpose:  The work of the page "Nodes and scheduler": two calls and two tables.
 * Inputs:   the fields of index.html; answers of GET /v1/status and POST /v1/admin/scheduler/explain.
 * Outputs:  text in tables. Nothing is stored and nothing is changed on the gateway.
 *
 * Trust boundary: every call goes to the address the page came from (local-page-server.py --operator), which passes it
 * on to the gateway. Names of nodes and models were chosen by other people, so they are untrusted text.
 *
 * Security controls:
 *   - Text is set with textContent only, never as HTML (CWE-79).
 *   - The two addresses are fixed paths on the page's own address (CWE-918).
 *   - The key stays in the input field: no storage, no address bar, no console (CWE-522, CWE-532).
 *   - Calls refuse redirects (CWE-601) and end after 15 seconds; tables end after 200 rows (CWE-400).
 *   - What the reader types is checked before it is sent (CWE-20). The gateway checks it again.
 * Dependencies: none, only functions that every browser has.
 */
'use strict';

const TIME_MS = 15000;
const MAX_ROWS = 200;
const $ = (id) => document.getElementById(id);

/** Show a state line. kind is '', 'good' or 'bad'. */
function say(id, text, kind = '') {
  $(id).textContent = text;
  $(id).className = `state ${kind}`;
}

/** Replace the rows of a table body. rows is a list of lists of values, one per cell. */
function fill(id, rows, whenEmpty) {
  const list = rows.length ? rows.slice(0, MAX_ROWS) : [[whenEmpty]];
  $(id).replaceChildren(...list.map((values) => {
    const row = document.createElement('tr');
    for (const value of values) {
      const cell = document.createElement('td');
      cell.textContent = String(value ?? 'unknown').slice(0, 500);   // SECURITY: text, never HTML (CWE-79)
      row.append(cell);
    }
    return row;
  }));
}

/**
 * One call to the gateway. body is an object for POST or undefined for GET. Returns the parsed answer.
 * Throws an Error with a sentence for the reader.
 */
async function call(path, body) {
  const key = $('key').value.trim();
  // SECURITY: only visible ASCII signs, so nothing can be smuggled into the header (CWE-113).
  if (!/^[\x21-\x7e]{8,512}$/.test(key)) throw new Error('Please enter the key of the operator first.');
  const headers = { Authorization: `Bearer ${key}` };
  if (body) headers['Content-Type'] = 'application/json';
  let answer;
  try {
    answer = await fetch(path, {
      method: body ? 'POST' : 'GET', headers, body: body && JSON.stringify(body),
      redirect: 'error', signal: AbortSignal.timeout(TIME_MS),
    });
  } catch { throw new Error('The page server does not answer. Is it still running?'); }
  let data;
  try { data = await answer.json(); } catch { throw new Error(`The answer has a broken form (status ${answer.status}).`); }
  if (!answer.ok) throw new Error(`${data.error?.message || 'refused'} (status ${answer.status})`);
  return data;
}

/** Memory of all devices of a node as "free / total GB". The gateway counts; it does not measure the card itself. */
function memory(devices) {
  return (devices || []).map((d) => `${Number(d.free_gb).toFixed(1)} / ${Number(d.total_gb).toFixed(1)} GB`).join(', ');
}

/** Ask for the nodes and show them. */
async function showNodes() {
  try {
    const status = await call('/v1/status');
    const nodes = status.nodes || [];
    fill('nodes', nodes.map((n) => [
      n.name, n.state, n.trust, n.cluster, (n.engine_lanes || []).join(', '), (n.models || []).join(', '),
      memory(n.devices), n.tokens_per_s ? n.tokens_per_s.toFixed(1) : 'not measured yet', n.inflight,
      n.online ? `${Math.round(n.last_seen_s)} s ago` : 'offline',
    ]), 'No node.');
    if (!$('model').value) $('model').value = nodes.flatMap((n) => n.models || [])[0] || '';
    say('nodes-state', `Gateway ${status.gateway.version}, running for ${Math.round(status.gateway.uptime_s / 60)} minutes. `
      + `Nodes: ${nodes.length}.`, 'good');
  } catch (error) { say('nodes-state', error.message, 'bad'); }
}

/** Ask for a dry run of the scheduler and show who would be chosen and who is left out. */
async function explain() {
  const model = $('model').value.trim();
  const context = Number($('context').value);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$/.test(model)) {
    return say('explain-state', 'Please enter the name of a model.', 'bad');
  }
  if (!Number.isInteger(context) || context < 1 || context > 131072) {
    return say('explain-state', 'The context length goes from 1 to 131072.', 'bad');
  }
  try {
    const plan = await call('/v1/admin/scheduler/explain', { model, context_tokens: context, trust: $('trust').value });
    fill('candidates', plan.candidates.map((c, i) => [
      i + 1, c.node, c.score.toFixed(1),
      Object.entries(c.components).map(([name, points]) => `${name} ${points}`).join(', '),
    ]), 'No node may take this question.');
    fill('excluded', plan.excluded.map((e) => [e.node, e.reason]), 'Nobody.');
    say('explain-state', `Memory the gateway sets aside for this: ${plan.need_gb} GB.`, plan.candidates.length ? 'good' : 'bad');
  } catch (error) { say('explain-state', error.message, 'bad'); }
}

$('load').addEventListener('click', showNodes);
$('explain').addEventListener('click', explain);
$('forget').addEventListener('click', () => { $('key').value = ''; say('nodes-state', 'The key is gone from this page.'); });

// The published copy of this page has no gateway behind it. Say so instead of failing at the first click.
if (!['127.0.0.1', 'localhost'].includes(location.hostname)) {
  for (const button of document.querySelectorAll('button')) button.disabled = true;
  say('nodes-state', 'This page works only when local-page-server.py on your own computer serves it.', 'bad');
}
