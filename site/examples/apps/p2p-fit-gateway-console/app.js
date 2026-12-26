/*
 * File:     site/examples/apps/p2p-fit-gateway-console/app.js
 * Purpose:  The work of the page "Claimed and measured speed": one call and one table.
 * Inputs:   the key field of index.html; the answer of GET /v1/admin/fit.
 * Outputs:  text in a table. Nothing is stored and nothing is changed on the gateway.
 *
 * Trust boundary: the call goes to the address the page came from (local-page-server.py --operator), which passes it on
 * to the gateway. Names and claimed speeds come from the nodes, so they are untrusted.
 *
 * Security controls:
 *   - Text is set with textContent only, never as HTML (CWE-79).
 *   - The address is one fixed path on the page's own address (CWE-918).
 *   - The key stays in the input field: no storage, no address bar, no console (CWE-522, CWE-532).
 *   - The call refuses redirects (CWE-601) and ends after 15 seconds; the table ends after 500 rows (CWE-400).
 * Dependencies: none, only functions that every browser has.
 */
'use strict';

const TIME_MS = 15000;
const MAX_ROWS = 500;
const $ = (id) => document.getElementById(id);

/** The word of the gateway for the origin of a speed, in a sentence for the reader. */
const BECAUSE = new Map([
  ['measured', 'its own measurement counts'],
  ['signed', 'a signer it trusts has measured this'],
  ['card', 'too few jobs measured, so the claim counts for now'],
  ['node', 'only an average of the whole node is known'],
]);

/** Show the state line. kind is '', 'good' or 'bad'. */
function say(text, kind = '') {
  $('state').textContent = text;
  $('state').className = `state ${kind}`;
}

/** Show the rows. SECURITY: every cell is set as text, never as HTML (CWE-79). */
function fill(rows) {
  $('speeds').replaceChildren(...rows.slice(0, MAX_ROWS).map((values) => {
    const row = document.createElement('tr');
    for (const value of values) {
      const cell = document.createElement('td');
      cell.textContent = String(value).slice(0, 300);
      row.append(cell);
    }
    return row;
  }));
}

/** A speed with one digit after the point, or "none" when the gateway did not send one. */
const speed = (value) => (typeof value === 'number' ? value.toFixed(1) : 'none');

/** Ask the gateway and show one row for each node and model. */
async function load() {
  const key = $('key').value.trim();
  // SECURITY: only visible ASCII signs, so nothing can be smuggled into the header (CWE-113).
  if (!/^[\x21-\x7e]{8,512}$/.test(key)) return say('Please enter the key of the operator first.', 'bad');
  try {
    const answer = await fetch('/v1/admin/fit', {
      headers: { Authorization: `Bearer ${key}` }, redirect: 'error', signal: AbortSignal.timeout(TIME_MS),
    });
    const data = await answer.json();
    if (!answer.ok) throw new Error(`${data.error?.message || 'refused'} (status ${answer.status})`);
    const rows = data.nodes.flatMap((node) => node.models.map((m) => [
      node.node, node.tier, m.model, speed(m.claimed_decode_tps), speed(m.measured_decode_tps), m.samples || 0,
      speed(m.used_decode_tps), m.discounted ? 'the claim was too high' : (BECAUSE.get(m.source) || 'nothing is known'),
    ]));
    fill(rows);
    const order = data.enabled ? 'Ordering nodes by these speeds is on.' : 'Ordering nodes by these speeds is off.';
    say(rows.length ? order : `${order} No node has claimed a speed or finished a job yet.`, 'good');
  } catch (error) {
    fill([]);
    say(error instanceof TypeError ? 'The page server does not answer. Is it still running?' : error.message, 'bad');
  }
}

$('load').addEventListener('click', load);
$('forget').addEventListener('click', () => { $('key').value = ''; say('The key is gone from this page.'); });

// The published copy of this page has no gateway behind it. Say so instead of failing at the first click.
if (!['127.0.0.1', 'localhost'].includes(location.hostname)) {
  for (const button of document.querySelectorAll('button')) button.disabled = true;
  say('This page works only when local-page-server.py on your own computer serves it.', 'bad');
}
