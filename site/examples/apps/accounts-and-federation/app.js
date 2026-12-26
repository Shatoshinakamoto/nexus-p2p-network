/*
 * File:     site/examples/apps/accounts-and-federation/app.js
 * Purpose:  The work of the page "Accounts and hub": five calls and two tables.
 * Inputs:   the key field of index.html; answers of the account service (configuration, metadata, public keys)
 *           and of the hub (GET /v1/admin/federation/hub and /members).
 * Outputs:  text in tables. Nothing is stored and nothing is changed.
 *
 * Trust boundary: every call goes to the address the page came from (local-page-server.py), which passes it on. Names
 * of gateways and models come from other people, so they are untrusted text.
 *
 * Security controls:
 *   - Text is set with textContent only, never as HTML (CWE-79).
 *   - The addresses are fixed paths on the page's own address (CWE-918).
 *   - The key stays in the input field: no storage, no address bar, no console (CWE-522, CWE-532). It is sent to the hub
 *     only, never to the account service.
 *   - Calls refuse redirects (CWE-601) and end after 15 seconds; tables end after 200 rows (CWE-400).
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

/** Replace the rows of a table body. SECURITY: every cell is set as text, never as HTML (CWE-79). */
function fill(id, rows) {
  $(id).replaceChildren(...rows.slice(0, MAX_ROWS).map((values) => {
    const row = document.createElement('tr');
    for (const value of values) {
      const cell = document.createElement('td');
      cell.textContent = String(value ?? 'unknown').slice(0, 500);
      row.append(cell);
    }
    return row;
  }));
}

/** One GET call. key is '' for the open routes. Returns the parsed answer or throws a sentence for the reader. */
async function read(path, key = '') {
  let answer;
  try {
    answer = await fetch(path, {
      headers: key ? { Authorization: `Bearer ${key}` } : {}, redirect: 'error', signal: AbortSignal.timeout(TIME_MS),
    });
  } catch { throw new Error('The page server does not answer. Is it still running?'); }
  let data;
  try { data = await answer.json(); } catch { throw new Error(`The answer has a broken form (status ${answer.status}).`); }
  if (!answer.ok) throw new Error(`${data.error?.message || 'refused'} (status ${answer.status})`);
  return data;
}

/** Show the open facts about the account service. */
async function showAccounts() {
  try {
    const [config, about, keys] = await Promise.all([
      read('/accounts/config'), read('/accounts/metadata'), read('/accounts/keys')]);
    fill('service', [
      ['Address in every token', about.issuer],
      ['Anybody can make an account', config.signup === 'open' ? 'yes' : 'no'],
      ['Confirms mail addresses', config.email_verify],
      ['An access token is good for', `${about.access_token_lifetime} seconds`],
      ['An app may ask for', about.scopes_supported.join(', ')],
      ...keys.keys.map((k) => [`Public key ${k.kid} (${k.crv})`, k.x]),
    ]);
    say('accounts-state', 'The account service answers.', 'good');
  } catch (error) {
    fill('service', []);
    say('accounts-state', error.message, 'bad');
  }
}

/** Show the gateways that joined the hub. */
async function showHub() {
  const key = $('key').value.trim();
  // SECURITY: only visible ASCII signs, so nothing can be smuggled into the header (CWE-113).
  if (!/^[\x21-\x7e]{8,512}$/.test(key)) return say('hub-state', 'Please enter a key first.', 'bad');
  try {
    const [hub, list] = await Promise.all([
      read('/v1/admin/federation/hub', key), read('/v1/admin/federation/members', key)]);
    fill('members', list.members.map((m) => [
      m.label || m.member_id.slice(0, 12), m.status, m.trust, m.connected ? 'yes' : 'no',
      (m.capacity?.models || []).map((model) => model.name).join(', ') || 'none',
      m.capacity ? `${m.capacity.free_slots} of ${m.capacity.max_concurrent}` : 'unknown', m.stats?.ok,
    ]));
    say('hub-state', `Hub ${hub.hub_id}: ${hub.connected} connected, ${hub.members.approved} approved, `
      + `${hub.members.pending} waiting for a yes.`, 'good');
  } catch (error) {
    fill('members', []);
    say('hub-state', error.message, 'bad');
  }
}

$('accounts').addEventListener('click', showAccounts);
$('hub').addEventListener('click', showHub);
$('forget').addEventListener('click', () => { $('key').value = ''; say('hub-state', 'The key is gone from this page.'); });

// The published copy of this page has no programs behind it. Say so instead of failing at the first click.
if (!['127.0.0.1', 'localhost'].includes(location.hostname)) {
  for (const button of document.querySelectorAll('button')) button.disabled = true;
  say('accounts-state', 'This page works only when local-page-server.py on your own computer serves it.', 'bad');
}
