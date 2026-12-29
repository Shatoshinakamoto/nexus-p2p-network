/*
 * File:     site/examples/apps/p2p-web-chat/app.js
 * Purpose:  The work of the chat page: list the models, send a question, show the answer while it arrives.
 * Inputs:   the fields of index.html; answers of GET /v1/models and POST /v1/chat/completions.
 * Outputs:  text on the page. Nothing is stored.
 *
 * Trust boundary: every call goes to the address the page came from (local-page-server.py), which passes it on to the
 * gateway. Names of models and answers come from computers of other people, so they are untrusted text.
 *
 * Security controls:
 *   - Text is set with textContent only, never as HTML (CWE-79).
 *   - All addresses are fixed paths on the page's own address; there is no field for another one (CWE-918).
 *   - The key stays in the input field: no storage, no address bar, no console (CWE-522, CWE-532).
 *   - Calls refuse redirects, so the key can not be led elsewhere (CWE-601).
 *   - Limits for time, for the length of an answer and for the length of the talk (CWE-400).
 * Dependencies: none, only functions that every browser has.
 */
'use strict';

const MAX_EARLIER = 20;            // earlier messages sent along with each question; even, so a question comes first
const MAX_ANSWER_CHARS = 200000;   // longest answer that is shown
const MAX_LINES_CHARS = 20000;     // longest record of raw lines
const MAX_BLOCK_CHARS = 1000000;   // longest unfinished piece that is kept while waiting for its end
const LIST_TIME_MS = 15000;
const ANSWER_TIME_MS = 300000;

const $ = (id) => document.getElementById(id);
const talk = [];                   // {role, content}: what was said so far
let running = null;                // the AbortController of the answer that is arriving

/** Show a state line. kind is '', 'good' or 'bad'. */
function say(id, text, kind = '') {
  $(id).textContent = text;        // SECURITY: textContent, so a message can not become HTML (CWE-79)
  $(id).className = `state ${kind}`;
}

/**
 * Headers for a call. Throws an Error with a sentence for the reader when the key can not be a key.
 * SECURITY: only visible ASCII signs, so nothing can be smuggled into the header (CWE-113).
 */
function headers() {
  const key = $('key').value.trim();
  if (!/^[\x21-\x7e]{8,512}$/.test(key)) throw new Error('Please enter your key first.');
  const out = { Authorization: `Bearer ${key}` };
  if ($('trust').value) out['X-P2P-Trust'] = $('trust').value;
  return out;
}

/** Turn a refused answer into one sentence. The gateway sends {"error": {"message": ...}}. */
async function reason(answer) {
  const text = (await answer.text()).slice(0, 2000);
  let message = 'refused';
  try { message = JSON.parse(text).error.message; } catch { /* not the usual form: the status has to do */ }
  return `${message} (status ${answer.status})`;
}

/** The sentence for something that went wrong. */
function explain(error) {
  if (error.name === 'AbortError') return 'Stopped.';
  if (error.name === 'TimeoutError') return 'That took too long.';
  if (error instanceof TypeError) return 'The page server does not answer. Is it still running?';
  return error.message;
}

/** Fill the list of models with what the gateway offers for this key. */
async function loadModels() {
  try {
    const answer = await fetch('/v1/models', {
      headers: headers(), redirect: 'error', signal: AbortSignal.timeout(LIST_TIME_MS),
    });
    if (!answer.ok) throw new Error(await reason(answer));
    const models = (await answer.json()).data || [];
    $('model').replaceChildren(...models.map((m) => {
      const option = document.createElement('option');
      option.value = m.id;
      option.textContent = `${m.id} (nodes: ${m.p2p ? m.p2p.providers : 'unknown'})`;
      return option;
    }));
    if (models.length) say('connect-state', `Models: ${models.length}.`, 'good');
    else say('connect-state', 'The gateway answered, but it has no model for this key right now.', 'bad');
  } catch (error) { say('connect-state', explain(error), 'bad'); }
}

/** Add one line of the talk to the page and return the element that holds its text. */
function show(who, text) {
  const box = document.createElement('div');
  const name = document.createElement('b');
  const body = document.createElement('div');
  box.className = 'said';
  name.textContent = who;
  body.textContent = text;
  box.append(name, body);
  $('talk').append(box);
  return body;
}

/** Keep a raw line for the last section of the page. */
function record(line) {
  if ($('lines').textContent.length < MAX_LINES_CHARS) $('lines').textContent += `${line.slice(0, 2000)}\n`;
}

/**
 * Read a streamed answer. The gateway sends blocks that end with an empty line:
 *   ": p2p {...}"   a remark about the job; clients that do not know it skip it
 *   "data: {...}"   a piece of the answer, or an error
 *   "data: [DONE]"  the end
 * Calls onText with the whole text so far. Returns {text, complete}. Throws when the gateway reports an error.
 */
async function readStream(answer, onText) {
  const reader = answer.body.pipeThrough(new TextDecoderStream()).getReader();
  let waiting = '', text = '', complete = false;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return { text, complete };
    waiting += value;
    if (waiting.length > MAX_BLOCK_CHARS) throw new Error('The answer has a broken form.');
    const blocks = waiting.split('\n\n');
    waiting = blocks.pop();        // the last piece may still grow
    for (const line of blocks.flatMap((block) => block.split('\n'))) {
      record(line);
      if (!line.startsWith('data:')) continue;
      const data = line.slice(5).trim();
      if (data === '[DONE]') { complete = true; continue; }
      let piece;
      try { piece = JSON.parse(data); } catch { continue; }
      if (piece?.error) throw new Error(piece.error.message || 'The gateway reported an error.');
      text += piece?.choices?.[0]?.delta?.content ?? '';
      if (text.length > MAX_ANSWER_CHARS) throw new Error('The answer is too long for this page.');
      onText(text);
    }
  }
}

/** Send the message and show the answer while it arrives. */
async function send() {
  const message = $('message').value.trim();
  const model = $('model').value;
  if (!message) return say('talk-state', 'Please write a message.', 'bad');
  if (!model) return say('talk-state', 'Please load the models first.', 'bad');
  let head;
  try {
    head = { ...headers(), 'Content-Type': 'application/json' };
  } catch (error) { return say('talk-state', error.message, 'bad'); }

  const question = { role: 'user', content: message };
  show('You', message);
  const body = show('Model', '');
  $('message').value = '';
  $('lines').textContent = '';
  $('send').disabled = true;
  $('stop').disabled = false;
  say('talk-state', 'Waiting for a node ...');
  running = new AbortController();
  const start = performance.now();
  let first = 0;
  try {
    const answer = await fetch('/v1/chat/completions', {
      method: 'POST', headers: head, redirect: 'error',
      signal: AbortSignal.any([running.signal, AbortSignal.timeout(ANSWER_TIME_MS)]),
      body: JSON.stringify({ model, stream: true, max_tokens: 512, messages: [...talk.slice(-MAX_EARLIER), question] }),
    });
    if (!answer.ok) throw new Error(await reason(answer));
    const { text, complete } = await readStream(answer, (soFar) => {
      if (soFar && !first) first = performance.now() - start;
      body.textContent = soFar;    // SECURITY: the words of a model are shown as text, never as HTML (CWE-79)
    });
    talk.push(question, { role: 'assistant', content: text });
    const seconds = (ms) => (ms / 1000).toFixed(1);
    const job = answer.headers.get('X-P2P-Job-Id') || 'unknown';
    const times = `First words after ${seconds(first)} s, all after ${seconds(performance.now() - start)} s, job ${job}.`;
    if (complete) say('talk-state', `Finished. ${times}`, 'good');
    else say('talk-state', `The answer broke off. ${times}`, 'bad');
  } catch (error) {
    say('talk-state', explain(error), 'bad');
  } finally {
    running.abort();               // SECURITY: ends a call that is still open after an error; else no effect (CWE-404)
    running = null;
    $('send').disabled = false;
    $('stop').disabled = true;
  }
}

$('load').addEventListener('click', loadModels);
$('send').addEventListener('click', send);
$('stop').addEventListener('click', () => running?.abort());   // closes the call; the gateway then stops the node
$('forget').addEventListener('click', () => { $('key').value = ''; say('connect-state', 'The key is gone from this page.'); });
$('clear').addEventListener('click', () => {
  running?.abort();
  talk.length = 0;
  $('talk').replaceChildren();
  $('lines').textContent = '';
  say('talk-state', '');
});

// The published copy of this page has no gateway behind it. Say so instead of failing at the first click.
if (!['127.0.0.1', 'localhost'].includes(location.hostname)) {
  for (const button of document.querySelectorAll('button')) button.disabled = true;
  say('connect-state', 'This page works only when local-page-server.py on your own computer serves it.', 'bad');
}
