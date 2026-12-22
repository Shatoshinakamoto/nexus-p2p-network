/**
 * File: site/assets/lab/specs/p2p-streaming-sse-relay.js
 * Purpose: Visual Lab spec for how a streamed answer travels from a volunteer node to the caller. It follows
 *          `jobSender.takeLocked` and `loop` in P2P-AI-Nodes/Go/internal/node/executor_sender.go (tokens that
 *          queue up while one event is on its way go out together in the next event) and `collect` in
 *          P2P-AI-Gateways/Go/internal/gateway/node_attach.go (the gateway counts and hashes what arrives).
 * Inputs:  slider values (round trip, tokens a second, tokens in the answer) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most two loop turns for each of 512 tokens (CWE-400).
 * Source of every constant: P2P-AI-Nodes/Go/internal/node/executor_sender.go sets `batchMin` = 8,
 *          `batchLinger` = 25 ms and `maxBatchTokens` = 512. The status line after every 16 pieces is
 *          `s.n%16 == 0` in `streamOut.chunk`, P2P-AI-Gateways/Go/internal/gateway/server.go. `streamOut.begin` in the
 *          same file writes one more status line before the first piece.
 */

/** executor_sender.go `batchMin`: this many waiting tokens are sent at once. */
const BATCH_MIN = 8;
/** executor_sender.go `batchLinger`: fewer tokens wait at most this many milliseconds for company. */
const BATCH_LINGER_MS = 25;
/** executor_sender.go `maxBatchTokens`: the most tokens in one event. The answer slider stops at this value. */
const MAX_BATCH_TOKENS = 512;
/** server.go `streamOut.chunk`: a status line is written after every 16 pieces (`begin` writes one at the start). */
const STATUS_EVERY = 16;

/**
 * Plays `jobSender.loop` for one answer whose tokens come out evenly.
 * Times are milliseconds multiplied by the token rate, so token i comes out at exactly 1000 × i and every
 * comparison is between whole numbers.
 * @param {number} rtt Round trip of one event in milliseconds.
 * @param {number} rate Tokens a second.
 * @param {number} count Tokens in the answer.
 * @returns {{at:number, tokens:number}[]} Every event: when it was sent (scaled time) and how many tokens it held.
 */
function sendEvents(rtt, rate, count) {
  const events = [];
  let now = 0;
  let next = 0; // index of the oldest token not sent yet
  while (next < count) {
    const arrived = Math.min(count, Math.floor(now / 1000) + 1);
    const queued = arrived - next;
    if (queued <= 0) { now = next * 1000; continue; } // nothing waiting: sleep until the next token
    const oldest = next * 1000;
    const closed = arrived === count; // finish() was called: send what is left
    // takeLocked: due = closed, or nothing sent yet, or batchMin tokens waiting, or the oldest waited batchLinger
    const due = closed || events.length === 0 || queued >= BATCH_MIN || now - oldest >= BATCH_LINGER_MS * rate;
    if (due) {
      const tokens = Math.min(queued, MAX_BATCH_TOKENS);
      events.push({ at: now, tokens });
      next += tokens;
      now += rtt * rate; // one sender per job: the next event waits until this one was answered
    } else {
      now = Math.min(arrived * 1000, oldest + BATCH_LINGER_MS * rate);
    }
  }
  return events;
}

export default {
  id: 'p2p-streaming-sse-relay',
  title: 'Streaming an answer from a node to the caller',
  summary: 'A node sends its answer while the model is still writing. A token is a small piece of text. Tokens that come out while one message is on its way are sent together in the next one, so a slow link means bigger messages, not a slower answer. The gateway checks that every message arrived.',
  status: 'on',
  statusNote: 'On by default for every streamed answer from an attached Go node. It has no switch of its own. Nodes can attach once the gateway has GATEWAY_NODE_LISTEN set.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/node/executor_sender.go', symbols: ['jobSender', 'loop', 'takeLocked', 'batchMin', 'batchLinger', 'maxBatchTokens', 'finish', 'abort'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/node_attach.go', symbols: ['collect', 'tokenEventsMatch', 'resultHashMatches'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/server.go', symbols: ['streamOut', 'begin', 'chunk', 'write', 'status'] },
  ],
  formula: 'send if first, or finished, or waiting ≥ 8 tokens, or oldest waited ≥ 25 ms;  next event = all tokens waiting, at most 512;  good if events received = events sent and the SHA-256 matches',
  archetype: 'pipeline',
  nodes: ['Model on the node', 'One sender per job', 'Gateway check', 'Caller'],
  controls: [
    { id: 'rtt', label: 'Round trip to gateway', min: 0, max: 500, step: 5, value: 100, unit: 'ms' },
    { id: 'rate', label: 'Model speed', min: 1, max: 200, step: 1, value: 40, unit: 'tokens/s' },
    { id: 'tokens', label: 'Length of the answer', min: 16, max: 512, step: 16, value: 256, unit: 'tokens' },
  ],
  modes: [
    { id: 'whole', label: 'Every event arrives' },
    { id: 'lost', label: 'One event is lost' },
    { id: 'cancel', label: 'Caller leaves halfway' },
  ],

  /**
   * @param {{rtt:number, rate:number, tokens:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'whole', 'lost' (one event never reaches the gateway) or 'cancel' (the caller goes away
   *        when half of the tokens are out; the time the stop message needs is left out).
   */
  model(p, mode) {
    const events = sendEvents(p.rtt, p.rate, p.tokens);
    const half = Math.floor(p.tokens / 2);
    const cancel = mode === 'cancel';
    const lost = mode === 'lost';
    // abort(): queued tokens are dropped. Only events that had already started still go out.
    const sent = cancel ? events.filter((e) => e.at < half * 1000) : events;
    const sentTokens = sent.reduce((n, e) => n + e.tokens, 0);
    const received = sent.length - (lost ? 1 : 0);
    const biggest = sent.reduce((n, e) => Math.max(n, e.tokens), 0);
    // begin() writes one status line before the first piece, then chunk() writes one after every 16 pieces.
    const statusLines = received > 0 ? 1 + Math.floor(received / STATUS_EVERY) : 0;
    const state = lost ? 'bad' : (cancel ? 'warn' : 'ok');

    const checkText = lost
      ? `The node says it sent ${sent.length} events, but ${received} arrived. The count and the SHA-256 (a fingerprint of the text) do not match, so the job ends with the error data_loss.`
      : (cancel
        ? 'The gateway stops collecting and queues a cancel command for the node. This lab leaves out the time that command needs. The answer was never finished, so there is no full text to check.'
        : `The node says it sent ${sent.length} events and ${received} arrived. The SHA-256 (a fingerprint) of the received text also matches, so the answer is complete.`);
    const callerText = lost
      ? 'The text that did arrive was already passed on. The stream now ends with an error, so the caller knows the answer is not complete.'
      : (cancel
        ? 'The caller is gone. No more text is written for this answer.'
        : `Each piece is written and flushed at once, so nothing waits in the gateway. An OpenAI style stream also starts with a short status line and gets one more after every ${STATUS_EVERY} pieces.`);

    return {
      metric: { label: 'Token events that arrive', value: received, unit: 'events', limit: p.tokens },
      steps: [
        {
          title: 'The model writes tokens',
          text: `The model writes ${p.rate} ${p.rate === 1 ? 'token' : 'tokens'} a second, evenly spaced. Each token goes into a waiting line, so the model never waits for the network.`,
          node: 0,
          state: 'ok',
          kv: [['Tokens in the answer', p.tokens], ['Time between tokens', `${(1000 / p.rate).toFixed(1)} ms`]],
        },
        {
          title: 'The sender groups what is waiting',
          text: `One sender works for this job. Each message it sends is called an event. The first token goes out at once. Tokens that come out while an event is on its way leave together in the next one. With fewer than ${BATCH_MIN} waiting, the oldest waits at most ${BATCH_LINGER_MS} ms.`,
          node: 1,
          state: cancel ? 'warn' : 'ok',
          kv: [
            ['Round trip', `${p.rtt} ms`],
            ['Events sent', sent.length],
            ['Largest event', `${biggest} ${biggest === 1 ? 'token' : 'tokens'}`],
            ['Most tokens in one event', MAX_BATCH_TOKENS],
            cancel ? ['Tokens dropped or not made', p.tokens - sentTokens, 'warn'] : ['Tokens dropped', '0', 'good'],
          ],
          meter: {
            title: 'Tokens in the answer',
            total: p.tokens,
            parts: [{ value: sentTokens, cls: 'ok' }, { value: p.tokens - sentTokens, cls: 'dim' }],
            left: `Sent ${sentTokens}`,
            right: cancel ? `Stopped ${p.tokens - sentTokens}` : `Total ${p.tokens}`,
          },
          table: {
            title: 'First events',
            head: ['Event', 'Sent after', 'Tokens'],
            rows: sent.slice(0, 5).map((e, i) => ({ cells: [`${i + 1}`, `${(e.at / p.rate).toFixed(0)} ms`, `${e.tokens}`], cls: '' })),
          },
        },
        {
          title: 'The gateway counts and hashes',
          text: checkText,
          node: 2,
          state,
          kv: [
            ['Events that arrived', received, lost ? 'bad' : 'good'],
            ['Result', lost ? 'data_loss' : (cancel ? 'cancelled' : 'completed'), lost ? 'bad' : (cancel ? 'warn' : 'good')],
          ],
        },
        {
          title: 'What the caller sees',
          text: callerText,
          node: 3,
          state,
          // A caller who left may miss the last event: it can still be on its way at that moment.
          kv: [[cancel ? 'Pieces passed on, at most' : 'Pieces passed on', received], ['Status lines (OpenAI style)', statusLines]],
        },
      ],
    };
  },

  // Worked by hand from jobSender.takeLocked and collect.
  // 1. 40 tokens a second is one token every 25 ms, so 4 tokens come out in a 100 ms round trip. Event 1 holds
  //    token 1. The other 255 tokens leave in groups of 4: 63 full groups and one of 3. 1 + 64 = 65 events.
  // 2. Same speed with no round trip: token 1 goes alone. After that a token waits 25 ms, which is when the next
  //    one comes out, so tokens leave in pairs. 255 = 127 pairs + 1. 1 + 127 + 1 = 129 events.
  // 3. 200 tokens a second and 100 ms: 20 tokens in a round trip. 255 / 20 = 12.75, so 13 events. 1 + 13 = 14.
  // 4. Example 1 with one lost event: 64 arrive, the node says 65, and collect answers data_loss.
  // 5. Example 1 with the caller gone at token 128 (128 × 25 = 3200 ms). Events start at 0, 100, 200 ... 3100 ms.
  //    That is 32 events.
  checks: [
    { params: { rtt: 100, rate: 40, tokens: 256 }, mode: 'whole', metric: 65, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { rtt: 0, rate: 40, tokens: 256 }, mode: 'whole', metric: 129, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { rtt: 100, rate: 200, tokens: 256 }, mode: 'whole', metric: 14, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { rtt: 100, rate: 40, tokens: 256 }, mode: 'lost', metric: 64, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { rtt: 100, rate: 40, tokens: 256 }, mode: 'cancel', metric: 32, states: ['ok', 'warn', 'warn', 'warn'] },
  ],
};
