/**
 * File: site/assets/lab/specs/p2p-backpressure-queue.js
 * Purpose: Visual Lab spec for the gateway's limit on requests that are open at the same time. It follows
 *          `acquireSlots` in P2P-AI-Gateways/Go/internal/gateway/server.go: first the limit of the whole gateway,
 *          then the limit of one API key, and a refusal with a short wait when either is reached.
 * Inputs:  slider values (requests per caller, callers, gateway limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 10 x 120 loop turns for one run (CWE-400).
 * Source of every constant: `DefaultConfig` in P2P-AI-Gateways/Go/internal/gateway/config.go sets
 *          `MaxConcurrentPerKey` to 4 and `MaxConcurrentGlobal` to 256. `acquireSlots` sets the wait to 1 second
 *          and answers 503 `overloaded` for the gateway limit and 429 `concurrency_limit` for the key limit.
 *          The first slider stops at 10 because `KeyRateBurst` is 10: a caller that sends more than 10 at once is
 *          stopped by the separate rate limit before `acquireSlots` runs.
 * Left out: the rate limits, the extra limit for agent runs (`RunMaxConcurrent`) and the shared lease for several
 *          gateways (`AcquireLease`).
 */

/** `MaxConcurrentPerKey` in DefaultConfig: open requests one ordinary key may have. */
const PER_KEY = 4;

/**
 * Runs the two checks of `acquireSlots` once for every request, in arrival order. No request finishes
 * during the run, so no place is ever given back.
 * @param {number} each Requests every caller opens.
 * @param {number} callers Callers, each with an API key of its own.
 * @param {number} total Gateway limit (`MaxConcurrentGlobal`).
 * @param {string} mode 'turns' (callers alternate), 'one-by-one' (caller after caller) or 'admin'.
 * @returns {{open:number, keyFull:number, gatewayFull:number, served:number}} served counts callers with at
 *          least one open request.
 */
function admit(each, callers, total, mode) {
  const perCaller = new Array(callers).fill(0);
  let open = 0;
  let keyFull = 0;
  let gatewayFull = 0;
  const requests = each * callers;
  for (let i = 0; i < requests; i++) {
    const caller = mode === 'one-by-one' ? Math.floor(i / each) : i % callers;
    if (open >= total) {
      gatewayFull += 1; // checked first, for every kind of key
    } else if (mode !== 'admin' && perCaller[caller] >= PER_KEY) {
      keyFull += 1; // skipped when the key has the admin role
    } else {
      open += 1;
      perCaller[caller] += 1;
    }
  }
  return { open, keyFull, gatewayFull, served: perCaller.filter((n) => n > 0).length };
}

export default {
  id: 'p2p-backpressure-queue',
  title: 'How many requests may be open at once',
  summary: 'A gateway works on only so many model requests, such as chats, at the same time. One limit covers the whole gateway. A second limit covers each API key, so one caller cannot take every place. A request over a limit does not wait in a line. It is refused at once and told to try again after 1 second.',
  status: 'on',
  statusNote: 'Always on. The defaults are 4 open requests for a key and 256 for the gateway. GATEWAY_MAX_CONCURRENT_PER_KEY and GATEWAY_MAX_CONCURRENT_GLOBAL change them.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/server.go', symbols: ['acquireSlots', 'globalIn', 'keyIn', 'AcquireLease'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['DefaultConfig', 'MaxConcurrentPerKey', 'MaxConcurrentGlobal'] },
  ],
  formula: 'if open_on_gateway ≥ gateway_limit: 503;  else if not admin and open_for_key ≥ 4: 429;  else accept',
  archetype: 'shield',
  nodes: ['Callers', 'Gateway limit', 'Limit for each key', 'Accepted requests'],
  controls: [
    { id: 'each', label: 'Requests from each caller', min: 1, max: 10, step: 1, value: 6 },
    { id: 'callers', label: 'Callers', min: 1, max: 120, step: 1, value: 40 },
    { id: 'total', label: 'Gateway limit', min: 1, max: 512, step: 1, value: 256, unit: 'open' },
  ],
  modes: [
    { id: 'turns', label: 'Callers take turns' },
    { id: 'one-by-one', label: 'One caller after another' },
    { id: 'admin', label: 'Every key is an admin key' },
  ],

  /**
   * @param {{each:number, callers:number, total:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'turns', 'one-by-one' or 'admin': the arrival order, or keys with the admin role.
   */
  model(p, mode) {
    const sent = p.each * p.callers;
    const r = admit(p.each, p.callers, p.total, mode);
    const refused = r.keyFull + r.gatewayFull;
    const order = mode === 'one-by-one' ? 'one caller after another' : 'callers take turns';

    return {
      metric: { label: 'Requests accepted', value: r.open, unit: 'requests', limit: sent },
      steps: [
        {
          title: 'Requests arrive together',
          text: `Callers: ${p.callers}. Requests opened by each: ${p.each}. Every caller has an API key of its own. In this example no request finishes before the last one has arrived. The separate limit on requests per second is left out.`,
          node: 0,
          state: 'ok',
          kv: [['Requests sent', `${sent}`], ['Arrival order', order], ['Kind of key', mode === 'admin' ? 'admin' : 'ordinary']],
        },
        {
          title: 'First check: is the gateway full?',
          text: r.gatewayFull === 0
            ? `The gateway never had ${p.total} requests open when a new one came in, so this check refused nothing.`
            : `Once ${p.total} requests were open, every further request was refused, whoever sent it. The answer is 503 "gateway busy" with a wait of 1 second.`,
          node: 1,
          state: r.gatewayFull === 0 ? 'ok' : 'bad',
          kv: [['Gateway limit', `${p.total} open requests`], ['Refused here (503)', `${r.gatewayFull}`, r.gatewayFull === 0 ? 'good' : 'bad']],
        },
        {
          title: 'Second check: has this key too many open?',
          text: mode === 'admin'
            ? 'A key with the admin role skips this check. Only the gateway limit holds it back.'
            : (r.keyFull === 0
              ? `No request was refused here. An ordinary key may have ${PER_KEY} requests open.`
              : `An ordinary key may have ${PER_KEY} requests open. A request above that is refused with 429 "too many concurrent requests" and a wait of 1 second.`),
          node: 2,
          state: r.keyFull === 0 ? 'ok' : 'warn',
          kv: [['Limit for one key', mode === 'admin' ? 'none for an admin key' : `${PER_KEY} open requests`], ['Refused here (429)', `${r.keyFull}`, r.keyFull === 0 ? 'good' : 'warn']],
        },
        {
          title: 'What was accepted',
          text: refused === 0
            ? 'Every request got a place. The place is given back when the request ends.'
            : `${r.open} requests got a place and ${refused} were refused. Nothing waits in a line. A refused caller has to ask again, and a place is free as soon as an open request ends.`,
          node: 3,
          state: refused === 0 ? 'ok' : (r.gatewayFull > 0 ? 'bad' : 'warn'),
          kv: [
            ['Accepted', `${r.open}`, 'good'],
            ['Refused', `${refused}`, refused === 0 ? 'good' : 'warn'],
            ['Callers with a place', `${r.served} of ${p.callers}`, r.served === p.callers ? 'good' : 'warn'],
          ],
          meter: {
            title: 'All requests sent',
            total: sent,
            parts: [
              { value: r.open, cls: 'ok' },
              { value: r.keyFull, cls: 'warn' },
              { value: r.gatewayFull, cls: 'over' },
            ],
            left: `Accepted ${r.open}`,
            right: `429: ${r.keyFull}, 503: ${r.gatewayFull}`,
          },
        },
      ],
    };
  },

  // Worked by hand from acquireSlots, with 4 open requests for a key.
  // 1. 40 callers with 6 each, in turns, limit 256: each key keeps 4, so 40 x 4 = 160 are accepted. The other
  //    40 x 2 = 80 get 429. The gateway never reaches 256.
  // 2. 100 callers with 6 each, in turns, limit 256: rounds 1 and 2 fill 200 places, round 3 fills the last 56.
  //    No key has more than 3 open, so the other 600 - 256 = 344 all get 503 and none gets 429.
  // 3. The same 600 requests, one caller after another: each caller gets 4 places and two 429 answers. 63 callers
  //    fill 252 places (63 x 2 = 126 answers 429). Caller 64 takes the last 4, and the other 218 get 503.
  // 4. 20 callers with 3 each: 60 requests, no key above 4, so all 60 are accepted.
  // 5. 10 admin keys with 6 each: the key limit does not apply, so all 60 are accepted. Ordinary keys would get 40.
  checks: [
    { params: { each: 6, callers: 40, total: 256 }, mode: 'turns', metric: 160, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { each: 6, callers: 100, total: 256 }, mode: 'turns', metric: 256, states: ['ok', 'bad', 'ok', 'bad'] },
    { params: { each: 6, callers: 100, total: 256 }, mode: 'one-by-one', metric: 256, states: ['ok', 'bad', 'warn', 'bad'] },
    { params: { each: 3, callers: 20, total: 256 }, mode: 'turns', metric: 60, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { each: 6, callers: 10, total: 256 }, mode: 'admin', metric: 60, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
