/**
 * File: site/assets/lab/specs/p2p-rate-limit-token-bucket.js
 * Purpose: Visual Lab spec for the gateway's per-caller rate limit. It follows `TokenBucket.Allow` in
 *          P2P-AI-Gateways/Go/internal/api/ratelimit.go: a bucket starts full, refills at a fixed rate up to
 *          its size, and each request takes one token or is refused with a wait time.
 * Inputs:  slider values (refill rate, bucket size, requests sent each second) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 5 x 200 loop turns for one run (CWE-400).
 * Source of every constant: `DefaultConfig` in P2P-AI-Gateways/Go/internal/gateway/config.go sets the
 *          per-address limit to 20 requests a second with a bucket of 40 (`IPRateRPS`, `IPRateBurst`) and the
 *          per-key limit to 5 a second with a bucket of 10 (`KeyRateRPS`, `KeyRateBurst`). `Allow` answers a
 *          fixed 3600 seconds when the rate is 0.
 */

/** How long the lab watches one caller. Fixed so three sliders are enough. */
const WINDOW_S = 5;

/**
 * Runs `TokenBucket.Allow` once for every request of the caller.
 * The code works in fractions of a token. Here every amount is multiplied by `scale` (the number of time
 * steps in one second) so the sums are whole numbers and no rounding can move a request across the line.
 * @param {number} rate Tokens added each second.
 * @param {number} burst Bucket size in tokens.
 * @param {number} scale Time steps in one second.
 * @param {number[]} ticks Arrival time of every request, in time steps, in order.
 * @returns {{passed:number, firstRefusedAt:number, retry:number, left:number}} retry is in seconds.
 */
function drive(rate, burst, scale, ticks) {
  const cap = burst * scale;
  let tokens = cap; // NewBucket: a new bucket starts full
  let last = 0;
  let passed = 0;
  let firstRefusedAt = -1;
  let retry = 0;
  for (const now of ticks) {
    // Allow: tokens = min(burst, tokens + (now - last) * rate)
    tokens = Math.min(cap, tokens + (now - last) * rate);
    last = now;
    if (tokens >= scale) {
      tokens -= scale; // one whole token
      passed += 1;
    } else if (firstRefusedAt < 0) {
      firstRefusedAt = now / scale;
      // Allow: retry after (1 - tokens) / rate seconds, or a fixed 3600 when the bucket never refills.
      retry = rate > 0 ? (scale - tokens) / scale / rate : 3600;
    }
  }
  return { passed, firstRefusedAt, retry, left: tokens / scale };
}

export default {
  id: 'p2p-rate-limit-token-bucket',
  title: 'Rate limit for one caller',
  summary: 'The gateway keeps a token bucket for every caller address and every API key. The bucket starts full and refills at a fixed rate. Each request takes one token. A request that finds less than one token is refused and told how long to wait.',
  status: 'on',
  statusNote: 'Always on. The defaults are 20 requests a second with a bucket of 40 for an address, and 5 a second with a bucket of 10 for a key. GATEWAY_IP_RATE_RPS, GATEWAY_IP_RATE_BURST, GATEWAY_KEY_RATE_RPS and GATEWAY_KEY_RATE_BURST change them.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/api/ratelimit.go', symbols: ['TokenBucket', 'NewBucket', 'Allow', 'RateLimiter', 'EvictOldest', 'RateKey'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['IPRateRPS', 'IPRateBurst', 'KeyRateRPS', 'KeyRateBurst'] },
  ],
  formula: 'tokens = min(size, tokens + seconds_since_last × rate);  pass if tokens ≥ 1, then tokens − 1;  else wait (1 − tokens) ÷ rate',
  archetype: 'shield',
  nodes: ['Caller', 'Refill bucket', 'Take a token', 'Gateway'],
  controls: [
    { id: 'rate', label: 'Refill rate', min: 0, max: 40, step: 1, value: 20, unit: '/s' },
    { id: 'burst', label: 'Bucket size', min: 1, max: 80, step: 1, value: 40, unit: 'tokens' },
    { id: 'load', label: 'Requests sent', min: 1, max: 200, step: 1, value: 60, unit: '/s' },
  ],
  modes: [
    { id: 'steady', label: 'Evenly spaced' },
    { id: 'bursts', label: 'One burst each second' },
  ],

  /**
   * @param {{rate:number, burst:number, load:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'steady' (requests evenly spaced) or 'bursts' (a second's requests all at once).
   */
  model(p, mode) {
    const steady = mode !== 'bursts';
    const sent = WINDOW_S * p.load;
    const ticks = [];
    // steady: one time step is 1/load of a second and one request arrives on every step.
    // bursts: one time step is a second and the whole second's requests arrive together.
    const scale = steady ? p.load : 1;
    for (let i = 0; i < sent; i++) ticks.push(steady ? i : Math.floor(i / p.load));
    const r = drive(p.rate, p.burst, scale, ticks);
    const refused = sent - r.passed;
    const state = refused === 0 ? 'ok' : (r.passed === 0 ? 'bad' : 'warn');
    const waitText = r.retry >= 3600 ? '3600 s' : `${(r.retry * 1000).toFixed(1)} ms`;

    return {
      metric: { label: 'Let through in 5 s', value: r.passed, unit: 'requests', limit: sent },
      steps: [
        {
          title: 'A caller starts sending',
          text: steady
            ? `One caller sends ${p.load} requests a second, evenly spaced, for ${WINDOW_S} seconds. An address is counted once, and an IPv6 address is counted by its /64 network.`
            : `One caller sends ${p.load} requests in the same instant at the start of each second, for ${WINDOW_S} seconds. An address is counted once, and an IPv6 address is counted by its /64 network.`,
          node: 0,
          state: 'ok',
          kv: [['Sent in 5 s', `${sent} requests`], ['Pattern', steady ? 'evenly spaced' : 'one burst each second']],
        },
        {
          title: 'The bucket refills',
          text: p.rate > 0
            ? `A new bucket starts full with ${p.burst} tokens. Before each request it gains ${p.rate} tokens for every second since the last one, and it never holds more than ${p.burst}.`
            : `A new bucket starts full with ${p.burst} tokens. With a rate of 0 it never refills, so those tokens are all this caller gets.`,
          node: 1,
          state: p.rate > 0 ? 'ok' : 'warn',
          kv: [['Starts with', `${p.burst} tokens`], ['Refill', `${p.rate} tokens a second`], ['Refill in 5 s', `${p.rate * WINDOW_S} tokens`]],
        },
        {
          title: 'Each request takes one token',
          text: refused === 0
            ? 'Every request found at least one token, so every request passed.'
            : `The first request to find less than one token arrived ${r.firstRefusedAt.toFixed(2)} s after the start. It was refused and told to wait ${waitText}.`,
          node: 2,
          state,
          kv: refused === 0
            ? [['First refusal', 'none', 'good'], ['Tokens left at the end', `${r.left.toFixed(2)}`]]
            : [['First refusal', `after ${r.firstRefusedAt.toFixed(2)} s`, 'warn'], ['Told to wait', waitText, 'warn'], ['Tokens left at the end', `${r.left.toFixed(2)}`]],
        },
        {
          title: 'What reached the gateway',
          text: refused === 0
            ? 'The caller stayed inside the limit. Nothing was refused.'
            : `${r.passed} of ${sent} requests passed. The other ${refused} were refused before any work was done for them.`,
          node: 3,
          state,
          kv: [['Passed', `${r.passed}`, 'good'], ['Refused', `${refused}`, refused === 0 ? 'good' : 'warn']],
          meter: {
            title: 'Requests in 5 seconds',
            total: sent,
            parts: [
              { value: r.passed, cls: 'ok' },
              { value: refused, cls: 'over' },
            ],
            left: `Passed ${r.passed}`,
            right: `Refused ${refused}`,
          },
        },
      ],
    };
  },

  // Worked by hand from TokenBucket.Allow.
  // 1. Rate 20, size 40, 60 a second evenly spaced: each request costs 1 token and brings back 20/60, so the
  //    bucket loses 2/3 of a token per request. Requests 0 to 58 pass (59). Request 59 finds 2/3 of a token
  //    and is refused at 59/60 s. After that one request in three passes: numbers 60, 63 ... 297, which is 80.
  //    59 + 80 = 139.
  // 2. Rate 20, size 40, 10 a second: the bucket gains 2 tokens between requests and loses 1, so all 50 pass.
  // 3. Rate 20, size 40, bursts of 60: the first burst passes 40, the next four pass 20 each. 40 + 80 = 120.
  // 4. Rate 0, size 40: only the 40 tokens the bucket started with are ever given out.
  // 5. Rate 5, size 10 (the default for a key), bursts of 60: 10, then 5 in each of four seconds. 10 + 20 = 30.
  checks: [
    { params: { rate: 20, burst: 40, load: 60 }, mode: 'steady', metric: 139, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { rate: 20, burst: 40, load: 10 }, mode: 'steady', metric: 50, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { rate: 20, burst: 40, load: 60 }, mode: 'bursts', metric: 120, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { rate: 0, burst: 40, load: 60 }, mode: 'steady', metric: 40, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { rate: 5, burst: 10, load: 60 }, mode: 'bursts', metric: 30, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
