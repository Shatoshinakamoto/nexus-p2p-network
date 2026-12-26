/**
 * File: site/assets/lab/specs/tandemforge-quorum-scheduler.js
 * Purpose: Visual Lab spec for the gateway's choice of a computer. It follows `scoreLocked`, `rankLocked` and
 *          `faultLocked` in P2P-AI-Gateways/Go/internal/gateway/scheduler.go: every computer that can take a chat
 *          request gets a score made of six parts, and the highest score is asked first.
 * Inputs:  slider values for one of two computers (running requests, speed, failures in a row) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 3 loop turns for one run (CWE-400).
 * Source of every constant: `wAffinity` 25, `wHeadroom` 10, `wQueue` 30, `wSpeed` 25, `wHealth` 10, `wLatency` 20,
 *          `failureThreshold` 3 and `ewmaAlpha` 0.2 are in scheduler.go. `NodeQuarantineSec` 30 is in config.go.
 *          The state of the two computers is an example.
 * What the lab assumes: both computers are in the same memory class (rankLocked puts the smallest class that fits
 *          first and compares scores only inside one class), half of their memory stays free after the model is
 *          loaded, and both start equally fast. Both were registered by their address: `hasModel` lets an attached
 *          node (one that runs the node program) take only the models it reports as loaded, so it would not be a
 *          candidate without the model. Both have worked before, so their speed and start time are measured; until
 *          then each of those two parts counts half. Computer B is idle and never failed. The failures of A
 *          come right after each other, with no sign of life between them, because that sets the count back to 0.
 *          The optional extras of the score (reputation, runtime hints) are off, as they are by default.
 */

/** scheduler.go: the six weights. They add up to 120. */
const W_AFFINITY = 25; // wAffinity: the model is already loaded
const W_HEADROOM = 10; // wHeadroom: share of memory that stays free
const W_QUEUE = 30; // wQueue: divided by 1 + running requests
const W_SPEED = 25; // wSpeed: speed compared with the fastest computer
const W_HEALTH = 10; // wHealth: 1 - failure rate
const W_LATENCY = 20; // wLatency: quickest start compared with the own start
const W_ALL = 120;
/** scheduler.go: failureThreshold = 3 failures in a row */
const FAILURES_OUT = 3;
/** scheduler.go: ewmaAlpha = 0.2, the weight of the newest result in the failure rate */
const ALPHA = 0.2;
/** config.go: NodeQuarantineSec = 30 */
const PAUSE_S = 30;
/** Example: half of the memory stays free on both computers. */
const FREE_SHARE = 0.5;

/**
 * `scoreLocked` for one computer.
 * @param {boolean} loaded The model is already in its memory.
 * @param {number} running Requests it is working on.
 * @param {number} speed Its speed in percent of computer B.
 * @param {number} fastest The higher speed of the two.
 * @param {number} failRate Its failure rate from 0 to 1.
 * @returns {{loaded:number, free:number, queue:number, speed:number, health:number, start:number, total:number}}
 */
function score(loaded, running, speed, fastest, failRate) {
  const s = {
    loaded: loaded ? W_AFFINITY : 0,
    free: W_HEADROOM * FREE_SHARE,
    queue: W_QUEUE / (1 + running),
    speed: (W_SPEED * speed) / fastest,
    health: W_HEALTH * (1 - failRate),
    start: W_LATENCY, // both start equally fast, so each gets the full part
  };
  return { ...s, total: s.loaded + s.free + s.queue + s.speed + s.health + s.start };
}

/** Rounds to two decimals, like `round2` in the explanation the gateway stores with a job. */
const r2 = (x) => Math.round(x * 100) / 100;
/** The same as text. */
const show = (x) => x.toFixed(2);

export default {
  id: 'tandemforge-quorum-scheduler',
  title: 'Which computer gets the next chat request',
  summary: 'The gateway gives points to every computer that can take a chat request. A computer that has the model loaded, has little to do, is fast, starts quickly and rarely fails gets more. Among computers of the same memory class, the one with the most points is asked first.',
  status: 'on',
  statusNote: 'Always on. GATEWAY_NODE_QUARANTINE_SEC changes the pause of 30 seconds after three failures. GATEWAY_NODE_MAX_INFLIGHT can set a fixed limit of requests for one computer; the default 0 means no limit.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/scheduler.go', symbols: ['scoreLocked', 'rankLocked', 'faultLocked', 'hasModel', 'failureThreshold', 'ewmaAlpha', 'wAffinity', 'wQueue'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['NodeQuarantineSec', 'NodeMaxInflight'] },
  ],
  formula: 'score = 25 if model loaded + 10 × free memory share + 30 ÷ (1 + running requests) + 25 × speed ÷ fastest speed + 10 × (1 − failure rate) + 20 × quickest start ÷ own start',
  archetype: 'pipeline',
  nodes: ['Chat request', 'Who can take it', 'Score', 'Asked first'],
  controls: [
    { id: 'running', label: 'Requests running on A', min: 0, max: 10, step: 1, value: 2, unit: 'requests' },
    { id: 'speed', label: 'Speed of A compared with B', min: 10, max: 200, step: 5, value: 100, unit: '%' },
    { id: 'fails', label: 'Failures in a row on A', min: 0, max: FAILURES_OUT, step: 1, value: 0, unit: 'failures' },
  ],
  modes: [
    { id: 'warm', label: 'Model loaded on A only' },
    { id: 'cold', label: 'Model loaded on neither' },
  ],

  /**
   * @param {{running:number, speed:number, fails:number}} p Clean slider values (whole numbers), all about A.
   * @param {string} mode 'warm' (A has the model in memory) or 'cold' (neither has).
   */
  model(p, mode) {
    const warm = mode === 'warm';
    const out = p.fails >= FAILURES_OUT;
    // faultLocked: failure rate = 0.8 x old rate + 0.2 for each failure, starting at 0.
    let rate = 0;
    for (let i = 0; i < p.fails; i++) rate = (1 - ALPHA) * rate + ALPHA;
    const fastest = Math.max(p.speed, 100);
    const a = score(warm, p.running, p.speed, fastest, rate);
    const b = score(false, 0, 100, fastest, 0);
    // rankLocked: higher score first; equal scores go by name, and A comes before B. Both sums are compared after
    // rounding away binary noise, so an exact tie stays a tie.
    const totalA = Math.round(a.total * 1e9) / 1e9;
    const totalB = Math.round(b.total * 1e9) / 1e9;
    const aFirst = !out && totalA >= totalB;
    const tie = !out && totalA === totalB;
    const row = (name, key) => ({ cells: [name, out ? '-' : show(a[key]), show(b[key])], cls: '' });

    return {
      metric: { label: 'Score of computer A', value: out ? 0 : r2(a.total), unit: 'points' },
      steps: [
        {
          title: 'A chat request needs a computer',
          text: warm
            ? 'Two computers of the same memory class could answer. The gateway takes the smallest class that fits and compares points only inside it. A already has the model in its memory. B would have to load it first.'
            : 'Two computers of the same memory class could answer. The gateway takes the smallest class that fits and compares points only inside it. Neither has the model in its memory, so both would have to load it first.',
          node: 0,
          state: 'ok',
          kv: [['Model on A', warm ? 'loaded' : 'not loaded', warm ? 'good' : ''], ['Model on B', 'not loaded'], ['Running on A', `${p.running} ${p.running === 1 ? 'request' : 'requests'}`], ['Running on B', '0 requests']],
        },
        {
          title: out ? 'Computer A is left out' : 'Both computers can take it',
          text: out
            ? `Computer A failed ${FAILURES_OUT} times in a row. The gateway does not ask it for ${PAUSE_S} seconds, even if it still says that it is there.`
            : `Computers that are offline, too small, not trusted enough or paused after ${FAILURES_OUT} failures are left out before the score. A and B were added by their address. A computer that runs the node program is asked only for models it has loaded.`,
          node: 1,
          state: out ? 'bad' : 'ok',
          kv: [['Failures in a row on A', `${p.fails} of ${FAILURES_OUT}`, out ? 'bad' : (p.fails > 0 ? 'warn' : 'good')], ['Failure rate of A', `${show(rate * 100)} %`], ['Left', out ? 'B' : 'A and B']],
        },
        {
          title: out ? 'Only computer B gets points' : 'Six parts make the score',
          text: 'An empty queue is worth up to 30 points, a loaded model 25. So a computer with the model but with many running requests can lose to an idle one that has to load the model first.',
          node: 2,
          state: out ? 'warn' : 'ok',
          table: {
            title: 'Points',
            head: ['Part', 'A', 'B'],
            rows: [
              row('Model loaded, up to 25', 'loaded'),
              row('Free memory, up to 10', 'free'),
              row('Short queue, up to 30', 'queue'),
              row('Speed, up to 25', 'speed'),
              row('Few failures, up to 10', 'health'),
              row('Quick start, up to 20', 'start'),
              { ...row('Sum', 'total'), cls: 'hot' },
            ],
          },
          meter: {
            title: 'Points of computer A',
            total: W_ALL,
            parts: out
              ? [{ value: W_ALL, cls: 'dim' }]
              : [
                { value: a.loaded, cls: 'cyan' },
                { value: a.queue, cls: 'violet' },
                { value: a.speed, cls: 'orange' },
                { value: a.free + a.health + a.start, cls: 'used' },
              ],
            marks: [{ value: b.total }],
            left: out ? 'Left out' : `A ${show(a.total)}`,
            right: `Mark: B ${show(b.total)}`,
          },
        },
        {
          title: aFirst ? 'Computer A is asked first' : 'Computer B is asked first',
          text: out
            ? 'Only B is on the list. After the pause A can get requests again.'
            : (tie
              ? 'Both have the same number of points. Then the name decides, so that the same situation always gives the same answer.'
              : `${aFirst ? 'A' : 'B'} has more points. If it fails before it answers, the gateway tries the other one.`),
          node: 3,
          state: aFirst ? 'ok' : 'warn',
          kv: [
            ['1st', aFirst ? 'computer A' : 'computer B', 'hot'],
            ['2nd', out ? 'nobody' : (aFirst ? 'computer B' : 'computer A')],
          ],
        },
      ],
    };
  },

  // Worked by hand from scoreLocked, rankLocked and faultLocked. Free memory 0.5 x 10 = 5 and quick start 20 for both.
  // 1. Loaded on A, 2 running: 25 + 5 + 30/3 + 25 + 10 + 20 = 95. B: 0 + 5 + 30 + 25 + 10 + 20 = 90. A first.
  // 2. Loaded on A, 8 running: 25 + 5 + 30/9 + 25 + 10 + 20 = 88.33. B 90. B first.
  // 3. Loaded on A, 5 running: 25 + 5 + 30/6 + 25 + 10 + 20 = 90. A tie, A first by name.
  // 4. Loaded on A, 3 failures: left out. 0 points, B first.
  // 5. Loaded on neither, A idle and twice as fast: 0 + 5 + 30 + 25 + 10 + 20 = 90. B: 5 + 30 + 12.5 + 10 + 20 = 77.5.
  // 6. Loaded on neither, A idle, 2 failures: rate 0.2, then 0.8 x 0.2 + 0.2 = 0.36, so 6.4 points for few failures.
  //    0 + 5 + 30 + 25 + 6.4 + 20 = 86.4. B 90. B first.
  checks: [
    { params: { running: 2, speed: 100, fails: 0 }, mode: 'warm', metric: 95, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { running: 8, speed: 100, fails: 0 }, mode: 'warm', metric: 88.33, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { running: 5, speed: 100, fails: 0 }, mode: 'warm', metric: 90, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { running: 2, speed: 100, fails: 3 }, mode: 'warm', metric: 0, states: ['ok', 'bad', 'warn', 'warn'] },
    { params: { running: 0, speed: 200, fails: 0 }, mode: 'cold', metric: 90, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { running: 0, speed: 100, fails: 2 }, mode: 'cold', metric: 86.4, states: ['ok', 'ok', 'ok', 'warn'] },
  ],
};
