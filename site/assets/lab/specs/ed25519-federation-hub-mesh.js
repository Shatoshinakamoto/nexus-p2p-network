/**
 * File: site/assets/lab/specs/ed25519-federation-hub-mesh.js
 * Purpose: Visual Lab spec for the limits a gateway sets on work that a federation hub sends to it. It follows
 *          `startInfer` and `runInfer` in P2P-AI-Gateways/Go/internal/gateway/federation_member.go: a fixed number
 *          of places, at most half of them for one user of the hub, and a monthly limit in tokens.
 * Inputs:  slider values (places, requests of one user, requests of others) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no
 *           loops (CWE-400).
 * Source of every constant: `DefaultConfig` in P2P-AI-Gateways/Go/internal/gateway/config.go sets
 *          `FederationMaxConcurrent` = 2, `FederationMonthlyTokens` = 1000000 and `MaxConcurrentPerKey` = 4.
 *          `startInfer` gives one user max(1, limit/2) places. `validFederationConfig` refuses to start a gateway
 *          whose hub places are more than `MaxConcurrentPerKey`. `enforce` also applies the request rate of one key
 *          (`KeyRateBurst` = 10 at once), so the places slider stops at 8, where that second limit cannot be reached.
 */

/** Places one key may use at once: `MaxConcurrentPerKey` in `DefaultConfig`. The hub's work runs under one key. */
const KEY_PLACES = 4;

/** Tokens a month for all work from the hub: `FederationMonthlyTokens` in `DefaultConfig`. */
const MONTHLY_TOKENS = 1000000;

/** Writes "1 request" or "3 requests". */
const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'ed25519-federation-hub-mesh',
  title: 'How much work a hub may send to your gateway',
  summary: 'A hub joins the networks of several owners, so a request can run on a computer of someone else. Your gateway decides how much it takes. It has a few places for work from the hub. One user of the hub gets at most half of them. A monthly limit in tokens stops everything when it is used up.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_FEDERATION=on with the address and key of a hub joins it. GATEWAY_FEDERATION_MAX_CONCURRENT sets the places (default 2), GATEWAY_FEDERATION_MONTHLY_TOKENS the tokens for one month (default 1000000).',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/federation_member.go', symbols: ['startInfer', 'runInfer', 'perUser', 'validFederationConfig', 'fedKeyID', 'quota_remaining_tokens'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['FederationMaxConcurrent', 'FederationMonthlyTokens', 'MaxConcurrentPerKey', 'KeyRateBurst'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/server.go', symbols: ['enforce', 'MonthlyCap', 'quota_exceeded'] },
  ],
  formula: 'for one user = max(1, places ÷ 2, rounded down);  refuse if used places ≥ places, or if places of this user ≥ for one user;  refuse all if tokens used ≥ monthly limit',
  archetype: 'shield',
  nodes: ['The hub', 'Limit for one user', 'Limit for all', 'Tokens this month'],
  controls: [
    { id: 'places', label: 'Places for the hub', min: 1, max: 8, step: 1, value: 2, unit: 'places' },
    { id: 'one', label: 'Requests of one user', min: 0, max: 20, step: 1, value: 5, unit: 'requests' },
    { id: 'others', label: 'Other users, one each', min: 0, max: 20, step: 1, value: 1, unit: 'requests' },
  ],
  modes: [
    { id: 'one-first', label: 'The one user asks first' },
    { id: 'others-first', label: 'The others ask first' },
    { id: 'tokens-spent', label: 'Monthly tokens used up' },
  ],

  /**
   * @param {{places:number, one:number, others:number}} p Clean slider values (whole numbers).
   * @param {string} mode Who asks first, or 'tokens-spent' (the month's limit is already reached).
   */
  model(p, mode) {
    const spent = mode === 'tokens-spent';
    const othersFirst = mode === 'others-first';
    // startInfer: perUser := max(1, limit/2), a whole-number division
    const perUser = Math.max(1, Math.floor(p.places / 2));
    // startInfer: busy when running >= limit, or when this user already has perUser places. Every other user
    // sends one request, so the limit for one user never stops them.
    const othersIn = othersFirst ? Math.min(p.others, p.places) : 0;
    const oneIn = Math.min(p.one, perUser, p.places - othersIn);
    const othersPlaced = othersFirst ? othersIn : Math.min(p.others, p.places - oneIn);
    const placed = oneIn + othersPlaced;
    const sent = p.one + p.others;
    // runInfer calls enforce first: used >= MonthlyCap answers quota_exceeded and the place is free again.
    const working = spent ? 0 : placed;
    const refused = sent - working;
    const overUser = p.one > perUser;
    const overAll = sent - Math.max(0, p.one - perUser) > p.places;
    const needsMore = p.places > KEY_PLACES;

    return {
      metric: { label: 'Requests at work', value: working, unit: 'requests', limit: p.places },
      steps: [
        {
          title: 'You choose the places for the hub',
          text: needsMore
            ? `All work from the hub runs under one key of your gateway, and one key may use ${KEY_PLACES} places. With ${p.places} the gateway does not start until you also raise GATEWAY_MAX_CONCURRENT_PER_KEY.`
            : `${count(p.places, 'request')} from the hub may run at the same time. The hub signs every request, and your gateway checks the signature before it does anything.`,
          node: 0,
          state: needsMore ? 'warn' : 'ok',
          kv: [['Places for the hub', `${p.places}`, 'hot'], ['Most for one key', `${KEY_PLACES}`, needsMore ? 'warn' : undefined], ['Requests sent', `${sent}`]],
        },
        {
          title: 'One user may hold at most half, or 1 place',
          text: overUser
            ? `The user sent ${count(p.one, 'request')} but may hold only ${count(perUser, 'place')}. The rest are refused with "busy", even if other places are free.`
            : `The user sent ${count(p.one, 'request')} and may hold ${count(perUser, 'place')}. This limit stops nothing here.`,
          node: 1,
          state: overUser ? 'warn' : 'ok',
          kv: [['Half of the places', `${perUser}`, 'hot'], ['Sent by this user', `${p.one}`], ['Placed for this user', `${oneIn}`, oneIn < p.one ? 'warn' : 'good']],
        },
        {
          title: 'All users together share the places',
          text: overAll
            ? `There are more requests than places. A request that finds every place taken is refused with "busy". It does not wait in a line at your gateway.`
            : `${count(placed, 'request')} got a place. No request was refused for lack of places.`,
          node: 2,
          state: overAll ? 'warn' : 'ok',
          kv: [['One user', `${oneIn}`], ['Other users', `${othersPlaced}`], ['Places used', `${placed} of ${p.places}`]],
        },
        {
          title: 'Check the tokens of this month',
          text: spent
            ? 'All tokens for this month are used up. Tokens are pieces of words. A request that got a place is now refused with "quota_exceeded". Your gateway also reports to the hub that no tokens are left.'
            : `Before a request runs, the gateway checks the tokens used this month. Tokens are pieces of words. The default limit is ${MONTHLY_TOKENS} tokens for all work from the hub.`,
          node: 3,
          state: spent ? 'bad' : 'ok',
          kv: [['Tokens left', spent ? 'none' : 'some', spent ? 'bad' : 'good'], ['At work', `${working}`, working > 0 ? 'good' : undefined], ['Refused', `${refused}`, refused > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Requests from the hub',
            total: Math.max(1, sent),
            parts: [
              { value: spent ? 0 : oneIn, cls: 'cyan' },
              { value: spent ? 0 : othersPlaced, cls: 'ok' },
              { value: refused, cls: 'over' },
            ],
            left: `At work ${working}`,
            right: `Refused ${refused}`,
          },
        },
      ],
    };
  },

  // Worked by hand from startInfer, validFederationConfig and enforce.
  // 1. 2 places, 5 of one user first, then 1 other: half is 1, so 1 of 5 is placed; the other takes place 2. 2.
  // 2. 2 places, 5 of one user, nobody else: 1 is placed, and the second place stays free. 1.
  // 3. 4 places, 5 of one user first, then 1 other: half is 2; 2 + 1 = 3.
  // 4. 2 places, 5 others first: they take both places, and the one user gets none. 2.
  // 5. 8 places: more than the 4 of one key, so step 1 warns. Half is 4; 4 of 5 are placed, plus 1 other. 5.
  // 6. Tokens used up: enforce refuses every request. 0.
  checks: [
    { params: { places: 2, one: 5, others: 1 }, mode: 'one-first', metric: 2, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { places: 2, one: 5, others: 0 }, mode: 'one-first', metric: 1, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { places: 4, one: 5, others: 1 }, mode: 'one-first', metric: 3, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { places: 2, one: 5, others: 5 }, mode: 'others-first', metric: 2, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { places: 8, one: 5, others: 1 }, mode: 'one-first', metric: 5, states: ['warn', 'warn', 'ok', 'ok'] },
    { params: { places: 2, one: 5, others: 1 }, mode: 'tokens-spent', metric: 0, states: ['ok', 'warn', 'ok', 'bad'] },
  ],
};
