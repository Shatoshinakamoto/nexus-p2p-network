/**
 * File: site/assets/lab/specs/p2p-universal-account-id.js
 * Purpose: Visual Lab spec for signing in to a gateway with one account. It follows `Verify` in
 *          P2P-AI-Gateways/Go/internal/accounts/tokens.go and `accountAuth` in
 *          P2P-AI-Gateways/Go/internal/gateway/accounts_accept.go: which token a gateway accepts, for how long,
 *          and under which name it knows the account.
 * Inputs:  slider values (age of the token, clock difference) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no real token, key or account id is shown (CWE-200); no loops (CWE-400).
 * Source of every constant: `AccessTTL` in P2P-AI-Gateways/Go/internal/accounts/config.go is 5 minutes. `Verify`
 *          in tokens.go refuses a token when its end time is reached and when its start time is more than 60
 *          seconds ahead of the gateway's clock. `PairwiseSubject` there makes "u_" plus 26 characters, and
 *          service.go makes an account id as "acct_" plus 26 random characters.
 * Left out: `accountAuth` can also answer 503 when its revocation feed is out of date, and 403 when
 *          `accountRouteScope` gives the route no scope that the sign-in holds.
 */

/** `AccessTTL`: how long a token lasts, in seconds (5 minutes). */
const LIFE_S = 300;
/** `Verify`: how far ahead of the gateway's clock a token may be dated, in seconds. */
const AHEAD_S = 60;

export default {
  id: 'p2p-universal-account-id',
  title: 'One account for many gateways',
  summary: 'You sign in once at an account service. For each gateway it makes a short pass called a token. The token is signed, works at one gateway only, and ends after 5 minutes. Each gateway sees a different name for you, so two gateways cannot match their records by your account.',
  status: 'opt-in',
  statusNote: 'Off by default. A gateway needs GATEWAY_ACCOUNTS_ACCEPT=on, GATEWAY_ACCOUNTS_KEY, its own GATEWAY_ID, and GATEWAY_ACCOUNTS_HOMES or a federation hub that names the account service. That service is a separate program, p2p-accounts.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/accounts/tokens.go', symbols: ['Verify', 'Claims', 'PairwiseSubject', 'randomID', 'validAccountID'] },
    { path: 'P2P-AI-Gateways/Go/internal/accounts/config.go', symbols: ['AccessTTL'] },
    { path: 'P2P-AI-Gateways/Go/internal/accounts/service.go', symbols: ['IssueAccess', 'PairwiseSubject'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/accounts_accept.go', symbols: ['accountAuth', 'accountRevoked', 'accountRouteScope'] },
  ],
  formula: 'accept if signature ok and gateway = token.gateway and start ≤ now + 60 s and now < start + 300 s and not revoked',
  archetype: 'pipeline',
  nodes: ['Account service', 'Gateway name check', 'Clock check', 'Account status check'],
  controls: [
    { id: 'age', label: 'Age of the token', min: 0, max: 420, step: 5, value: 60, unit: 's' },
    { id: 'skew', label: 'Gateway clock ahead by', min: -120, max: 120, step: 5, value: 0, unit: 's' },
  ],
  modes: [
    { id: 'right-gateway', label: 'Sent to its own gateway' },
    { id: 'other-gateway', label: 'Sent to another gateway' },
    { id: 'revoked', label: 'Account was switched off' },
  ],

  /**
   * @param {{age:number, skew:number}} p Clean slider values (whole seconds; skew may be below 0).
   * @param {string} mode 'right-gateway', 'other-gateway' (the token names a different gateway) or 'revoked'
   *        (the account was switched off after the token was made, and the gateway has been told).
   */
  model(p, mode) {
    const seen = p.age + p.skew; // the token's age by the gateway's own clock
    const nameOk = mode !== 'other-gateway'; // Verify: the token's audience must be this gateway
    const expired = seen >= LIFE_S; // Verify: Exp <= t
    const tooEarly = seen < -AHEAD_S; // Verify: Iat > t + 60
    const timeOk = !expired && !tooEarly;
    const passed = nameOk && timeOk; // accountAuth asks about revocation only after Verify
    const active = mode !== 'revoked';
    const accepted = passed && active;
    const left = accepted ? LIFE_S - seen : 0;
    // Tokens show no time used when the gateway's clock is behind the token's start.
    const used = Math.min(LIFE_S, Math.max(0, seen));

    return {
      metric: { label: 'Token works for another', value: left, unit: 's' },
      steps: [
        {
          title: 'The account service signs a token',
          text: 'The account id is random, not made from a key or an email address. The token does not hold it. It holds a different name for each gateway, made with a secret of the account service.',
          node: 0,
          state: 'ok',
          kv: [
            ['Account id', '"acct_" and 26 random characters'],
            ['Name this gateway sees', '"u_" and 26 characters'],
            ['Token lasts', `${LIFE_S} s`],
          ],
        },
        {
          title: 'Is the token meant for this gateway?',
          text: nameOk
            ? 'The signature is correct and the token names this gateway.'
            : 'The signature is correct, but the token names a different gateway. It is refused with 401. A gateway cannot use your token somewhere else.',
          node: 1,
          state: nameOk ? 'ok' : 'bad',
          kv: [['Signature', 'correct', 'good'], ['Gateway named in the token', nameOk ? 'this one' : 'a different one', nameOk ? 'good' : 'bad']],
        },
        {
          title: 'Is the token in its time?',
          text: !nameOk
            ? 'The token was already refused, so its time makes no difference.'
            : (expired
              ? `By this gateway's clock the token is ${seen} s old. It ends at ${LIFE_S} s, so it is refused with 401.`
              : (tooEarly
                ? `By this gateway's clock the token starts ${-seen} s in the future. Only ${AHEAD_S} s is allowed, so it is refused with 401.`
                : `The gateway uses its own clock. It accepts a token from ${AHEAD_S} s before its start until ${LIFE_S} s after it.`)),
          node: 2,
          state: !nameOk ? 'warn' : (timeOk ? 'ok' : 'bad'),
          kv: [['Real age', `${p.age} s`], ['Age by the gateway clock', `${seen} s`, timeOk ? 'good' : 'bad']],
          meter: {
            title: 'Life of the token',
            total: LIFE_S,
            parts: [
              { value: used, cls: timeOk ? 'used' : 'over' },
              { value: LIFE_S - used, cls: accepted ? 'ok' : 'dim' },
            ],
            left: `Used ${used} s`,
            right: `Ends at ${LIFE_S} s`,
          },
        },
        {
          title: 'Is the account still active?',
          text: !passed
            ? 'The gateway did not get this far. The token was refused before.'
            : (active
              ? 'The account was not switched off, so the token is accepted. The gateway still refuses a request that an account sign-in may not make (403). The others have the same limits as with an ordinary API key.'
              : 'This gateway was told that the account was switched off, so it refuses the older token with 401 at once. A federation hub or GATEWAY_ACCOUNTS_FEED_KEY brings that news. Without either, the token works until it ends.'),
          node: 3,
          state: !passed ? 'warn' : (active ? 'ok' : 'bad'),
          kv: [['Account', active ? 'active' : 'switched off', active ? 'good' : 'bad'], ['Result', accepted ? 'accepted' : 'refused (401)', accepted ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from Verify (life 300 s, at most 60 s ahead). Age by the gateway clock = age + difference.
  // 1. Age 60, clocks equal: 300 - 60 = 240 s left.
  // 2. Age 300, clocks equal: the end time is reached (Exp <= t), so it is refused. 0.
  // 3. Age 0, gateway clock 60 s behind: the token starts exactly 60 s ahead, which is allowed. 300 + 60 = 360.
  // 4. Age 0, gateway clock 65 s behind: 65 s ahead is more than 60, so it is refused. 0.
  // 5. Age 60 at another gateway: the name does not match. 0.
  // 6. Age 60, account switched off: name and time are fine, then the account check refuses it. 0.
  checks: [
    { params: { age: 60, skew: 0 }, mode: 'right-gateway', metric: 240, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { age: 300, skew: 0 }, mode: 'right-gateway', metric: 0, states: ['ok', 'ok', 'bad', 'warn'] },
    { params: { age: 0, skew: -60 }, mode: 'right-gateway', metric: 360, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { age: 0, skew: -65 }, mode: 'right-gateway', metric: 0, states: ['ok', 'ok', 'bad', 'warn'] },
    { params: { age: 60, skew: 0 }, mode: 'other-gateway', metric: 0, states: ['ok', 'bad', 'warn', 'warn'] },
    { params: { age: 60, skew: 0 }, mode: 'revoked', metric: 0, states: ['ok', 'ok', 'ok', 'bad'] },
  ],
};
