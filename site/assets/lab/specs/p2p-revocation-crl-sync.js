/**
 * File: site/assets/lab/specs/p2p-revocation-crl-sync.js
 * Purpose: Visual Lab spec for how a gateway learns that a shared item or its publisher was revoked. It follows
 *          `hubRevLoop`, `hubRevPoll`, `parseHubRevocations` and `hubRevApply` in
 *          P2P-AI-Gateways/Go/internal/gateway/hub_revocations.go: ask for a signed list on a fixed timer, accept
 *          only a correctly signed and newer list, and remove what it names.
 * Inputs:  slider values (time between checks, time of the revocation, bad answers) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops over slider values (CWE-400).
 * Source of every constant: `HubRevocationsPollSec` in P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go
 *          has a default of 300 seconds, and `validateHubRevocations` allows 30 to 86400. `hubRevFuture` in
 *          hub_revocations.go is 5 minutes.
 */

/** Seconds as short text: "4 min 40 s", "35 s". */
function clock(seconds) {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  if (m === 0) return `${s} s`;
  return s === 0 ? `${m} min` : `${m} min ${s} s`;
}

export default {
  id: 'p2p-revocation-crl-sync',
  title: 'How fast a revoked item leaves the sharing hub',
  summary: 'Gateways can list skills and other files that people share. If an item or its publisher turns out to be harmful, a central service puts it on a signed revocation list. Each gateway asks for that list on a timer and removes what it names. This lab shows how long the item stays listed.',
  status: 'opt-in',
  statusNote: 'Off by default. Needs GATEWAY_HUB=on, GATEWAY_HUB_REVOCATIONS_URL and GATEWAY_HUB_REVOCATIONS_KEY. GATEWAY_HUB_REVOCATIONS_POLL_SEC sets the wait (30 to 86400 s, default 300). The service that signs the list is not in this repository.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/hub_revocations.go', symbols: ['hubRevLoop', 'hubRevPoll', 'hubRevApply', 'parseHubRevocations', 'revoked', 'hubRevFuture'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['HubRevocationsURL', 'HubRevocationsKey', 'HubRevocationsPollSec'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/community_hub.go', symbols: ['hubRev', 'revoked'] },
  ],
  formula: 'still_listed = (round_up(revoked_at ÷ time_between_checks) + bad_answers) × time_between_checks − revoked_at',
  archetype: 'wave',
  nodes: ['Revocation service', 'Timer', 'List checks', 'Hub listings'],
  controls: [
    { id: 'poll', label: 'Time between checks', min: 30, max: 3600, step: 30, value: 300, unit: 's' },
    { id: 'at', label: 'Revoked after start', min: 1, max: 3600, step: 1, value: 120, unit: 's' },
    { id: 'bad', label: 'Bad answers first', min: 0, max: 5, step: 1, value: 1 },
  ],
  modes: [
    { id: 'no-answer', label: 'Bad answer: no reply' },
    { id: 'old-list', label: 'Bad answer: an old list' },
  ],

  /**
   * @param {{poll:number, at:number, bad:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'no-answer' (the service does not reply) or 'old-list' (a correctly signed but old
   *        list is sent again).
   */
  model(p, mode) {
    const replay = mode === 'old-list';
    // hubRevLoop asks once at the start and then every `poll` seconds. The first check that can see the
    // revocation is the first one at or after `at`.
    const firstCheck = Math.ceil(p.at / p.poll) * p.poll;
    // Each bad answer costs one more full wait. The gateway does not ask again sooner.
    const removedAt = firstCheck + p.bad * p.poll;
    const listed = removedAt - p.at;
    const waited = firstCheck - p.at;

    return {
      metric: { label: 'Still listed for', value: listed, unit: 's' },
      steps: [
        {
          title: 'An item is revoked',
          text: `The service adds the item to its list ${clock(p.at)} after this gateway started. The list names items and publisher keys, and it is signed.`,
          node: 0,
          state: 'ok',
          kv: [['Revoked at', clock(p.at)]],
        },
        {
          title: 'The gateway waits for its next check',
          text: `The gateway asks for the list when it starts and then every ${clock(p.poll)}. The service does not call the gateway. The next check comes at ${clock(firstCheck)}.`,
          node: 1,
          state: waited === 0 ? 'ok' : 'warn',
          kv: [['Time between checks', clock(p.poll)], ['Next check at', clock(firstCheck)], ['Waited so far', clock(waited), waited === 0 ? 'good' : 'warn']],
        },
        {
          title: p.bad === 0 ? 'The answer is checked' : 'Bad answers change nothing',
          text: p.bad === 0
            ? 'The signature must match the key the owner of the gateway has set. The list must also be newer than the one the gateway holds, and dated no more than 5 minutes ahead.'
            : (replay
              ? 'An old list has a correct signature, but it is not newer than the one the gateway holds, so it is ignored. This keeps an old list from undoing a revocation. The gateway writes no error for it.'
              : 'The gateway keeps the last good list, so earlier revocations still hold. It writes the error to its log once, not at every check.'),
          node: 2,
          // An ignored old list is the worse case: hubRevPoll returns no error, so nothing tells the owner.
          state: p.bad === 0 ? 'ok' : (replay ? 'bad' : 'warn'),
          kv: [
            ['Bad answers', `${p.bad}`, p.bad === 0 ? 'good' : 'warn'],
            ['Extra wait', clock(p.bad * p.poll), p.bad === 0 ? 'good' : 'warn'],
            ['Error in the log', p.bad === 0 ? 'none needed' : (replay ? 'no' : 'yes, once')],
          ],
        },
        {
          title: 'The item is removed',
          text: `At ${clock(removedAt)} the gateway accepts the new list and removes the item. A later try to list it again is refused with 403 "revoked".`,
          node: 3,
          state: listed === 0 ? 'ok' : 'warn',
          kv: [['Removed at', clock(removedAt), 'good'], ...(listed >= 60 ? [['That is', clock(listed), 'warn']] : [])],
          meter: {
            title: 'From start to removal',
            total: removedAt,
            parts: [
              { value: p.at, cls: 'dim' },
              { value: waited, cls: 'warn' },
              { value: p.bad * p.poll, cls: 'over' },
            ],
            left: `Wait for a check: ${clock(waited)}`,
            right: `Bad answers: ${clock(p.bad * p.poll)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from hubRevLoop (checks at 0, poll, 2 x poll, ...).
  // 1. Every 300 s, revoked at 120 s, no bad answer: the next check is at 300 s. 300 - 120 = 180.
  // 2. The same with 1 bad answer: the check at 300 s fails and the one at 600 s works. 600 - 120 = 480.
  // 3. Every 30 s, revoked at 120 s: 120 is 4 x 30, so a check happens at that very moment. 0.
  // 4. Every 3600 s, revoked at 120 s: the next check is at 3600 s. 3600 - 120 = 3480.
  // 5. Every 300 s, revoked at 301 s, 2 old lists: checks at 600 s and 900 s bring an old list, 1200 s works.
  //    1200 - 301 = 899.
  checks: [
    { params: { poll: 300, at: 120, bad: 0 }, mode: 'no-answer', metric: 180, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { poll: 300, at: 120, bad: 1 }, mode: 'no-answer', metric: 480, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { poll: 30, at: 120, bad: 0 }, mode: 'no-answer', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { poll: 3600, at: 120, bad: 0 }, mode: 'old-list', metric: 3480, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { poll: 300, at: 301, bad: 2 }, mode: 'old-list', metric: 899, states: ['ok', 'warn', 'bad', 'warn'] },
  ],
};
