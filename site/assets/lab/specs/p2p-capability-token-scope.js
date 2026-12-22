/**
 * File: site/assets/lab/specs/p2p-capability-token-scope.js
 * Purpose: Visual Lab spec for the signed permission ("scope") that lets one person's agent do one small task on
 *          another person's computer. It follows P2P-AI-Nodes/Go/embodiedscope/embodiedscope.go: `Admit` decides
 *          whether the computer accepts the scope, `Session.Renew` keeps a short lease alive from heartbeats, and
 *          `Session.Check` allows or refuses every single step. The gateway compares the apps with the offer
 *          first (`handsSubmit` in P2P-AI-Gateways/Go/internal/gateway/embodied_hands.go).
 * Inputs:  slider values (step budget, validity, lease length) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 200 step turns and 133 heartbeat turns for one run (CWE-400).
 * Source of every constant: embodiedscope.go sets MaxValidity to 30 minutes and its `shape` function allows 1 to
 *          200 steps (`MaxSteps`) and a lease of 10 to 600 seconds (`LeaseS`). The slider defaults and the
 *          15 second heartbeat are the flag defaults of `p2phands request` in P2P-AI-Nodes/Go/cmd/p2phands/main.go
 *          (--max-steps 20, --valid 10, --lease 60, --beat 15).
 */

const BEAT_S = 15; // p2phands request --beat, default 15: seconds between two heartbeats of the requester
const MAX_VALID_MIN = 30; // embodiedscope.go MaxValidity = 30 * time.Minute

/** The pace of the work in this lab: one step every 10 seconds. An example, not a value from the code. */
const PACE_S = 10;

/**
 * Follows one admitted session step by step (Session.Renew and Session.Check).
 * @param {number} budget Steps the scope allows (MaxSteps).
 * @param {number} end Seconds until the scope ends (NotAfter).
 * @param {number} lease Lease length in seconds (LeaseS).
 * @param {boolean} beats Whether the requester keeps sending heartbeats.
 * @returns {{done:number, why:string, at:number}} why is 'budget', 'ended' or 'lease'; at is in seconds.
 */
function follow(budget, end, lease, beats) {
  let leaseEnd = Math.min(lease, end); // Admit: the lease starts now and never passes the scope's end
  let nextBeat = beats ? BEAT_S : Infinity;
  let done = 0;
  for (let step = 0; step < budget; step++) {
    const now = step * PACE_S;
    // Renew: only a lease that has not lapsed can be extended, and never past the scope's end.
    while (nextBeat <= now && nextBeat < leaseEnd) {
      leaseEnd = Math.min(nextBeat + lease, end);
      nextBeat += BEAT_S;
    }
    // Check, first test (Alive): stop for good once the lease is over.
    if (now >= leaseEnd) return { done, why: leaseEnd >= end ? 'ended' : 'lease', at: leaseEnd };
    done += 1; // Check spends one step from the budget
  }
  // Check, last test: with the budget spent, any further step is refused.
  return { done, why: 'budget', at: (budget - 1) * PACE_S };
}

export default {
  id: 'p2p-capability-token-scope',
  title: 'A signed permission for one task on another computer',
  summary: 'An agent can ask another person\'s computer to do a small task in an app. It must send a signed permission, called a scope. The scope names the apps, the kinds of step, a step limit and an end time. The computer\'s owner decides what is offered, and every step is checked again.',
  status: 'opt-in',
  statusNote: 'Off by default. The gateway passes such tasks on only with GATEWAY_EMBODIED_HANDS=on, and a computer takes part only while its owner runs "p2phands serve", which starts as a dry run that changes nothing.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/embodiedscope/embodiedscope.go', symbols: ['Scope', 'Admit', 'Session', 'Renew', 'Check', 'MaxValidity', 'MaxSteps', 'LeaseS'] },
    { path: 'P2P-AI-Nodes/Go/embodiedhands/watch.go', symbols: ['applyLocked', 'gate'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2phands/main.go', symbols: ['maxSteps', 'leaseS', 'validMin', 'beat'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/embodied_hands.go', symbols: ['handsSubmit', 'handsBeat'] },
  ],
  formula: 'accept if the owner offers the app;  lease end = min(last heartbeat + lease, scope end);  allow a step if now < lease end and steps done < step limit',
  archetype: 'shield',
  nodes: ['Requester', 'Owner\'s offer', 'Check each step', 'Steps allowed'],
  controls: [
    { id: 'budget', label: 'Step limit', min: 1, max: 200, step: 1, value: 20, unit: 'steps' },
    { id: 'valid', label: 'Permission lasts', min: 1, max: MAX_VALID_MIN, step: 1, value: 10, unit: 'min' },
    { id: 'lease', label: 'Lease length', min: 10, max: 600, step: 10, value: 60, unit: 's' },
  ],
  modes: [
    { id: 'in-touch', label: 'Requester stays in touch' },
    { id: 'silent', label: 'Requester goes silent' },
    { id: 'not-offered', label: 'App the owner did not offer' },
  ],

  /**
   * @param {{budget:number, valid:number, lease:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'in-touch' (a heartbeat every 15 s), 'silent' (no heartbeat) or 'not-offered'.
   */
  model(p, mode) {
    const offered = mode !== 'not-offered';
    const end = p.valid * 60;
    const r = offered ? follow(p.budget, end, p.lease, mode === 'in-touch') : { done: 0, why: 'refused', at: 0 };
    const state = { budget: 'ok', ended: 'warn', lease: 'bad', refused: 'bad' }[r.why];
    const why = {
      budget: 'the step limit is reached',
      ended: 'the permission has ended',
      lease: 'the lease ran out',
      refused: 'the task was refused',
    }[r.why];
    const checkText = {
      budget: `All ${p.budget} steps were allowed in time. One more step would be refused. A step that cannot be undone, such as paying or sending, is refused at any time.`,
      ended: `After ${r.at} seconds the permission ended. The lease is never longer than the permission, so nothing more is allowed.`,
      lease: mode === 'silent'
        ? `The lease is a short time limit that each heartbeat renews. No heartbeat came, so it ran out after ${r.at} seconds and the task stopped for good.`
        : `The lease is a short time limit that each heartbeat renews. The first heartbeat comes after ${BEAT_S} seconds, but this lease ran out after ${r.at}. A lease that ran out cannot be renewed.`,
      refused: 'No step is checked, because the task never started.',
    }[r.why];

    return {
      metric: { label: 'Steps allowed', value: r.done, unit: 'steps', limit: p.budget },
      steps: [
        {
          title: 'The requester signs a scope',
          text: `A scope is a signed permission for one task on one computer. It may last ${MAX_VALID_MIN} minutes at most. It cannot allow paying, sending, publishing or deleting, because no such step exists in it.`,
          node: 0,
          state: 'ok',
          kv: [['Step limit', `${p.budget} steps`], ['Lasts', `${p.valid} min`], ['Lease', `${p.lease} s`]],
        },
        {
          title: 'The computer compares it with the owner\'s offer',
          text: offered
            ? 'The computer checks the signature, the apps, the kind of closed work space (sandbox) and the time. Everything asked for was offered, so the task may start.'
            : 'The scope names an app the owner did not offer. The gateway already turns the whole task away, and the computer would refuse it too. A good signature does not change that, because only the owner decides what is offered.',
          node: 1,
          state: offered ? 'ok' : 'bad',
          kv: offered
            ? [['Answer', 'accepted', 'good'], ['Lease starts with', `${Math.min(p.lease, end)} s`]]
            : [['Gateway answers', 'not_offered', 'bad'], ['Computer would answer', 'app_not_allowed', 'bad']],
        },
        {
          title: 'Every step is checked again',
          text: checkText,
          node: 2,
          state,
          kv: offered
            ? [['Pace in this lab', `one step every ${PACE_S} s`], ['Heartbeats', mode === 'in-touch' ? `every ${BEAT_S} s` : 'none'], ['Stops because', why], [r.why === 'budget' ? 'Last step at' : 'Stops at', `${r.at} s`]]
            : [['Stops because', why, 'bad']],
        },
        {
          title: 'How many steps got through',
          text: offered
            ? `${r.done} of ${p.budget} steps got through the check. After that no step is allowed, because ${why}.`
            : 'No step was allowed, so nothing was done on the other computer.',
          node: 3,
          state,
          kv: [['Allowed', `${r.done}`, r.done > 0 ? 'good' : 'bad'], ['Not used', `${p.budget - r.done}`]],
          meter: {
            title: 'Step limit',
            total: p.budget,
            parts: [
              { value: r.done, cls: 'ok' },
              { value: p.budget - r.done, cls: 'dim' },
            ],
            left: `Allowed ${r.done}`,
            right: `Not used ${p.budget - r.done}`,
          },
        },
      ],
    };
  },

  // Worked by hand from Admit, Renew and Check, with a step at 0 s, 10 s, 20 s and so on.
  // 1. The defaults: limit 20, 10 min, lease 60. A heartbeat every 15 s keeps the 60 s lease alive. The 20th step
  //    is at 190 s, long before 600 s, so all 20 are done.
  // 2. Limit 200, 10 min: the scope ends at 600 s. Steps at 0 to 590 s are 60 steps.
  // 3. No heartbeat, lease 60: steps at 0, 10, 20, 30, 40 and 50 s are 6. At 60 s the lease is over.
  // 4. Lease 10 with heartbeats: the lease is over at 10 s, before the first heartbeat at 15 s. Only the step at
  //    0 s is done.
  // 5. No heartbeat, limit 5, lease 60: 5 steps at 0 to 40 s, before the lease is over at 60 s.
  // 6. An app that is not offered: handsSubmit answers not_offered (and Admit would answer app_not_allowed), so
  //    0 steps.
  checks: [
    { params: { budget: 20, valid: 10, lease: 60 }, mode: 'in-touch', metric: 20, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 200, valid: 10, lease: 60 }, mode: 'in-touch', metric: 60, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { budget: 20, valid: 10, lease: 60 }, mode: 'silent', metric: 6, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { budget: 20, valid: 10, lease: 10 }, mode: 'in-touch', metric: 1, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { budget: 5, valid: 10, lease: 60 }, mode: 'silent', metric: 5, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 20, valid: 10, lease: 60 }, mode: 'not-offered', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
  ],
};
