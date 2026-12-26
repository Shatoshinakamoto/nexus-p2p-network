/**
 * File: site/assets/lab/specs/p2p-byzantine-quorum-vote.js
 * Purpose: Visual Lab spec for the vote of a council: one question goes to several models, and an answer is
 *          approved only when enough of them agree. It follows the tally at the end of `runCouncil` in
 *          P2P-AI-Gateways/Go/internal/gateway/nexus_council.go (route POST /v1/nexus/council).
 *          This is a vote about one answer. It is not a Byzantine consensus protocol for shared data, and
 *          docs/public-network.md says that the network has none.
 * Inputs:  slider values (seats, seats without an answer, seats with another answer) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); the number of seats is at
 *           least 2, so nothing is divided by zero (CWE-369); text only (CWE-79); at most 9 loop turns (CWE-400).
 * Source of every constant: nexus_council.go sets `councilMinSeats` 2, `councilMaxSeats` 9 and
 *          `councilDefaultThreshold` 0.67. `parseCouncil` uses the rule "majority" when none is given. Every seat
 *          has weight 1 here, which is the default weight.
 * What the lab leaves out: the rules "weighted_consensus" and "arbiter_veto", other values of pass_threshold and the
 *          second vote (ballot). It assumes that all seats with another answer give the same other answer. When every
 *          seat call fails, `nexusCouncil` returns the error of the first failed call instead of a result.
 */

const MIN_SEATS = 2; // councilMinSeats
const MAX_SEATS = 9; // councilMaxSeats
const THRESHOLD = 0.67; // councilDefaultThreshold

/** The three rules of this lab as `runCouncil` applies them. k seats agree out of n. */
const RULES = {
  majority: { name: 'more than half', limit: 50, pass: (k, n) => k / n > 0.5 },
  // The code adds 1e-9 so that a fraction such as 3 of 4 is never lost to rounding.
  supermajority: { name: 'at least 67%', limit: 100 * THRESHOLD, pass: (k, n) => k / n + 1e-9 >= THRESHOLD },
  unanimous: { name: 'every seat', limit: 100, pass: (k, n) => k === n },
};

/** The smallest number of agreeing seats that passes the rule. */
function needed(rule, n) {
  for (let k = 1; k < n; k++) if (rule.pass(k, n)) return k;
  return n;
}

/** "1 seat", "2 seats". */
const seats = (n) => `${n} ${n === 1 ? 'seat' : 'seats'}`;

export default {
  id: 'p2p-byzantine-quorum-vote',
  title: 'How many models must agree before an answer is approved',
  summary: 'A council sends one question to 2 to 9 seats. Each seat is a model, and seats may share one. The gateway groups the answers that say the same and applies a voting rule. A seat that fails still counts in the total, so silence never helps approval. This is a vote on one answer, not a consensus protocol for shared data.',
  status: 'opt-in',
  statusNote: 'Off by default: the address /v1/nexus/council answers 404. GATEWAY_NEXUS_COUNCIL=on turns it on. The request picks the rule with voting_rule and pass_threshold.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_council.go', symbols: ['runCouncil', 'parseCouncil', 'councilRules', 'answersAgree', 'councilOutcome', 'councilDefaultThreshold', 'councilMinSeats', 'councilMaxSeats'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['NexusCouncil'] },
  ],
  formula: 'support = seats behind the top answer ÷ all seats;  approved if support > 0.5 (majority), ≥ 0.67 (supermajority) or = 1 (unanimous)',
  archetype: 'pipeline',
  nodes: ['Question', 'Council seats', 'Same answers', 'Voting rule'],
  controls: [
    { id: 'seats', label: 'Seats in the council', min: MIN_SEATS, max: MAX_SEATS, step: 1, value: 5, unit: 'seats' },
    { id: 'silent', label: 'Seats without an answer', min: 0, max: MAX_SEATS, step: 1, value: 1, unit: 'seats' },
    { id: 'other', label: 'Seats with another answer', min: 0, max: MAX_SEATS, step: 1, value: 1, unit: 'seats' },
  ],
  modes: [
    { id: 'majority', label: 'Majority (default)' },
    { id: 'supermajority', label: 'Supermajority (67%)' },
    { id: 'unanimous', label: 'Unanimous' },
  ],

  /**
   * @param {{seats:number, silent:number, other:number}} p Clean slider values (whole numbers).
   * @param {string} mode The voting rule.
   */
  model(p, mode) {
    const rule = RULES[mode] || RULES.majority;
    const n = p.seats;
    // The sliders are separate, so the last two are cut to the seats that exist.
    const silent = Math.min(p.silent, n);
    const other = Math.min(p.other, n - silent);
    const main = n - silent - other;
    // runCouncil: the group with the most support wins. On a tie the group that was seen first stays the winner.
    const top = Math.max(main, other);
    const groups = (main > 0 ? 1 : 0) + (other > 0 ? 1 : 0);
    const answered = top > 0;
    const support = (100 * top) / n;
    const approved = answered && rule.pass(top, n);
    const need = needed(rule, n);
    const spare = top - need;

    let decision;
    if (!answered) decision = 'No seat gave a usable answer, so there is nothing to approve.';
    else if (!approved) decision = `${seats(top)} of ${n} is not enough for this rule. The caller still sees the top answer, marked as rejected.`;
    else if (main > 0 && other > main) decision = 'The answer is approved, but it is the answer of the seats that disagreed. A vote shows how many agree. It cannot show who is right.';
    else decision = `${seats(top)} of ${n} is enough for this rule. The answer is marked as approved.`;

    return {
      metric: { label: 'Support for the top answer', value: support, unit: '%', limit: rule.limit },
      steps: [
        {
          title: 'One question goes to every seat',
          text: 'Each seat is a model somewhere on the network. All seats get the same question at the same time and answer on their own.',
          node: 0,
          state: 'ok',
          kv: [['Seats', n], ['Allowed', `${MIN_SEATS} to ${MAX_SEATS} seats`]],
        },
        {
          title: 'Some seats may give no answer',
          text: silent === 0
            ? 'Every seat answered in a form the gateway can read.'
            : 'A seat that fails, or whose answer cannot be read, supports nobody. It still counts in the total, so its silence makes approval harder.',
          node: 1,
          state: silent === 0 ? 'ok' : (answered ? 'warn' : 'bad'),
          kv: [['Answered', n - silent], ['No usable answer', silent, silent === 0 ? 'good' : 'warn']],
        },
        {
          title: 'Answers that say the same are grouped',
          text: 'Two answers belong together when they are the same after small differences are removed, or when one holds the other as whole words. Here, all seats with another answer say the same thing. On request, the seats vote once more.',
          node: 2,
          state: groups === 0 ? 'bad' : (groups === 1 ? 'ok' : 'warn'),
          kv: [['Seats with the first answer', main], ['Seats with another answer', other], ['Groups', groups]],
        },
        {
          title: 'The voting rule decides',
          text: decision,
          node: 3,
          state: approved ? 'ok' : 'bad',
          kv: [['Rule', rule.name], ['Seats behind the top answer', `${top} of ${n}`], ['Result', approved ? 'approved' : (answered ? 'rejected' : 'no answer'), approved ? 'good' : 'bad']],
        },
        {
          title: 'How many more seats could drop out',
          text: spare > 0
            ? `The rule needs ${need} of ${n} seats. ${seats(spare)} behind the top answer could still fail and it would stay approved.`
            : (spare === 0 ? `The rule needs ${need} of ${n} seats, and exactly that many agree. If one more fails, the answer is rejected.` : `The rule needs ${need} of ${n} seats. ${seats(-spare)} more would have to agree.`),
          node: 3,
          state: spare > 0 ? 'ok' : (spare === 0 ? 'warn' : 'bad'),
          kv: [['Needed', `${need} of ${n}`], ['Spare', spare > 0 ? spare : 0], ['Missing', spare < 0 ? -spare : 0]],
          meter: {
            title: 'Seats',
            total: n,
            parts: [
              { value: top, cls: approved ? 'ok' : 'warn' },
              { value: Math.min(main, other), cls: 'violet' },
              { value: silent, cls: 'dim' },
            ],
            marks: [{ value: need }],
            left: `Agree ${top}`,
            right: `Needed ${need}`,
          },
        },
      ],
    };
  },

  // Worked by hand from the tally in runCouncil.
  // 1. 5 seats, 1 silent, 1 other: 3 agree. 3/5 = 60%. Majority needs more than half, which is 3. Approved, 0 spare.
  // 2. The same seats, supermajority: 0.60 is under 0.67. 4 of 5 (0.80) would be needed. Rejected.
  // 3. 3 seats, 1 silent, supermajority: 2/3 = 66.67%, and 0.6667 is under 0.67. Rejected; all 3 are needed.
  // 4. 4 seats, 2 against 2, majority: 50% is not more than half. Rejected; 3 are needed.
  // 5. 9 seats, 2 other, supermajority: 7/9 = 77.78%. 6/9 = 66.67% would fail, so 7 are needed. Approved, 0 spare.
  // 6. 7 seats, all agree, majority: 100%. 4 are needed, 3 spare.
  // 7. 3 seats, all silent: support 0, no answer.
  checks: [
    { params: { seats: 5, silent: 1, other: 1 }, mode: 'majority', metric: 60, states: ['ok', 'warn', 'warn', 'ok', 'warn'] },
    { params: { seats: 5, silent: 1, other: 1 }, mode: 'supermajority', metric: 60, states: ['ok', 'warn', 'warn', 'bad', 'bad'] },
    { params: { seats: 3, silent: 1, other: 0 }, mode: 'supermajority', metric: 66.67, states: ['ok', 'warn', 'ok', 'bad', 'bad'] },
    { params: { seats: 4, silent: 0, other: 2 }, mode: 'majority', metric: 50, states: ['ok', 'ok', 'warn', 'bad', 'bad'] },
    { params: { seats: 9, silent: 0, other: 2 }, mode: 'supermajority', metric: 77.78, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { seats: 7, silent: 0, other: 0 }, mode: 'majority', metric: 100, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { seats: 3, silent: 3, other: 0 }, mode: 'unanimous', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
