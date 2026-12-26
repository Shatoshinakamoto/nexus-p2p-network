/**
 * File: site/assets/lab/specs/syncfabric-boards-and-foreman.js
 * Purpose: Visual Lab spec for a task board that two gateways share. It follows `LWW.Set` and `MergeChecked` in
 *          P2P-AI-Gateways/Go/internal/syncfabric and `foremanBoardTask` in .../gateway/foreman_boards.go: every
 *          claim of a task carries a time stamp, the later stamp wins, and a stamp too far in the future waits.
 * Inputs:  slider values (gap between the claims, time to the first exchange, clock error) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 20 loop turns for one run (CWE-400).
 * Source of every constant: `boardClockDrift` 60,000 ms is in fabric_boards.go, `BoardsEvery` 15 s in
 *          federation/boards.go. The gap between the claims is an example.
 * What the lab assumes: gateway A is the hub (the gateway that others join) and has the right clock; gateway B is a
 *          member. The task is on both boards and nobody ever claimed it. B calls the hub every 15 seconds exactly and one call
 *          carries the changes both ways without delay; in the code it is "after a heartbeat, at most every 15
 *          seconds". If both stamps are equal, the writer id decides; the lab gives B the higher id. The reports
 *          that both agents send later also change the entry; the lab ends before them.
 */

/** gateway/fabric_boards.go: boardClockDrift = 60_000 ms, how far a foreign stamp may be ahead of the own clock */
const DRIFT_S = 60;
/** federation/boards.go: BoardsEvery = 15 * time.Second */
const EVERY_S = 15;
/** Length of the time line in the last step. The longest possible race here ends at second 104. */
const SCALE_S = 120;

/**
 * Plays both claims and the exchanges. Times are seconds after the claim of gateway A, whose stamp is 0.
 * @param {number} gap When B claims.
 * @param {number} first When the first exchange happens.
 * @param {number} err Seconds by which B's clock is ahead (or behind, when negative).
 * @param {boolean} grant True: B claims with a foreman grant, which looks at the holder first. False: an
 *                        administrator claims, which only compares the stamps.
 * @returns {{seen:boolean, refused:boolean, waits:number, end:number, winner:string}} seen: B's board already
 *          showed A's claim; waits: exchanges in which a stamp was skipped; end: when both boards agreed.
 */
function race(gap, first, err, grant) {
  const stampB = gap + err; // Clock.Now of gateway B at the moment of its claim
  const bIsLater = stampB >= 0; // Timestamp.After; on a tie the writer id decides, and B has the higher one
  // Exchanges before B's claim: MergeChecked lets A's stamp in if it is at most 60 s ahead of B's clock.
  let seen = false;
  let t = first;
  for (; t <= gap; t += EVERY_S) if (t + err + DRIFT_S >= 0) seen = true;
  if (seen && (grant || !bIsLater)) return { seen, refused: true, waits: 0, end: gap, winner: 'A' };
  // Both hold the task until an exchange carries the later claim to the other side.
  // validStamp: a stamp may be at most 60 s ahead of the clock of the gateway that receives it.
  const passes = (at) => (bIsLater
    ? stampB <= at + DRIFT_S // the hub merges B's claim
    : at + err + DRIFT_S >= 0); // B merges A's claim from the answer
  let waits = 0;
  // SECURITY: the loop also ends at the end of the time line, whatever the inputs are (CWE-835).
  for (; !passes(t) && t < SCALE_S; t += EVERY_S) waits += 1;
  return { seen, refused: false, waits, end: t, winner: bIsLater ? 'B' : 'A' };
}

export default {
  id: 'syncfabric-boards-and-foreman',
  title: 'Two gateways claim the same task on a shared board',
  summary: 'Two gateways can share a task board. Each keeps its own copy, and the copies are compared about every 15 seconds. If both gateways claim the same task before that, both work on it for a while. Then the claim with the later time stamp wins on both boards.',
  status: 'opt-in',
  statusNote: 'Off by default. Both gateways set GATEWAY_FABRIC_BOARDS=shared, the hub must trust the member, and an administrator marks each board as shared. Claims by an agent also need GATEWAY_FOREMAN=on.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/syncfabric/crdt.go', symbols: ['LWW', 'Set', 'Merge'] },
    { path: 'P2P-AI-Gateways/Go/internal/syncfabric/hlc.go', symbols: ['Timestamp', 'Compare', 'After', 'Now'] },
    { path: 'P2P-AI-Gateways/Go/internal/syncfabric/board_checked.go', symbols: ['MergeChecked', 'validStamp'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fabric_boards.go', symbols: ['boardClockDrift', 'edit', 'Claim'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/foreman_boards.go', symbols: ['foremanBoardTask', 'foremanBoardClaim', 'staleBoardClaim', 'task_claimed'] },
    { path: 'P2P-AI-Gateways/Go/internal/federation/boards.go', symbols: ['BoardsEvery'] },
  ],
  formula: 'claim B wins if stamp B > stamp A (then writer id);  a stamp is taken over only if stamp ≤ own clock + 60 s;  both hold the task from claim B until the first exchange that carries the winner across',
  archetype: 'pipeline',
  nodes: ['Gateway A (hub)', 'Gateway B', 'Exchange', 'One holder'],
  controls: [
    { id: 'gap', label: 'B claims after A by', min: 0, max: 30, step: 1, value: 5, unit: 'seconds' },
    { id: 'first', label: 'First exchange after', min: 1, max: EVERY_S, step: 1, value: EVERY_S, unit: 'seconds' },
    { id: 'err', label: 'Clock of B is ahead by', min: -120, max: 120, step: 5, value: 0, unit: 'seconds' },
  ],
  modes: [
    { id: 'grant', label: 'An agent claims for B' },
    { id: 'person', label: 'A person claims for B' },
  ],

  /**
   * @param {{gap:number, first:number, err:number}} p Clean slider values (whole seconds).
   * @param {string} mode 'grant' (POST /v1/foreman/grants with a board task) or 'person' (the claim command of an
   *                      administrator).
   */
  model(p, mode) {
    const grant = mode === 'grant';
    const r = race(p.gap, p.first, p.err, grant);
    const both = r.end - p.gap;
    const stampB = p.gap + p.err;
    const clock = p.err === 0 ? 'right' : `${Math.abs(p.err)} s ${p.err > 0 ? 'fast' : 'slow'}`;
    const loser = r.winner === 'B' ? 'A' : 'B';

    return {
      metric: { label: 'Both hold the task for', value: both, unit: 'seconds' },
      steps: [
        {
          title: 'Gateway A claims the task',
          text: 'A task board is a shared list of jobs. Gateway A writes itself in as the holder on its own copy. The entry carries a stamp: the time on the clock of A. The lab counts seconds from here.',
          node: 0,
          state: 'ok',
          kv: [['Stamp of claim A', '0 s'], ['Next exchange', `at ${p.first} s`]],
        },
        {
          title: r.refused ? 'Gateway B is refused' : (r.seen ? 'Gateway B claims over A' : 'Gateway B claims it too'),
          text: r.refused
            ? (grant
              ? 'The copy of B already shows A as the holder. A foreman grant is a permission for an agent to work on one task. It is not given for a task that someone else holds (error 409, task_claimed).'
              : 'The copy of B already shows claim A, and the stamp of the new claim is older. An older stamp never replaces a newer one, so the command fails.')
            : (r.seen
              ? 'The copy of B already shows A as the holder. The command of an administrator does not ask who holds the task. It only needs a later stamp, so it replaces the holder.'
              : 'The copy of B does not show claim A yet, so the task looks free. B writes itself in on its own copy.'),
          node: 1,
          state: r.refused ? 'ok' : 'warn',
          kv: [['Claims at', `${p.gap} s`], ['Clock of B', clock, p.err === 0 ? 'good' : 'warn'], ['Stamp of claim B', r.refused ? 'none' : `${stampB} s`]],
        },
        {
          title: r.refused ? 'Nothing to settle' : (r.waits > 0 ? 'A stamp from the future has to wait' : 'The boards are compared'),
          text: r.refused
            ? 'Only one claim exists. The exchange carries no conflict.'
            : (r.waits > 0
              ? `A gateway skips a stamp that is more than ${DRIFT_S} seconds ahead of its own clock. This stops a wrong clock from winning for ever. Here it delays the end of the race by ${r.waits} ${r.waits === 1 ? 'exchange' : 'exchanges'}.`
              : 'Member B sends its signed copy to the hub and gets the signed copy of the hub back. Each side keeps the entry with the later stamp.'),
          node: 2,
          state: r.waits > 0 ? 'bad' : 'ok',
          kv: [
            ['Exchange every', `${EVERY_S} s`],
            ['Exchanges that skipped it', `${r.waits}`, r.waits > 0 ? 'bad' : 'good'],
            ['Settled at', r.refused ? 'no race' : `${r.end} s`],
          ],
        },
        {
          title: `Both boards name gateway ${r.winner}`,
          text: r.refused
            ? 'A holds the task and nobody else started it.'
            : `The later stamp wins on both boards. The code does not stop the work that ${loser} already started; its owner sees on the board that ${r.winner} holds the task. The lab ends here. A report that an agent sends later changes the entry again.`,
          node: 3,
          state: both > 0 ? 'warn' : 'ok',
          kv: [['Holder', `gateway ${r.winner}`, 'hot'], ['Double work possible for', `${both} s`, both > 0 ? 'warn' : 'good']],
          meter: {
            title: 'Seconds after claim A',
            total: SCALE_S,
            parts: [
              { value: p.gap, cls: 'ok' },
              { value: both, cls: 'warn' },
              { value: SCALE_S - p.gap - both, cls: 'ok' },
            ],
            marks: [{ value: p.gap }],
            left: `Two holders for ${both} s`,
            right: `${SCALE_S} s shown`,
          },
        },
      ],
    };
  },

  // Worked by hand from Set, After, validStamp and foremanBoardTask. Exchanges at 15, 30, 45 ... unless said.
  // 1. B claims at 5 with a right clock, stamp 5. At 15 the hub takes it. 15 - 5 = 10.
  // 2. An agent for B at 20: the exchange at 15 already showed claim A. Refused, no race. 0.
  // 3. A person for B at 20, stamp 20: later than 0, so B replaces A on its copy. The hub follows at 30. 10.
  // 4. Clock of B 90 s fast, claim at 5, stamp 95: the hub takes it when 95 <= t + 60, so from 35 on. Skipped at 15
  //    and 30, taken at 45. 45 - 5 = 40.
  // 5. Clock of B 100 s slow, claim at 5, stamp -95: claim A is the later one. B takes stamp 0 when
  //    0 <= t - 100 + 60, so from 40 on. Skipped at 15 and 30, taken at 45. 40.
  // 6. A person for B at 20, clock 30 s slow, stamp -10: B saw stamp 0 at 15 (0 <= 15 - 30 + 60). Older, refused. 0.
  checks: [
    { params: { gap: 5, first: 15, err: 0 }, mode: 'grant', metric: 10, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { gap: 20, first: 15, err: 0 }, mode: 'grant', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 20, first: 15, err: 0 }, mode: 'person', metric: 10, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { gap: 5, first: 15, err: 90 }, mode: 'grant', metric: 40, states: ['ok', 'warn', 'bad', 'warn'] },
    { params: { gap: 5, first: 15, err: -100 }, mode: 'grant', metric: 40, states: ['ok', 'warn', 'bad', 'warn'] },
    { params: { gap: 20, first: 15, err: -30 }, mode: 'person', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
