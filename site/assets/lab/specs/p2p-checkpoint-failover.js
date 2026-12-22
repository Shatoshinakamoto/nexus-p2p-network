/**
 * File: site/assets/lab/specs/p2p-checkpoint-failover.js
 * Purpose: Visual Lab spec for moving a running job to another node when its node is lost. It follows
 *          `jobMover` in P2P-AI-Gateways/Go/internal/gateway/job_failover.go and the loops of `callNonStream` and
 *          `callStream` in server.go. The job starts again from the beginning: the gateway saves no checkpoint.
 * Inputs:  slider values (nodes lost, moves allowed, other nodes) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           at most 5 loop turns for one run (CWE-400).
 * Source of every constant: `DefaultConfig` in P2P-AI-Gateways/Go/internal/gateway/config.go sets
 *          `JobFailoverMaxMoves` to 1, and the config check there allows 0 to 2. `errJobFailoverExhausted` in
 *          job_failover.go answers 503 with a wait of 1 second. `failErr` in server.go answers 502.
 * Left out: busy nodes, the short wait for a full node after a fault, and nodes reached over plain HTTP. Only nodes
 *          that connect to the gateway get the lost-job mark (`lostCodes`) that this rule needs.
 */

/**
 * Follows one job through the loop of `callNonStream` / `callStream`. Each node is tried once.
 * @param {number} lost How many nodes in a row are lost while they run the job.
 * @param {number} moves Moves allowed (`JobFailoverMaxMoves`).
 * @param {number} spare Other nodes that `eligible` accepts.
 * @param {string} mode 'before' (nothing sent yet), 'after' (text already sent) or 'off' (failover off).
 * @returns {{ran:number, moved:number, end:string}} end is 'done', 'restart', 'exhausted' or 'no-node'.
 */
function follow(lost, moves, spare, mode) {
  let moved = 0;
  for (let i = 0; i <= spare; i++) {
    const ran = i + 1;
    if (i >= lost) return { ran, moved, end: 'done' };
    // The caller has already read part of the answer, so another node may not start it again.
    if (mode === 'after') return { ran, moved, end: 'restart' };
    // jobMover.lose: no limit when failover is off, else stop once every allowed move is used.
    if (mode !== 'off' && moved >= moves) return { ran, moved, end: 'exhausted' };
    moved += 1;
  }
  return { ran: spare + 1, moved, end: 'no-node' };
}

/** What the caller gets for each ending: a short answer, a sentence, and whether it is good. */
const ENDINGS = {
  done: ['the full answer', 'The caller gets one complete answer from the last node. Nothing from a lost node is mixed in.'],
  // The stream has already begun with status 200, so the caller sees this code inside the stream, not a new status.
  restart: ['job_moved_restart_required', 'The stream ends with this error code. The caller has to send the request again, because another node could word the answer differently.'],
  exhausted: ['503 job_failover_exhausted', 'The caller is told to try again after 1 second. No part of an answer was sent.'],
  'no-node': ['502 upstream_error', 'No node is left to try, so the caller gets an error. No part of an answer was sent.'],
};

export default {
  id: 'p2p-checkpoint-failover',
  title: 'When the node running a job is lost',
  summary: 'A node can go offline in the middle of a job. With failover on, the gateway gives the job to another node, but only a limited number of times. The new node starts the job from the beginning. If part of the answer was already sent, the job is not moved.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_JOB_FAILOVER=on switches it on. GATEWAY_JOB_FAILOVER_MAX_MOVES sets the moves (0 to 2, default 1). GATEWAY_JOB_FAILOVER_STALL_SEC can also treat a silent node as lost.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/job_failover.go', symbols: ['jobMover', 'lose', 'eligible', 'lostCodes', 'errJobFailoverExhausted'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/server.go', symbols: ['callNonStream', 'callStream', 'jobMovedRestartCode', 'failErr'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['JobFailover', 'JobFailoverMaxMoves', 'JobFailoverStallSec'] },
  ],
  formula: 'on a loss: if text was sent, stop;  else if moves_used ≥ moves_allowed, stop;  else moves_used + 1 and try the next node',
  archetype: 'pipeline',
  nodes: ['First node', 'Gateway decision', 'Next node', 'Caller'],
  controls: [
    { id: 'lost', label: 'Nodes lost in a row', min: 0, max: 4, step: 1, value: 1 },
    { id: 'moves', label: 'Moves allowed', min: 0, max: 2, step: 1, value: 1 },
    { id: 'spare', label: 'Other nodes that qualify', min: 0, max: 4, step: 1, value: 3 },
  ],
  modes: [
    { id: 'before', label: 'No text sent yet' },
    { id: 'after', label: 'Text already sent' },
    { id: 'off', label: 'Failover switched off' },
  ],

  /**
   * @param {{lost:number, moves:number, spare:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'before', 'after' or 'off', see `follow`.
   */
  model(p, mode) {
    const r = follow(p.lost, p.moves, p.spare, mode);
    const off = mode === 'off';
    const good = r.end === 'done';
    const [answer, endText] = ENDINGS[r.end];
    const decision = {
      done: p.lost === 0
        ? 'The node did not go away, so the gateway had nothing to decide.'
        : (off
          ? 'With failover off, the gateway tries the next planned node. It sets no limit on moves and keeps no count for the job.'
          : `The gateway allows ${p.moves} and used ${r.moved}. A move is allowed only while no text has gone to the caller.`),
      restart: 'Part of the answer has already gone to the caller. The gateway does not move this job, whatever the limit on moves says.',
      exhausted: `The gateway allows ${p.moves} and all of them are used. The job may not move again.`,
      'no-node': `The gateway may still move the job, but there is no ${off ? 'planned node' : 'node that qualifies'} left to try. One request never tries the same node twice.`,
    }[r.end];

    return {
      metric: { label: 'Nodes that ran the job', value: r.ran, unit: r.ran === 1 ? 'node' : 'nodes', limit: 1 + p.spare },
      steps: [
        {
          title: p.lost === 0 ? 'The first node runs the job' : 'The first node is lost',
          text: p.lost === 0
            ? 'The node stays online and finishes the job.'
            : 'A node that is connected to the gateway counts as lost when it stops reporting in, or when the job runs past its time limit. An error from the model itself is not a loss.',
          node: 0,
          state: p.lost === 0 ? 'ok' : 'warn',
          kv: [['Nodes lost in a row', `${p.lost}`, p.lost === 0 ? 'good' : 'warn'], ['Text sent to the caller', mode === 'after' ? 'yes' : 'no']],
        },
        {
          title: 'The gateway decides',
          text: decision,
          node: 1,
          state: good ? 'ok' : 'bad',
          kv: [
            ['Moves allowed', off ? 'no limit' : `${p.moves}`],
            ['Moves used', `${r.moved}`],
            ['Failover', off ? 'off' : 'on'],
          ],
        },
        {
          title: r.ran > 1 ? 'Another node starts the job again' : 'No other node was used',
          text: r.ran > 1
            ? (off
              ? 'The next planned node runs the job from the beginning. No half-finished state (a checkpoint) is saved.'
              : 'The next node runs the job from the beginning. No half-finished state (a checkpoint) is saved. The node must be connected to this gateway, have the same trust level or a higher one, and hold exactly the same model file.')
            : 'The job ran on one node only.',
          node: 2,
          state: r.ran > 1 && !good ? 'warn' : 'ok',
          kv: [['Nodes that ran the job', `${r.ran}`], [off ? 'Other planned nodes' : 'Other nodes that qualify', `${p.spare}`]],
          meter: {
            title: 'Nodes for this job',
            total: 1 + p.spare,
            parts: [
              { value: good ? r.ran - 1 : r.ran, cls: 'over' },
              { value: good ? 1 : 0, cls: 'ok' },
              { value: 1 + p.spare - r.ran, cls: 'dim' },
            ],
            left: `Lost ${good ? r.ran - 1 : r.ran}`,
            right: `Not tried ${1 + p.spare - r.ran}`,
          },
        },
        {
          title: 'What the caller gets',
          text: endText,
          node: 3,
          state: good ? 'ok' : 'bad',
          kv: [['Answer', answer, good ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from jobMover.lose and the loop of callNonStream.
  // 1. 1 lost, 1 move, 3 others, nothing sent: node 1 is lost, 0 < 1 so the job moves, node 2 finishes. 2 nodes.
  // 2. 2 lost, 1 move, 3 others: node 1 lost (move 1), node 2 lost, 1 >= 1 so it stops with 503. 2 nodes.
  // 3. 2 lost, 2 moves, 1 other: node 1 lost (move 1), node 2 lost (move 2), no node is left: 502. 2 nodes.
  // 4. 1 lost after text was sent: it stops at once with the restart code. 1 node.
  // 5. 3 lost, failover off, 3 others: no limit, nodes 1 to 3 are lost and node 4 finishes. 4 nodes.
  // 6. No loss: the first node finishes. 1 node.
  checks: [
    { params: { lost: 1, moves: 1, spare: 3 }, mode: 'before', metric: 2, states: ['warn', 'ok', 'ok', 'ok'] },
    { params: { lost: 2, moves: 1, spare: 3 }, mode: 'before', metric: 2, states: ['warn', 'bad', 'warn', 'bad'] },
    { params: { lost: 2, moves: 2, spare: 1 }, mode: 'before', metric: 2, states: ['warn', 'bad', 'warn', 'bad'] },
    { params: { lost: 1, moves: 1, spare: 3 }, mode: 'after', metric: 1, states: ['warn', 'bad', 'ok', 'bad'] },
    { params: { lost: 3, moves: 1, spare: 3 }, mode: 'off', metric: 4, states: ['warn', 'ok', 'ok', 'ok'] },
    { params: { lost: 0, moves: 1, spare: 3 }, mode: 'before', metric: 1, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
