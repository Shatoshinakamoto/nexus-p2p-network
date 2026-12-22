/**
 * File: site/assets/lab/specs/p2p-bandwidth-fair-share.js
 * Purpose: Visual Lab spec for the way one node divides its job slots between the gateways it serves. It follows
 *          `Scheduler` in P2P-AI-Nodes/Go/internal/node/scheduler.go: `share` works out a weighted share rounded
 *          up, `canStart` decides whether a gateway may take a slot, and `Submit` runs, queues or refuses a job.
 *          The code shares job slots, not network bandwidth, so this lab shows slots.
 * Inputs:  slider values (job slots and two weights) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: `Defaults` in P2P-AI-Nodes/Go/internal/node/config.go sets MaxConcurrentJobs 2,
 *          UpstreamMode main-first, QueueDepth 2, QueueWaitS 20, MainIdleS 30, ReserveForMain 1 and MainWeight 1.
 *          `validateUpstreams` in upstreams.go gives a second gateway weight 1 when none is set. Weights go from
 *          1 to 100 (`MaxUpstreamWeight` in scheduler.go).
 */

const QUEUE_DEPTH = 2; // config.go Defaults: QueueDepth 2, jobs one gateway may have waiting
const QUEUE_WAIT_S = 20; // config.go Defaults: QueueWaitS 20
const MAIN_IDLE_S = 30; // config.go Defaults: MainIdleS 30
const RESERVE_FOR_MAIN = 1; // config.go Defaults: ReserveForMain 1

/** Jobs the second gateway sends at once in the last step. An example of this lab, not a value from the code. */
const OFFERED = 4;

/** Scheduler.share: (slots * weight + total - 1) / total in whole numbers, which is the share rounded up. */
const share = (slots, weight, total) => Math.floor((slots * weight + total - 1) / total);

/** "1 slot", "2 slots". */
const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'p2p-bandwidth-fair-share',
  title: 'Sharing one node\'s job slots between gateways',
  summary: 'A node is a computer that runs AI jobs. It can serve more than one gateway, but it only has so many job slots. Each gateway gets a share of the slots by its weight. A gateway may go over its share only while no other gateway has jobs waiting.',
  status: 'opt-in',
  statusNote: 'Sharing by weight is off by default. Set "upstream_mode": "parallel" in the Go node\'s config and list the second gateway under "upstreams". The default is "main-first".',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/node/scheduler.go', symbols: ['Scheduler', 'share', 'canStart', 'othersWaiting', 'mainIdle', 'Submit', 'UpstreamParallel', 'MaxUpstreamWeight'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/config.go', symbols: ['MaxConcurrentJobs', 'UpstreamMode', 'QueueDepth', 'QueueWaitS', 'MainIdleS', 'ReserveForMain', 'MainWeight'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/upstreams.go', symbols: ['upstreamNames', 'validateUpstreams', 'Weight'] },
  ],
  formula: 'share = slots × weight ÷ all weights, rounded up;  start a job if a slot is free and (running < share or nobody else waits);  main-first: second gateway ≤ slots − reserve',
  archetype: 'tiers',
  nodes: ['Main gateway', 'Second gateway', 'Share rule', 'Job slots'],
  controls: [
    { id: 'slots', label: 'Job slots on the node', min: 1, max: 32, step: 1, value: 2, unit: 'slots' },
    { id: 'second', label: 'Second gateway weight', min: 1, max: 100, step: 1, value: 1 },
    { id: 'main', label: 'Main gateway weight', min: 1, max: 100, step: 1, value: 1 },
  ],
  modes: [
    { id: 'both-busy', label: 'By weight, both busy' },
    { id: 'main-quiet', label: 'By weight, main is quiet' },
    { id: 'main-first', label: 'Main first (the default)' },
  ],

  /**
   * @param {{slots:number, second:number, main:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'both-busy' and 'main-quiet' follow the parallel mode, 'main-first' the default mode.
   */
  model(p, mode) {
    const total = p.main + p.second;
    const mainShare = share(p.slots, p.main, total);
    const secondShare = share(p.slots, p.second, total);
    const extra = mainShare + secondShare - p.slots; // rounding up can promise one slot too many
    // NewScheduler: the reserve is never more than slots - 1, so a node with one slot keeps none back.
    const reserve = Math.max(0, Math.min(RESERVE_FOR_MAIN, p.slots - 1));

    // canStart, seen from the second gateway: the most jobs it can have running.
    let hold = secondShare; // parallel, others waiting: only while running < share
    if (mode === 'main-quiet') hold = p.slots; // parallel, nobody else waiting: any free slot
    if (mode === 'main-first') hold = p.slots - reserve; // standby: total < slots - reserve

    // Submit: run while a slot may be taken, then queue up to QUEUE_DEPTH, then refuse. When both are busy the main
    // gateway runs its full share, so the second one can only start in the slots that are left (canStart also
    // needs total < MaxConcurrent). In the other two cases the lab assumes that the main gateway runs nothing.
    const mainRuns = mode === 'both-busy' ? mainShare : 0;
    const run = Math.min(OFFERED, hold, p.slots - mainRuns);
    const wait = Math.min(QUEUE_DEPTH, OFFERED - run);
    const refused = OFFERED - run - wait;

    const byWeight = mode !== 'main-first';
    const askText = {
      'both-busy': `It may hold ${count(secondShare, 'slot')}, its fair share. After that its next job waits, because the main gateway has jobs waiting too.`,
      'main-quiet': `Its fair share is ${count(secondShare, 'slot')}. The main gateway has nothing waiting, so the second one may use every free slot, even past its share.`,
      'main-first': `The main gateway sent nothing for ${MAIN_IDLE_S} seconds, so the second one may work, on ${count(hold, 'slot')} at most. When the main gateway sends a job again, no more of the second one's jobs start for now.`,
    }[mode];

    return {
      metric: { label: 'Second gateway may hold', value: hold, unit: 'slots', limit: p.slots },
      steps: [
        {
          title: 'Two gateways send jobs to one node',
          text: `The node runs at most ${count(p.slots, 'job')} at a time, no matter how many gateways it serves. More gateways never add slots.`,
          node: 0,
          state: 'ok',
          kv: byWeight
            ? [['Job slots', `${p.slots}`], ['Main gateway weight', `${p.main}`], ['Second gateway weight', `${p.second}`]]
            : [['Job slots', `${p.slots}`], ['Weights', 'not used in this case']],
        },
        byWeight
          ? {
            title: 'Each gateway gets a share by weight',
            text: extra > 0
              ? `Shares are rounded up, so here they add up to ${mainShare + secondShare}. That is more than the ${count(p.slots, 'slot')}. The gateways take turns when a slot becomes free.`
              : 'A share is the slots times the gateway\'s weight, divided by all weights and rounded up. Here the shares fit the slots exactly.',
            node: 2,
            state: extra > 0 ? 'warn' : 'ok',
            kv: [['Main gateway share', count(mainShare, 'slot')], ['Second gateway share', count(secondShare, 'slot')], ['Slots', `${p.slots}`]],
          }
          : {
            title: 'The main gateway comes first',
            text: reserve > 0
              ? `Weights are not used. The second gateway is a stand-by. It must always leave ${count(reserve, 'slot')} free for the main gateway.`
              : 'Weights are not used. The second gateway is a stand-by. A node with a single slot keeps none back for the main gateway.',
            node: 2,
            state: 'ok',
            kv: [['Kept free for main', count(reserve, 'slot')], ['Main must be quiet for', `${MAIN_IDLE_S} s`]],
          },
        {
          title: 'How much may the second gateway use?',
          text: askText,
          node: 1,
          state: hold === p.slots ? 'ok' : 'warn',
          kv: [['Second gateway may hold', `${hold} of ${p.slots}`, hold === p.slots ? 'good' : 'warn']],
          meter: {
            title: 'Job slots',
            total: p.slots,
            parts: [
              { value: hold, cls: 'accent' },
              { value: p.slots - hold, cls: 'dim' },
            ],
            left: `Second gateway ${hold}`,
            right: mode === 'main-first' ? `Kept free ${p.slots - hold}` : `Main gateway ${p.slots - hold}`,
          },
        },
        {
          title: `The second gateway sends ${OFFERED} jobs at once`,
          text: `The main gateway runs ${mainRuns > 0 ? count(mainRuns, 'job') : 'no job'} here. A running job is never stopped to make room. Jobs that may not start wait, ${QUEUE_DEPTH} at most and up to ${QUEUE_WAIT_S} seconds each. Any further job is refused at once, so it can go to another node.`,
          node: 3,
          state: refused > 0 ? 'bad' : (wait > 0 ? 'warn' : 'ok'),
          kv: [['Start now', `${run}`, 'good'], ['Wait', `${wait}`, wait > 0 ? 'warn' : 'good'], ['Refused', `${refused}`, refused > 0 ? 'bad' : 'good']],
          meter: {
            title: 'Jobs offered',
            total: OFFERED,
            parts: [
              { value: run, cls: 'ok' },
              { value: wait, cls: 'warn' },
              { value: refused, cls: 'over' },
            ],
            left: `Start ${run}, wait ${wait}`,
            right: `Refused ${refused}`,
          },
        },
      ],
    };
  },

  // Worked by hand from share, canStart and Submit. In the last step 4 jobs arrive and 2 may wait. When both are
  // busy, the main gateway already runs its full share.
  // 1. The defaults: 2 slots, weights 1 and 1. Share = ceil(2 x 1 / 2) = 1 each, which fits. 1 runs, 2 wait,
  //    1 is refused.
  // 2. 5 slots, second 2, main 3: second = ceil(5 x 2 / 5) = 2, main = 3, together 5. 2 run, 2 wait.
  // 3. 5 slots, weights 1 and 1: ceil(5 / 2) = 3 each, together 6, one more than 5. The main gateway runs 3, so
  //    only 2 slots are free now: 2 run, 2 wait.
  // 4. As 2, but the main gateway is quiet: the second one may use all 5 slots. 4 run.
  // 5. Main first with 2 slots: 1 is kept free, so 2 - 1 = 1. 1 runs, 2 wait, 1 is refused.
  // 6. Main first with 1 slot: the reserve becomes min(1, 1 - 1) = 0, so the single slot may be used.
  // 7. 2 slots, second 1, main 100: second = ceil(2 x 1 / 101) = 1, main = ceil(2 x 100 / 101) = 2, together 3.
  //    The main gateway runs 2, so no slot is free now: 0 run, 2 wait, 2 are refused.
  checks: [
    { params: { slots: 2, second: 1, main: 1 }, mode: 'both-busy', metric: 1, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { slots: 5, second: 2, main: 3 }, mode: 'both-busy', metric: 2, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { slots: 5, second: 1, main: 1 }, mode: 'both-busy', metric: 3, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { slots: 5, second: 2, main: 3 }, mode: 'main-quiet', metric: 5, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { slots: 2, second: 1, main: 1 }, mode: 'main-first', metric: 1, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { slots: 1, second: 1, main: 1 }, mode: 'main-first', metric: 1, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { slots: 2, second: 1, main: 100 }, mode: 'both-busy', metric: 1, states: ['ok', 'warn', 'warn', 'bad'] },
  ],
};
