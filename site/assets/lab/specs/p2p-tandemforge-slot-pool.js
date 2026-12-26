/**
 * File: site/assets/lab/specs/p2p-tandemforge-slot-pool.js
 * Purpose: Visual Lab spec for a shared machine where a person goes before background jobs. It follows the
 *          queue of the Go gateway: `grantLocked` in coord_queues.go gives out slots, and `takeoverLocked` in
 *          coord_priority.go sends background jobs back to the queue when a person needs the machine.
 * Inputs:  slider values (slots of the machine, slots the person asks for, background jobs) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: P2P-AI-Gateways/Go/internal/gateway/coord_queues.go. A resource has 1 to
 *          `coordMaxCapacity` = 64 slots and 1 by default; a ticket asks for 1 slot by default; a grant lasts
 *          `coordDefaultLease` = 3600 seconds unless it is renewed. `coordClassRank` in coord_priority.go puts
 *          human before agent before automation, and `coordMaxSkips` = 3 bounds how often a smaller job may pass.
 *          A resource has take-over off unless the admin sets "takeover". The slot sliders start at the code's
 *          default of 1 and stop at 16 so the picture stays readable. Six background jobs is an example. Every
 *          background job here takes one slot, and they belong to several keys (one key may hold at most
 *          `coordMaxPerKey` = 16 open tickets).
 * What a slot is: a turn in a list the gateway keeps. A take-over sets the ticket back to waiting and revokes the
 *          agent grants tied to it. The gateway does not end any other program that was using the machine.
 */

/** coord_queues.go `coordDefaultLease`: seconds a granted slot is kept without a renewal. */
const DEFAULT_LEASE_S = 3600;
/** coord_queues.go `coordMaxSkips`: how often in a row a job that fits may pass a first in line that does not. */
const MAX_SKIPS = 3;

/** @param {number} n A whole number. @param {string} one Singular word. @returns {string} "1 slot", "2 slots". */
const count = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

/**
 * What happens to the person's ticket. Follows coordJoin, grantLocked and takeoverLocked.
 * @param {number} cap Slots of the machine.
 * @param {number} need Slots the person asks for.
 * @param {number} running Background jobs that hold one slot each.
 * @param {number} others Slots held by another person.
 * @param {boolean} takeover True when the resource allows take-over.
 * @returns {{outcome:string, free:number, back:number}} outcome is 'refused', 'fits', 'takeover' or 'waits';
 *          back is the number of background jobs sent back to the queue.
 */
function join(cap, need, running, others, takeover) {
  const free = cap - running - others;
  if (need > cap) return { outcome: 'refused', free, back: 0 }; // coordJoin: units exceed the capacity
  if (need <= free) return { outcome: 'fits', free, back: 0 }; // grantLocked: units <= free
  const short = need - free; // takeoverLocked: need = units - free
  // takeoverLocked: if the lower-class holders cannot free enough, nothing is taken at all.
  if (!takeover || running < short) return { outcome: 'waits', free, back: 0 };
  return { outcome: 'takeover', free, back: short };
}

export default {
  id: 'p2p-tandemforge-slot-pool',
  title: 'A person goes before background jobs',
  summary: 'People and background jobs can share one machine through a queue. The machine has a number of slots. A person waits ahead of all background jobs. If the admin allows take-over, background jobs that already hold a slot also lose it to the person.',
  status: 'opt-in',
  statusNote: 'Off until GATEWAY_COORD_QUEUES=on. An admin then adds the machine, lists the keys of people in human_keys and sets takeover to true. Take-over is off by default. A machine has 1 to 64 slots, 1 by default.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/coord_priority.go', symbols: ['takeoverLocked', 'coordClassRank', 'coordHumanKeys', 'Preempted'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/coord_queues.go', symbols: ['grantLocked', 'ordered', 'coordMaxCapacity', 'coordDefaultLease', 'coordMaxSkips', 'Takeover'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go', symbols: ['CoordQueues'] },
  ],
  formula: 'free = slots − slots in use;  short = asked − free;  take-over only if background slots ≥ short, then short of them go back to the queue',
  archetype: 'tiers',
  nodes: ['Shared machine', 'Person joins', 'Take-over', 'After'],
  controls: [
    { id: 'cap', label: 'Slots of the machine', min: 1, max: 16, step: 1, value: 1, unit: 'slots' },
    { id: 'need', label: 'Slots the person needs', min: 1, max: 16, step: 1, value: 1, unit: 'slots' },
    { id: 'jobs', label: 'Background jobs', min: 0, max: 24, step: 1, value: 6, unit: 'jobs' },
  ],
  modes: [
    { id: 'no-takeover', label: 'Take-over off' },
    { id: 'takeover', label: 'Take-over on' },
    { id: 'second-person', label: 'On, one slot is a person\'s' },
  ],

  /**
   * @param {{cap:number, need:number, jobs:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'no-takeover', 'takeover' or 'second-person' (take-over on, another person has a slot).
   */
  model(p, mode) {
    const others = mode === 'second-person' ? 1 : 0;
    const running = Math.min(p.jobs, p.cap - others); // grantLocked gives out slots while some are free
    const queued = p.jobs - running;
    const r = join(p.cap, p.need, running, others, mode !== 'no-takeover');
    const after = running - r.back;
    const started = r.outcome === 'fits' || r.outcome === 'takeover';
    const short = Math.max(0, p.need - r.free);
    const usedAfter = others + after + (started ? p.need : 0);

    const checkText = {
      refused: 'The request was refused, so there is nothing to take over.',
      fits: `The person needs ${count(p.need, 'slot')} and ${r.free} ${r.free === 1 ? 'is' : 'are'} free. No job has to give way.`,
      takeover: `The person is ${count(short, 'slot')} short. ${count(r.back, 'background job')} lose${r.back === 1 ? 's' : ''} a slot and wait${r.back === 1 ? 's' : ''} again, ahead of other jobs of the same kind. Simple automation gives way before agents, the newest first.`,
      waits: mode === 'no-takeover'
        ? `The person is ${count(short, 'slot')} short and take-over is off. Running jobs keep their slots. The person is first in line, but a small job that fits may pass at most ${MAX_SKIPS} times in a row.`
        : `The person is ${count(short, 'slot')} short, but background jobs hold ${running === 0 ? 'none' : `only ${running}`}. Another person holds a slot and keeps it. Not enough can be freed, so nothing is taken.`,
    }[r.outcome];

    return {
      metric: { label: 'Background jobs with a slot', value: after, unit: 'jobs', limit: p.cap },
      steps: [
        {
          title: 'Background jobs use the machine',
          text: others === 0
            ? `The machine has ${count(p.cap, 'slot')}. ${count(running, 'background job')} ${running === 1 ? 'has' : 'have'} one and ${queued} wait${queued === 1 ? 's' : ''}. Each job takes one slot. A slot is a turn in a list that the gateway keeps.`
            : `The machine has ${count(p.cap, 'slot')} and another person holds 1. ${count(running, 'background job')} ${running === 1 ? 'has' : 'have'} one and ${queued} wait${queued === 1 ? 's' : ''}. A slot is a turn in a list that the gateway keeps.`,
          node: 0,
          state: 'ok',
          kv: [['Jobs with a slot', `${running}`], ['Jobs waiting', `${queued}`], ['Free slots', `${r.free}`], ['A slot is kept for', `${DEFAULT_LEASE_S} s unless renewed`]],
        },
        {
          title: r.outcome === 'refused' ? 'The request is too big' : 'A person joins the queue',
          text: r.outcome === 'refused'
            ? `The person asks for ${count(p.need, 'slot')}, but the machine has only ${p.cap}. The gateway refuses the request at once.`
            : `The person asks for ${count(p.need, 'slot')}. Only keys that the admin listed may join as a person. A person goes before agents, and agents go before automation.`,
          node: 1,
          state: r.outcome === 'refused' ? 'bad' : 'ok',
          kv: [['Asked for', `${count(p.need, 'slot')}`], ['Most possible', `${count(p.cap, 'slot')}`]],
        },
        {
          title: r.outcome === 'takeover' ? 'Background jobs give way' : (r.outcome === 'waits' ? 'The person has to wait' : 'No take-over'),
          text: checkText,
          node: 2,
          state: r.outcome === 'fits' ? 'ok' : (r.outcome === 'refused' ? 'bad' : 'warn'),
          kv: [
            ['Slots short', `${short}`, short === 0 ? 'good' : 'warn'],
            ['Background slots', `${running}`],
            ['Jobs sent back', `${r.back}`, r.back === 0 ? 'good' : 'warn'],
          ],
        },
        {
          title: started ? 'The person starts now' : 'The person has not started',
          text: started
            ? `The person holds ${count(p.need, 'slot')}. ${count(after, 'background job')} still ${after === 1 ? 'has' : 'have'} one.${r.back > 0 ? ' The gateway ends an agent grant that used a lost slot. Any other program has to stop by itself when it loses its turn.' : ''}`
            : `${count(after, 'background job')} still ${after === 1 ? 'has' : 'have'} a slot. ${r.outcome === 'refused' ? 'The person can ask again with fewer slots.' : `A slot comes free when its holder gives it back or stops renewing it for ${DEFAULT_LEASE_S} seconds.`}`,
          node: 3,
          state: started ? 'ok' : 'bad',
          kv: [['Person', started ? 'has the slots' : (r.outcome === 'refused' ? 'refused' : 'waiting'), started ? 'good' : 'bad'], ['Background jobs', `${after} with a slot, ${p.jobs - after} waiting`]],
          meter: {
            title: 'Slots of the machine',
            total: p.cap,
            parts: [
              { value: others, cls: 'violet' },
              { value: started ? p.need : 0, cls: 'accent' },
              { value: after, cls: 'used' },
              { value: p.cap - usedAfter, cls: 'dim' },
            ],
            left: `In use ${usedAfter}`,
            right: `Free ${p.cap - usedAfter}`,
          },
        },
      ],
    };
  },

  // Worked by hand from grantLocked and takeoverLocked.
  // 1. 4 slots, 6 jobs, person asks 2, take-over off: 4 jobs have a slot, 0 free, short 2. Nothing is taken: 4 stay,
  //    the person waits.
  // 2. The same with take-over on: 4 background slots >= 2 short, so 2 jobs go back. 4 - 2 = 2 stay, person starts.
  // 3. Another person holds 1 of 4: 3 jobs have a slot, 0 free. The person asks 4 and is 4 short, but only 3 can be
  //    taken: nothing is taken, 3 stay, the person waits.
  // 4. 8 slots, 3 jobs, person asks 5: 8 - 3 = 5 free, so it fits. 3 stay.
  // 5. 4 slots, person asks 5: more than the machine has. Refused, 4 of 6 jobs keep their slots.
  // 6. The code's defaults, 1 slot and 1 asked, take-over on: 1 job has the slot, 0 free, short 1. It goes back: 0 stay.
  checks: [
    { params: { cap: 4, need: 2, jobs: 6 }, mode: 'no-takeover', metric: 4, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { cap: 4, need: 2, jobs: 6 }, mode: 'takeover', metric: 2, states: ['ok', 'ok', 'warn', 'ok'] },
    { params: { cap: 4, need: 4, jobs: 6 }, mode: 'second-person', metric: 3, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { cap: 8, need: 5, jobs: 3 }, mode: 'takeover', metric: 3, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { cap: 4, need: 5, jobs: 6 }, mode: 'takeover', metric: 4, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { cap: 1, need: 1, jobs: 6 }, mode: 'takeover', metric: 0, states: ['ok', 'ok', 'warn', 'ok'] },
  ],
};
