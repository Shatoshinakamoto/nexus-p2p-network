/**
 * File: site/assets/lab/specs/p2p-docker-zero-egress.js
 * Purpose: Visual Lab spec for the container that runs test code. It follows the Go sandbox runner: the start
 *          check for network cards (`CheckNoNetwork`), the limit on commands in one job (`parseJob`) and the
 *          limit on kept output (`capWriter`), and the gateway check of the runner's record (`parseSandboxCaps`).
 * Inputs:  slider values (output of each command, commands in the job, extra network cards) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: `DefaultLimits` in P2P-AI-Nodes/Go/internal/sandbox/spec.go sets `MaxSteps` = 16 and
 *          `MaxOutputBytes` = 128 << 10 (128 KiB) for each output stream of each step (the operator can change it
 *          with P2P_SANDBOX_MAX_OUTPUT_BYTES). The gateway has the same limit of 16 steps (`runMaxSteps` in
 *          runs.go) and checks it before the runner does. The container settings
 *          shown as text (network_mode none, 256 processes, 1 GB of memory, read-only files) are in
 *          deploy/volunteer/compose.yml. The code has no default for how much a command writes or for how many
 *          commands a job has: those two slider defaults are examples.
 */

/** spec.go `DefaultLimits`: most steps (commands) in one job. */
const MAX_STEPS = 16;
/** spec.go `DefaultLimits`: 128 << 10 bytes kept from each output stream of a step, in KiB. */
const MAX_OUTPUT_KIB = 128;

/** @param {number} n A whole number. @param {string} one Singular word. @returns {string} "1 command", "2 commands". */
const count = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

export default {
  id: 'p2p-docker-zero-egress',
  title: 'A test container with no way out',
  summary: 'Code from a project runs in a closed container. The container has no network card, so the code cannot send anything out. The runner checks this when it starts and refuses to work if it finds one. It also limits the number of commands and the output it keeps.',
  status: 'opt-in',
  statusNote: 'GATEWAY_EXEC is off by default. The gateway sends code only when it is admin or all. The volunteer setup, marked experimental, starts this container (setup.sh, --linux base). P2P_SANDBOX_ALLOW_NETWORK=1 is for development only.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/internal/sandbox/sys_linux.go', symbols: ['CheckNoNetwork'] },
    { path: 'P2P-AI-Nodes/Go/internal/sandbox/spec.go', symbols: ['DefaultLimits', 'MaxSteps', 'MaxOutputBytes'] },
    { path: 'P2P-AI-Nodes/Go/internal/sandbox/runner.go', symbols: ['capWriter', 'runStep'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2psandbox/main.go', symbols: ['P2P_SANDBOX_ALLOW_NETWORK', 'allowNet'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/runs.go', symbols: ['parseSandboxCaps', 'runMaxSteps'] },
    { path: 'deploy/volunteer/compose.yml', symbols: ['network_mode', 'pids_limit', 'mem_limit', 'read_only'] },
  ],
  formula: 'start only if there are 0 extra network cards;  accept 1 to 16 commands;  output kept = commands × min(output of each, 128 KiB)',
  archetype: 'tiers',
  nodes: ['Start check', 'Gateway check', 'Job check', 'Kept output'],
  controls: [
    { id: 'out', label: 'Output of each command', min: 0, max: 512, step: 8, value: 64, unit: 'KiB' },
    { id: 'cmds', label: 'Commands in the job', min: 1, max: 20, step: 1, value: 3, unit: 'commands' },
    { id: 'cards', label: 'Extra network cards', min: 0, max: 2, step: 1, value: 0, unit: 'cards' },
  ],
  modes: [
    { id: 'normal', label: 'Normal start' },
    { id: 'dev-switch', label: 'Network allowed for dev' },
  ],

  /**
   * Every command is taken to end normally and to write only to its normal output.
   * @param {{out:number, cmds:number, cards:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'normal' or 'dev-switch' (P2P_SANDBOX_ALLOW_NETWORK=1).
   */
  model(p, mode) {
    const dev = mode === 'dev-switch';
    const network = p.cards > 0; // CheckNoNetwork: any card other than "lo" counts
    const starts = !network || dev; // main.go: without the switch the runner stops here
    const trusted = starts && !network; // parseSandboxCaps: the record must say network "none"
    const jobOk = p.cmds <= MAX_STEPS; // parseJob: steps must be a list of 1 to MaxSteps
    const ran = trusted && jobOk;
    const keptEach = Math.min(p.out, MAX_OUTPUT_KIB); // capWriter: keep the first bytes, count and drop the rest
    const kept = ran ? p.cmds * keptEach : 0;
    const written = ran ? p.cmds * p.out : 0;
    const dropped = written - kept;

    return {
      metric: { label: 'Output kept from the job', value: kept, unit: 'KiB', limit: MAX_STEPS * MAX_OUTPUT_KIB },
      steps: [
        {
          title: starts ? (network ? 'It starts with a warning' : 'The container has no network') : 'The runner refuses to start',
          text: starts
            ? (network
              ? `There ${p.cards === 1 ? 'is 1 network card' : `are ${p.cards} network cards`} but the development switch is on. The runner starts and writes a warning. Code could reach the network, so this is not safe for real use.`
              : 'The runner looks at the network cards of its container. It finds only the inner one that a computer uses to talk to itself. Nothing can be sent out.')
            : `The runner found ${count(p.cards, 'extra network card')}. Code could reach the network, so the runner stops at once and no job can run.`,
          node: 0,
          state: starts ? (network ? 'warn' : 'ok') : 'bad',
          kv: [
            ['Extra network cards', `${p.cards}`, network ? 'bad' : 'good'],
            ['Development switch', dev ? 'on' : 'off', dev ? 'warn' : 'good'],
            ['Processes at most', '256'],
            ['Memory', '1 GB unless changed'],
            ['System files', 'read-only', 'good'],
          ],
        },
        {
          title: trusted ? 'The gateway accepts the runner' : (starts ? 'The gateway sends it no jobs' : 'There is no runner'),
          text: trusted
            ? 'The runner tells the gateway that its network is "none". A container runner that does not say this gets no jobs.'
            : (starts
              ? 'The runner has to report that its network is "present". The gateway refuses such a runner and never sends it a job.'
              : 'The runner did not start, so it reports nothing and the gateway has nowhere to send the job.'),
          node: 1,
          state: trusted ? 'ok' : (starts ? 'bad' : 'warn'),
          kv: [['Network reported', trusted ? 'none' : (starts ? 'present' : 'no report'), trusted ? 'good' : 'bad']],
        },
        {
          title: ran ? 'The job is accepted' : (trusted ? 'The job is refused' : 'The job does not arrive'),
          text: ran
            ? `The job has ${count(p.cmds, 'command')}. A job may have 1 to ${MAX_STEPS}. They run one after the other in a new folder that is deleted at the end.`
            : (trusted
              ? `The job has ${p.cmds} commands and ${MAX_STEPS} is the most. The gateway refuses such a job, and the runner has the same limit and would refuse it too. No command runs.`
              : 'No runner that the gateway accepts is there to take the job.'),
          node: 2,
          state: ran ? 'ok' : (trusted ? 'bad' : 'warn'),
          kv: [['Commands', `${p.cmds} of ${MAX_STEPS}`, jobOk ? 'good' : 'bad']],
        },
        {
          title: ran ? (dropped > 0 ? 'Long output is cut' : 'All output is kept') : 'There is no output',
          text: ran
            ? (dropped > 0
              ? `Each command writes ${p.out} KiB. The runner keeps the first ${MAX_OUTPUT_KIB} KiB and drops the rest, so a noisy command cannot fill the memory. The result says that it was cut.`
              : `Each command writes ${p.out} KiB, which is within the limit of ${MAX_OUTPUT_KIB} KiB. Error messages have their own limit of the same size.`)
            : 'No command ran, so there is nothing to keep.',
          node: 3,
          state: ran ? (dropped > 0 ? 'warn' : 'ok') : 'bad',
          kv: [['Written', `${written} KiB`], ['Kept', `${kept} KiB`, ran ? 'good' : 'bad'], ['Dropped', `${dropped} KiB`, dropped > 0 ? 'warn' : 'good']],
          meter: written > 0 ? {
            title: 'Output of the job',
            total: written,
            parts: [{ value: kept, cls: 'ok' }, { value: dropped, cls: 'over' }],
            left: `Kept ${kept} KiB`,
            right: `Dropped ${dropped} KiB`,
          } : undefined,
        },
      ],
    };
  },

  // Worked by hand from CheckNoNetwork, parseSandboxCaps, MaxSteps = 16 and MaxOutputBytes = 128 KiB.
  // 1. No extra card, 3 commands of 64 KiB: 64 is below 128, so 3 x 64 = 192 KiB are kept.
  // 2. 3 commands of 200 KiB: 128 of each are kept. 3 x 128 = 384 KiB, and 3 x 72 = 216 KiB are dropped.
  // 3. 17 commands: one more than 16, the whole job is refused. 0.
  // 4. 1 extra card, normal start: the runner does not start. 0.
  // 5. 1 extra card with the development switch: it starts with a warning, but the gateway refuses it. 0.
  checks: [
    { params: { out: 64, cmds: 3, cards: 0 }, mode: 'normal', metric: 192, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { out: 200, cmds: 3, cards: 0 }, mode: 'normal', metric: 384, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { out: 64, cmds: 17, cards: 0 }, mode: 'normal', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { out: 64, cmds: 3, cards: 1 }, mode: 'normal', metric: 0, states: ['bad', 'warn', 'warn', 'bad'] },
    { params: { out: 64, cmds: 3, cards: 1 }, mode: 'dev-switch', metric: 0, states: ['warn', 'bad', 'warn', 'bad'] },
  ],
};
