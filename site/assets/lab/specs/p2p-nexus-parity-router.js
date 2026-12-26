/**
 * File: site/assets/lab/specs/p2p-nexus-parity-router.js
 * Purpose: Visual Lab spec for the test a model must pass before a gateway sends work to the NEXUS Engine's own
 *          runtime. It follows `run_gate` and `add_entry` in scripts/nexus_parity_gate.py (all checks must pass, and
 *          a pass ends after a set number of days) and `matchNative`, `matchAnyVersion` and `headEngine` in the Go
 *          gateway (what must be equal for the pass to count).
 * Inputs:  slider values (days since the pass, days it is valid, checks passed) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure comparisons on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `PROMPTS` in nexus_parity_gate.py holds 6 questions, and one tool call follows, so a
 *          run has 7 checks. `MAX_VALID_DAYS` there and `parityMaxValidDays` in nexus_parity.go are 180. The
 *          `--days` option of `add` is 90 by default.
 */

/** len(PROMPTS) + 1: six questions and one tool call. */
const CHECKS = 7;
/** MAX_VALID_DAYS / parityMaxValidDays: the longest time a pass may count. */
const MAX_DAYS = 180;

export default {
  id: 'p2p-nexus-parity-router',
  title: 'Which models may run on the NEXUS Engine',
  summary: 'A gateway can use Ollama or the NEXUS Engine\'s own runtime. A whole model goes to that runtime only after a test in which both gave the same answers. The pass counts for one model, one engine version and a limited time. For a model split over machines, the pass only decides which engine is tried first.',
  status: 'opt-in',
  statusNote: 'Off by default. The person who runs the gateway names a checked list in GATEWAY_NEXUS_PARITY_LIST_FILE. Split models also need GATEWAY_SHARDED_PIPELINES_FILE.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/nexus_parity.go', symbols: ['parityList', 'parseParityEntry', 'matchNative', 'matchAnyVersion', 'parityMaxValidDays'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/native_lane.go', symbols: ['nativeModelsOf', 'modelLaneKinds', 'nativePrefix'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/sharded_pipelines.go', symbols: ['nexusPreferred', 'headEngine', 'pipelineHeads', 'pipelineEngineAuto'] },
    { path: 'scripts/nexus_parity_gate.py', symbols: ['run_gate', 'add_entry', 'PROMPTS', 'MAX_VALID_DAYS'] },
  ],
  formula: 'counts if all 7 checks passed, same model and digest, same engine version (not asked for split models), and today < pass day + valid days;  days left = valid days − days since the pass',
  archetype: 'pipeline',
  nodes: ['Comparison test', 'Pass list', 'Gateway check', 'Engine'],
  controls: [
    { id: 'age', label: 'Days since the pass', min: 0, max: 200, step: 1, value: 10, unit: 'days' },
    { id: 'valid', label: 'Pass is valid for', min: 1, max: 180, step: 1, value: 90, unit: 'days' },
    { id: 'good', label: 'Checks passed', min: 0, max: 7, step: 1, value: 7, unit: 'checks' },
  ],
  modes: [
    { id: 'same', label: 'Same engine version' },
    { id: 'updated', label: 'Engine updated since then' },
    { id: 'split', label: 'Split model, any version' },
  ],

  /**
   * @param {{age:number, valid:number, good:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'same' (a whole model on a node with the tested engine version), 'updated' (the node runs
   *   another engine version) or 'split' (a model split over machines with the engine set to auto).
   */
  model(p, mode) {
    const split = mode === 'split';
    const passed = p.good === CHECKS; // run_gate: verdict "pass" only if every check passed; add_entry refuses else
    const inTime = p.age < p.valid; // now.Before(expires), with expires = pass day + valid days
    const version = mode !== 'updated'; // matchNative compares engineVersion, matchAnyVersion does not
    const counts = passed && inTime && version;
    const left = counts ? p.valid - p.age : 0;
    const why = !passed ? 'no entry on the list' : (!version ? 'another engine version' : (!inTime ? 'the pass has ended' : 'none'));

    return {
      metric: { label: 'Days the pass still counts', value: left, unit: 'days', limit: MAX_DAYS },
      steps: [
        {
          title: 'Both engines answer the same questions',
          text: passed
            ? 'Six fixed questions and one tool call go to Ollama and to the NEXUS runtime. Every answer was the same, so the model passed.'
            : `Six fixed questions and one tool call go to Ollama and to the NEXUS runtime. Only ${p.good} of ${CHECKS} checks passed. One failed check is enough to fail the whole test.`,
          node: 0,
          state: passed ? 'ok' : 'bad',
          kv: [['Checks passed', `${p.good} of ${CHECKS}`, passed ? 'good' : 'bad'], ['Result', passed ? 'pass' : 'fail', passed ? 'good' : 'bad']],
          meter: { title: 'Checks', total: CHECKS, parts: [{ value: p.good, cls: passed ? 'ok' : 'warn' }, { value: CHECKS - p.good, cls: 'over' }], left: `Passed ${p.good}`, right: `Failed ${CHECKS - p.good}` },
        },
        {
          title: 'The pass goes on a list',
          text: passed
            ? `The list keeps the name of the model, its digest (a fingerprint of the file), the engine version and the day the pass ends. A pass may count for at most ${MAX_DAYS} days.`
            : 'A failed test cannot be added. The tool refuses and leaves the list as it was.',
          node: 1,
          state: passed ? 'ok' : 'warn',
          kv: passed ? [['Valid for', `${p.valid} days`], ['Longest allowed', `${MAX_DAYS} days`]] : [['Added to the list', 'no', 'warn']],
        },
        {
          title: 'The gateway compares',
          text: split
            ? 'For a split model whose engine is set to auto, the default, the gateway looks for the same name and digest, and a pass that has not ended. It does not compare the engine version here.'
            : 'When a node reports what it offers, the gateway looks on its own list for the same runtime model name, digest and engine version, and a pass that has not ended. What a node says about itself is never enough.',
          node: 2,
          state: counts ? 'ok' : 'warn',
          kv: [
            ['Engine version', split ? 'not compared' : (version ? 'the tested one' : 'a different one'), !split && !version ? 'warn' : 'good'],
            ['Age of the pass', `${p.age} of ${p.valid} days`, inTime ? 'good' : 'warn'],
            ['Speaks against it', why, counts ? 'good' : 'warn'],
          ],
          meter: { title: 'Time used of the pass', total: 200, parts: [{ value: p.age, cls: inTime ? 'used' : 'over' }], marks: [{ value: p.valid }], left: `Day ${p.age}`, right: `Ends on day ${p.valid}` },
        },
        {
          title: split
            ? (counts ? 'The NEXUS machine is tried first' : 'The other engine is tried first')
            : (counts ? 'The model may run on NEXUS' : 'The model does not run on NEXUS'),
          text: split
            ? (counts
              ? 'The first machine of a split model can run NEXUS or the C++ runtime. The pass puts a NEXUS machine first. If it fails before it answers, a second machine is tried when one is set up.'
              : 'Without a pass that counts, the gateway puts a machine with the C++ runtime first. A NEXUS machine is used first only if it is the only kind there is.')
            : (counts
              ? 'The gateway offers the model under a name that starts with "nexus/" and sends it only to nodes that match the pass.'
              : 'The gateway leaves the "nexus/" model out of its offer. The same model under its Ollama name is not affected. It runs on Ollama if a node has it there.'),
          node: 3,
          state: counts ? 'ok' : 'warn',
          kv: [['Days left', `${left}`, counts ? 'good' : 'warn'], ['Engine', split ? (counts ? 'NEXUS first' : 'C++ runtime first') : (counts ? 'NEXUS runtime' : 'Ollama only')]],
        },
      ],
    };
  },

  // Worked by hand from add_entry, matchNative and matchAnyVersion.
  // 1. 7 of 7 checks, valid 90 days, 10 days ago, same version: 90 - 10 = 80 days left.
  // 2. The same, but 90 days ago: day 90 is the first day that no longer counts. 0.
  // 3. The same as 1, but the engine was updated: matchNative asks for the same version. 0.
  // 4. A split model with the same numbers as 3: matchAnyVersion does not ask for the version. 90 - 10 = 80.
  // 5. 6 of 7 checks: the verdict is "fail", nothing is added to the list. 0.
  checks: [
    { params: { age: 10, valid: 90, good: 7 }, mode: 'same', metric: 80, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { age: 90, valid: 90, good: 7 }, mode: 'same', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { age: 10, valid: 90, good: 7 }, mode: 'updated', metric: 0, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { age: 10, valid: 90, good: 7 }, mode: 'split', metric: 80, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { age: 10, valid: 90, good: 6 }, mode: 'same', metric: 0, states: ['bad', 'warn', 'warn', 'warn'] },
  ],
};
