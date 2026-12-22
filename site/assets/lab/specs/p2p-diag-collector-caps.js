/**
 * File: site/assets/lab/specs/p2p-diag-collector-caps.js
 * Purpose: Visual Lab spec for the gateway's public diagnostics answer. It follows `uaclAndMeshRoute` in
 *          P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go (the route
 *          /v1/p2p/diagnostics/public) and the permission rule `IsResourceAllowed` in uacl_opt_in.go: nothing is
 *          shared until the owner allows a group of values, and a group can be narrowed to named values.
 *          The memory test behind the benchmark values has fixed limits, set in diag_benchmark.go.
 * Inputs:  slider values (how many values the owner names in each group) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: the group sizes are the entries of `rawTelem` (3) and `rawBench` (10) in
 *          fullstack_uacl_and_mesh_api.go. `debugRing` starts with 1 line there and `uaclSecretRedactPatterns`
 *          holds 4 patterns. diag_benchmark.go sets benchBufBytes 8 MiB, benchMaxIters 4096 and benchBudget
 *          150 ms. No value is named by default (`NewUACLPolicy` starts empty).
 *          Not counted as values: the fixed fields that go with every answer (gateway id, service name, allowed
 *          groups, named values and the checksum).
 */

const TELEM_VALUES = 3; // rawTelem: nodes_online, nodes_total, uptime_sec
const BENCH_VALUES = 10; // rawBench: ten entries, from predicted_colibri_moe_tok_per_sec to measured_at_unix
const LOG_LINES = 1; // getUACLMeshState: debugRing starts with one line
const REDACT_PATTERNS = 4; // uaclSecretRedactPatterns: two key formats, bearer tokens, e-mail addresses
const TEST_BUFFER_MIB = 8; // diag_benchmark.go benchBufBytes = 8 << 20
const TEST_MAX_COPIES = 4096; // diag_benchmark.go benchMaxIters
const TEST_BUDGET_MS = 150; // diag_benchmark.go benchBudget
const ALL = TELEM_VALUES + BENCH_VALUES + LOG_LINES;

/** IsResourceAllowed: with no named value the whole group passes; otherwise only the named values pass. */
const passed = (groupSize, named) => (named === 0 ? groupSize : Math.min(named, groupSize));

/** "all 10" or "2 of 10". */
const ofGroup = (n, size) => (n === size ? `all ${size}` : `${n} of ${size}`);

export default {
  id: 'p2p-diag-collector-caps',
  title: 'What a gateway shares in its public diagnostics',
  summary: 'A gateway can publish a few values about itself, such as how many nodes are online. Nothing is shared at first. The owner allows whole groups of values, or only the values they name. The memory test behind some of the benchmark values has strict limits.',
  status: 'opt-in',
  statusNote: 'Off by default: the address /v1/p2p/diagnostics/public answers 404. An admin allows values with POST /v1/admin/uacl/policy. GATEWAY_UACL_POLICY_FILE can name a file that keeps the choice.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go', symbols: ['uaclAndMeshRoute', 'rawTelem', 'rawBench', 'debugRing', 'redactDiagnosticLine', 'uaclSecretRedactPatterns', 'getUACLMeshState'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/uacl_opt_in.go', symbols: ['UACLPolicy', 'NewUACLPolicy', 'GrantResource', 'IsAllowed', 'IsResourceAllowed', 'UaclDiagnosticsTelemetryPublic', 'UaclDiagnosticsBenchmarksPublic', 'UaclDiagnosticsDebugRedacted'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/diag_benchmark.go', symbols: ['localMeasuredPeerSpec', 'measureMemBandwidthGBs', 'benchBufBytes', 'benchMaxIters', 'benchBudget'] },
  ],
  formula: 'no group allowed: answer 404;  group allowed, no value named: share the whole group;  group allowed, values named: share only those values',
  archetype: 'shield',
  nodes: ['Anyone who asks', 'Allowed groups', 'Named values', 'Public answer'],
  controls: [
    { id: 'bench', label: 'Benchmark values named', min: 0, max: BENCH_VALUES, step: 1, value: 0, unit: 'values' },
    { id: 'telem', label: 'Status values named', min: 0, max: TELEM_VALUES, step: 1, value: 0, unit: 'values' },
  ],
  modes: [
    { id: 'two-groups', label: 'Status and benchmarks' },
    { id: 'with-log', label: 'Also the debug log' },
    { id: 'nothing', label: 'Nothing allowed (default)' },
  ],

  /**
   * @param {{bench:number, telem:number}} p Clean slider values (whole numbers).
   * @param {string} mode Which groups the owner allowed.
   */
  model(p, mode) {
    const open = mode !== 'nothing';
    const telem = open ? passed(TELEM_VALUES, p.telem) : 0;
    const bench = open ? passed(BENCH_VALUES, p.bench) : 0;
    const log = mode === 'with-log' ? LOG_LINES : 0;
    const shared = telem + bench + log;
    // A group that is allowed without any named value is shared in full. That is easy to do by accident.
    const wide = open && (p.telem === 0 || p.bench === 0);
    const narrowed = open ? (wide ? 'warn' : 'ok') : 'bad';

    return {
      metric: { label: 'Values shared', value: shared, unit: 'values', limit: ALL },
      steps: [
        {
          title: 'Someone asks the gateway',
          text: 'Any computer that reaches the gateway may ask the address /v1/p2p/diagnostics/public. No key is needed, so the answer has to be safe for everyone.',
          node: 0,
          state: 'ok',
          kv: [['Key needed', 'no'], ['Values that exist', `${ALL}`]],
        },
        {
          title: 'Did the owner allow any group?',
          text: open
            ? 'The owner allowed at least one group of values, so the gateway goes on.'
            : 'The owner allowed nothing, which is how every gateway starts. The answer is 404, "not found", and nothing about the gateway is shown.',
          node: 1,
          state: open ? 'ok' : 'bad',
          kv: [['Status group', open ? 'allowed' : 'not allowed'], ['Benchmark group', open ? 'allowed' : 'not allowed'], ['Debug log group', log > 0 ? 'allowed' : 'not allowed']],
        },
        {
          title: 'Which values of each group?',
          text: !open
            ? 'Not reached. The request already ended with 404.'
            : (wide
              ? 'A group with no named value is shared in full. When at least one value is named, only the named ones pass.'
              : 'Both groups have named values, so only those values pass. All other values stay private.'),
          node: 2,
          state: narrowed,
          kv: open
            ? [['Status values', ofGroup(telem, TELEM_VALUES), p.telem === 0 ? 'warn' : 'good'], ['Benchmark values', ofGroup(bench, BENCH_VALUES), p.bench === 0 ? 'warn' : 'good']]
            : [['Values that pass', '0']],
        },
        {
          title: 'The memory test has fixed limits',
          text: open
            ? `Some benchmark values come from a short memory test. It copies ${TEST_BUFFER_MIB} MiB again and again, for ${TEST_BUDGET_MS} ms or ${TEST_MAX_COPIES} copies at most. It runs once, and later requests get the stored result.`
            : 'Not reached. No test runs for a request that was refused.',
          node: 2,
          state: open ? 'ok' : 'bad',
          kv: open
            ? [['One copy', `${TEST_BUFFER_MIB} MiB`], ['Time limit', `${TEST_BUDGET_MS} ms`], ['Copy limit', `${TEST_MAX_COPIES}`], ['Runs', 'once until a restart']]
            : [['Runs', 'not at all']],
        },
        {
          title: 'The answer that goes out',
          text: !open
            ? 'The caller gets 404 and learns nothing else.'
            : (log > 0
              ? `${shared} values go out. Known key formats, tokens and e-mail addresses in the log are blanked out first. The gateway's id, the names of the allowed groups and a checksum (SHA-256) of the values go along.`
              : `${shared} values go out. The gateway's id, the names of the allowed groups and a checksum (SHA-256) of the values go along, so a reader can check that a copy is complete.`),
          node: 3,
          state: narrowed,
          kv: log > 0
            ? [['Answer', '200', 'good'], ['Log lines', `${LOG_LINES}`], ['Patterns blanked out', `${REDACT_PATTERNS}`]]
            : [['Answer', open ? '200' : '404 not_found', open ? 'good' : 'bad']],
          meter: {
            title: 'Values',
            total: ALL,
            parts: [
              { value: shared, cls: wide ? 'warn' : 'ok' },
              { value: ALL - shared, cls: 'dim' },
            ],
            left: `Shared ${shared}`,
            right: `Private ${ALL - shared}`,
          },
        },
      ],
    };
  },

  // Worked by hand from uaclAndMeshRoute and IsResourceAllowed. The groups hold 3 status and 10 benchmark values.
  // 1. Both groups allowed, nothing named: both are shared in full, 3 + 10 = 13.
  // 2. 2 benchmark values and 1 status value named: 2 + 1 = 3.
  // 3. 1 status value named, no benchmark value named: 1 + all 10 = 11. The benchmark group is still wide open.
  // 4. As 2, plus the debug log with its 1 line: 2 + 1 + 1 = 4.
  // 5. Nothing allowed: 404 and 0 values, whatever is named.
  checks: [
    { params: { bench: 0, telem: 0 }, mode: 'two-groups', metric: 13, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { bench: 2, telem: 1 }, mode: 'two-groups', metric: 3, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bench: 0, telem: 1 }, mode: 'two-groups', metric: 11, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { bench: 2, telem: 1 }, mode: 'with-log', metric: 4, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bench: 2, telem: 1 }, mode: 'nothing', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
