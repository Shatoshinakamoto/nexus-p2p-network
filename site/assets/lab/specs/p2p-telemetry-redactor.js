/**
 * File: site/assets/lab/specs/p2p-telemetry-redactor.js
 * Purpose: Visual Lab spec for what is taken out of a text before it is shared or stored. Three parts of this
 *          project have their own filter, and each one looks for different things:
 *          `redactDiagnosticLine` in P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go (debug
 *          lines of the public diagnostics), `cleanComment` in P2P-AI-Gateways/Go/internal/gateway/feedback.go
 *          (comments on answers) and `scrubText` in P2P-AI-Nodes/Go/internal/lab/redact.go (offline lab reports).
 * Inputs:  slider values (length of an access key, number of IP addresses, number of file paths) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400). The key in the example is a length, never a real or realistic key (CWE-798).
 * Source of every constant: the patterns for a key that starts with "ghp_":
 *          `uaclSecretRedactPatterns`: ghp_ and at least 20 letters or digits.
 *          `fbTokenRe`: ghp and at least 8 more characters. The "_" is one of them, so 7 after "ghp_".
 *          `tokenRes`: gh, one letter, "_" and at least 30 letters or digits.
 *          E-mail addresses: the last entry of `uaclSecretRedactPatterns`, and `fbEmailRe`. `tokenRes` has none.
 *          IPv4 addresses: only `fbIPv4Re`. File paths: only `scrubText`, which cuts the paths it is given. The
 *          example takes every path to be inside the tested folder /home/bob/app.
 *          The example path is /home/bob/app/main.go. `fbTokenRe` also takes any run of 24 or more letters,
 *          digits and "/" for a key. The longest such run in the example path is 17, so it stays.
 */

/** The one e-mail address in the example text. */
const MAILS = 1;

/** What each filter takes out. minKey is the shortest part after "ghp_" that it still sees as a key. */
const FILTERS = {
  log: {
    minKey: 20, mail: true, ip: false, path: false,
    where: 'one line of the debug log',
    end: 'Anyone who asks the gateway can read these lines, once the owner has allowed it. The filter knows keys and e-mail addresses only. Today the log holds one fixed line about the start.',
  },
  comment: {
    minKey: 7, mail: true, ip: true, path: false,
    where: 'a comment on an answer',
    end: 'The gateway stores the comment with the rating. Its totals never show comments. A comment longer than 280 characters is refused.',
  },
  report: {
    minKey: 30, mail: false, ip: false, path: true,
    where: 'one finding of the offline lab',
    end: 'The report is kept for its owner, who may pass it on. A finding that is itself about a password or key loses its whole example, whatever the length.',
  },
};

/** "1 IP address", "2 IP addresses". */
const many = (n, one, more) => `${n} ${n === 1 ? one : more}`;

export default {
  id: 'p2p-telemetry-redactor',
  title: 'Taking private details out of a text before it is kept or shown',
  summary: 'Debug lines, comments and test reports can hold access keys, e-mail addresses or file paths by accident. Three parts of this project remove such details with fixed patterns. Each one looks for different things. This lab shows what each filter finds and what it leaves in the text.',
  status: 'opt-in',
  statusNote: 'All three are off by default. Debug lines: POST /v1/admin/uacl/policy. Comments: GATEWAY_FEEDBACK=true and GATEWAY_FEEDBACK_COMMENTS=true. Lab reports: the offline lab (p2plab), which is experimental.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/fullstack_uacl_and_mesh_api.go', symbols: ['uaclSecretRedactPatterns', 'redactDiagnosticLine', 'debugRing', 'UaclDiagnosticsDebugRedacted'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/feedback.go', symbols: ['cleanComment', 'fbEmailRe', 'fbIPv4Re', 'fbTokenRe', 'feedbackCommentRunes'] },
    { path: 'P2P-AI-Nodes/Go/internal/lab/redact.go', symbols: ['redactFindings', 'scrubText', 'tokenRes', 'credentialCWEs'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['FeedbackComments'] },
  ],
  formula: 'key found if letters after "ghp_" ≥ 20 (debug line), 7 (comment) or 30 (lab report);  left = a key that is too short + every item the chosen filter has no pattern for',
  archetype: 'shield',
  nodes: ['Text with details', 'Key pattern', 'Other patterns', 'Text that is kept'],
  controls: [
    { id: 'key', label: 'Key length after "ghp_"', min: 1, max: 40, step: 1, value: 20, unit: 'characters' },
    { id: 'ips', label: 'IP addresses in the text', min: 0, max: 4, step: 1, value: 1 },
    { id: 'paths', label: 'File paths in the text', min: 0, max: 4, step: 1, value: 1 },
  ],
  modes: [
    { id: 'log', label: 'Public debug line' },
    { id: 'comment', label: 'Comment on an answer' },
    { id: 'report', label: 'Offline lab report' },
  ],

  /**
   * @param {{key:number, ips:number, paths:number}} p Clean slider values (whole numbers).
   * @param {string} mode Which filter runs: 'log', 'comment' or 'report'.
   */
  model(p, mode) {
    const f = FILTERS[mode] || FILTERS.log;
    const total = 1 + MAILS + p.ips + p.paths;
    const keyLeft = p.key >= f.minKey ? 0 : 1;
    const mailLeft = f.mail ? 0 : MAILS;
    const ipLeft = f.ip ? 0 : p.ips;
    const pathLeft = f.path ? 0 : p.paths;
    const left = keyLeft + mailLeft + ipLeft + pathLeft;
    const fate = (n, gone) => (n === 0 ? ['none in the text'] : (gone ? ['removed', 'good'] : ['stays in the text', 'warn']));

    return {
      metric: { label: 'Private items left', value: left, unit: 'items', limit: total },
      steps: [
        {
          title: 'A text holds private details',
          text: `The example is ${f.where}. It holds one access key, one e-mail address, ${many(p.ips, 'IP address', 'IP addresses')} and ${many(p.paths, 'file path', 'file paths')}. A path such as /home/bob/app/main.go gives away a user name.`,
          node: 0,
          state: 'ok',
          kv: [['Access key', `ghp_ and ${p.key} more`], ['E-mail addresses', MAILS], ['IP addresses', p.ips], ['File paths', p.paths]],
        },
        {
          title: 'Look for access keys',
          text: keyLeft === 0
            ? 'The key has the known start and is long enough, so the filter puts a fixed word in its place.'
            : `The key has the known start, but it is shorter than the pattern asks for. The filter takes it for an ordinary word and leaves it in.`,
          node: 1,
          state: keyLeft === 0 ? 'ok' : 'bad',
          kv: [['Needed after "ghp_"', `at least ${f.minKey}`], ['In this text', p.key], ['Result', keyLeft === 0 ? 'removed' : 'stays in the text', keyLeft === 0 ? 'good' : 'bad']],
        },
        {
          title: 'Look for e-mail and IP addresses',
          text: f.ip
            ? 'This filter has a pattern for both, so both are replaced.'
            : (f.mail ? 'This filter has a pattern for e-mail addresses. It has none for IP addresses.' : 'This filter has no pattern for e-mail addresses and none for IP addresses.'),
          node: 2,
          state: mailLeft + ipLeft === 0 ? 'ok' : 'warn',
          kv: [['E-mail addresses', ...fate(MAILS, f.mail)], ['IP addresses', ...fate(p.ips, f.ip)]],
        },
        {
          title: 'Look for file paths',
          text: f.path
            ? 'The lab knows the folder it tested and its own work folders. It cuts them out of the text, so only the part inside the project stays. A path to any other folder would stay.'
            : 'This filter has no pattern for file paths. A short path stays as it is, with the user name in it.',
          node: 2,
          state: pathLeft === 0 ? 'ok' : 'warn',
          kv: [['File paths', ...fate(p.paths, f.path)]],
        },
        {
          title: 'What is left in the text',
          text: f.end,
          node: 3,
          state: left === 0 ? 'ok' : (keyLeft ? 'bad' : 'warn'),
          kv: [['Removed', `${total - left} of ${total}`, 'good'], ['Left', `${left} of ${total}`, left === 0 ? 'good' : 'warn']],
          meter: {
            title: 'Private items',
            total,
            parts: [
              { value: total - left, cls: 'ok' },
              { value: left, cls: 'over' },
            ],
            left: `Removed ${total - left}`,
            right: `Left ${left}`,
          },
        },
      ],
    };
  },

  // Worked by hand from the patterns named in the header. Every text also holds 1 e-mail address.
  // 1. Debug line, 20 after "ghp_": 20 is enough. Key and e-mail go. 1 IP address and 1 path stay: 2.
  // 2. Debug line, 19: one short, so the key stays too: 3.
  // 3. Comment, 7: enough. E-mail and IP address go. Only the path stays: 1.
  // 4. Lab report, 30: enough. The path goes. The e-mail and the IP address stay: 2.
  // 5. Lab report, 29: one short: key, e-mail and IP address stay: 3.
  // 6. Comment, 7, 2 IP addresses, no path: everything goes: 0.
  checks: [
    { params: { key: 20, ips: 1, paths: 1 }, mode: 'log', metric: 2, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { key: 19, ips: 1, paths: 1 }, mode: 'log', metric: 3, states: ['ok', 'bad', 'warn', 'warn', 'bad'] },
    { params: { key: 7, ips: 1, paths: 1 }, mode: 'comment', metric: 1, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { key: 30, ips: 1, paths: 1 }, mode: 'report', metric: 2, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { key: 29, ips: 1, paths: 1 }, mode: 'report', metric: 3, states: ['ok', 'bad', 'warn', 'ok', 'bad'] },
    { params: { key: 7, ips: 2, paths: 0 }, mode: 'comment', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
