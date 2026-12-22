/**
 * File: site/assets/lab/specs/p2p-container-token-gate.js
 * Purpose: Visual Lab spec for the secrets the gateway needs before it will start. It follows `withSecretFiles`
 *          and `validateRules` in P2P-AI-Gateways/Go/internal/gateway/config.go, which refuse an admin key or an
 *          enrollment token that is missing, empty, too short or set in two places.
 * Inputs:  slider values (random bytes used for the admin key and for the node token) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files. The lab only
 *          counts characters: it never makes, shows or asks for a real key (CWE-200).
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no loops
 *           (CWE-400).
 * Source of every constant: `validateRules` tests `len(c.AdminKey) < 16` and the same for `EnrollToken`. The exit
 *          code 2 is in P2P-AI-Gateways/Go/gatewayrun/run.go. `new_secret` in deploy/volunteer/setup.sh writes 32
 *          random bytes as base64 text without padding. deploy/volunteer/compose.yml sets GATEWAY_NODE_LISTEN, so
 *          the port for nodes is open in every case of this lab.
 */

/** config.go `validateRules`: the shortest admin key and the shortest enrollment token, in characters. */
const MIN_CHARS = 16;
/** setup.sh `new_secret`: random bytes in every secret the setup makes. */
const SETUP_BYTES = 32;

/**
 * Length of `new_secret` text: base64 writes 6 bits in each character, and the padding is removed.
 * @param {number} bytes Random bytes.
 * @returns {number} Characters.
 */
function textLength(bytes) {
  return Math.ceil((bytes * 8) / 6);
}

export default {
  id: 'p2p-container-token-gate',
  title: 'Keys the gateway needs before it starts',
  summary: 'The gateway needs an admin key, and a node token when nodes may connect. It checks both before it opens any port. A missing, short or doubly set secret stops the start. The setup script makes long random secrets and hands them over in files.',
  status: 'on',
  statusNote: 'Always on. There is no setting that skips the check. GATEWAY_ADMIN_KEY or GATEWAY_ADMIN_KEY_FILE gives the admin key, and GATEWAY_ENROLL_TOKEN or GATEWAY_ENROLL_TOKEN_FILE gives the node token.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['ConfigFromEnv', 'withSecretFiles', 'secretFileVars', 'validateRules', 'AdminKey', 'EnrollToken', 'NodeListen'] },
    { path: 'P2P-AI-Gateways/Go/gatewayrun/run.go', symbols: ['Main', 'ConfigFromOS'] },
    { path: 'deploy/volunteer/setup.sh', symbols: ['new_secret'] },
    { path: 'deploy/volunteer/compose.yml', symbols: ['GATEWAY_ADMIN_KEY_FILE', 'GATEWAY_ENROLL_TOKEN_FILE', 'GATEWAY_NODE_LISTEN'] },
  ],
  formula: 'characters = ceil(random bytes × 8 ÷ 6);  start only if admin key ≥ 16 and node token ≥ 16 characters, and no secret is set both as a value and as a file',
  archetype: 'shield',
  nodes: ['Where secrets live', 'Admin key', 'Node token', 'Gateway start'],
  controls: [
    { id: 'admin', label: 'Random bytes, admin key', min: 0, max: 64, step: 1, value: 32, unit: 'bytes' },
    { id: 'enroll', label: 'Random bytes, node token', min: 0, max: 64, step: 1, value: 32, unit: 'bytes' },
  ],
  modes: [
    { id: 'files', label: 'Secrets in mounted files' },
    { id: 'env', label: 'Secrets in the environment' },
    { id: 'both', label: 'Admin key set both ways' },
  ],

  /**
   * @param {{admin:number, enroll:number}} p Clean slider values. 0 means the secret is empty.
   * @param {string} mode 'files', 'env', or 'both' (secrets in files, and the admin key also in the environment).
   */
  model(p, mode) {
    const adminChars = textLength(p.admin);
    const enrollChars = textLength(p.enroll);
    const inEnv = mode === 'env';
    // withSecretFiles: setting the value and the file is refused. An empty value counts as not set.
    const twice = mode === 'both' && adminChars > 0;
    const adminOk = adminChars >= MIN_CHARS;
    const enrollOk = enrollChars >= MIN_CHARS;
    const starts = !twice && adminOk && enrollOk;

    // The first problem in the order of the code: files first (admin, then token), then the length rules.
    let problem = 'none';
    if (twice) problem = 'admin key set in two places';
    else if (!inEnv && adminChars === 0) problem = 'admin key file is empty';
    else if (!inEnv && enrollChars === 0) problem = 'node token file is empty';
    else if (!adminOk) problem = 'admin key shorter than 16 characters';
    else if (inEnv && enrollChars === 0) problem = 'open node port without a node token';
    else if (!enrollOk) problem = 'node token shorter than 16 characters';

    const placeText = {
      files: 'The gateway reads each secret from a file that is mounted into its container. The volunteer setup works this way. The value does not show up in the settings of the container.',
      env: 'The secrets are plain environment values. The gateway accepts them, but everyone who may inspect the container on this machine can read them.',
      both: twice
        ? 'The admin key is given as a value and also as a file. The gateway does not guess which one is meant. It refuses to start.'
        : 'The admin key would be given as a value and as a file, but the value is empty, so only the file counts.',
    }[mode];
    const secretStep = (title, node, bytes, chars, ok, extra) => ({
      title,
      text: ok
        ? `${bytes} random bytes make ${chars} characters. At least ${MIN_CHARS} are needed. ${extra}`
        : (chars === 0
          ? `The secret is empty. At least ${MIN_CHARS} characters are needed. ${extra}`
          : `${bytes} random bytes make only ${chars} characters. At least ${MIN_CHARS} are needed. ${extra}`),
      node,
      state: ok ? 'ok' : 'bad',
      kv: [['Length', `${chars} characters`, ok ? 'good' : 'bad'], ['Random bits', bytes * 8], ['Made by the setup script', `${textLength(SETUP_BYTES)} characters`]],
      meter: {
        title: 'Characters',
        total: textLength(64),
        parts: [{ value: chars, cls: ok ? 'ok' : 'over' }],
        marks: [{ value: MIN_CHARS }],
        left: `Has ${chars}`,
        right: `Needs ${MIN_CHARS}`,
      },
    });

    return {
      metric: { label: 'Admin key length', value: adminChars, unit: 'characters' },
      steps: [
        {
          title: 'Where the secrets come from',
          text: placeText,
          node: 0,
          state: twice ? 'bad' : (inEnv ? 'warn' : 'ok'),
          kv: [['Admin key', { files: 'file', env: 'environment', both: twice ? 'file and environment' : 'file' }[mode], twice ? 'bad' : (inEnv ? 'warn' : 'good')], ['Node token', inEnv ? 'environment' : 'file', inEnv ? 'warn' : 'good']],
        },
        secretStep('The admin key is measured', 1, p.admin, adminChars, adminOk, 'This key controls the whole gateway.'),
        secretStep('The node token is measured', 2, p.enroll, enrollChars, enrollOk, 'A computer needs this token to join as a node.'),
        {
          title: starts ? 'The gateway starts' : 'The gateway does not start',
          text: starts
            ? 'Both secrets pass, and this lab assumes that every other setting is right. Only the length is checked, so it is up to the person who runs the gateway to use random secrets, as the setup script does.'
            : 'It prints one "configuration error" line that names the setting but never the secret, and ends with exit code 2. No port was opened.',
          node: 3,
          state: starts ? 'ok' : 'bad',
          kv: [['First problem found', problem, starts ? 'good' : 'bad'], ['Exit code', starts ? 'none, it keeps running' : '2', starts ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from withSecretFiles and validateRules. Characters = bytes × 8 / 6, rounded up.
  // 1. 32 bytes = 256 bits. 256 / 6 = 42.7, so 43 characters. Both secrets pass.
  // 2. 11 bytes = 88 bits. 88 / 6 = 14.7, so 15 characters. 15 is below 16: refused.
  // 3. 12 bytes = 96 bits. 96 / 6 = 16 characters. Exactly enough for both.
  // 4. Both in the environment, node token empty: the node port is open without a token, so refused.
  // 5. The admin key is set as a value and as a file: refused, although 43 characters would be enough.
  checks: [
    { params: { admin: 32, enroll: 32 }, mode: 'files', metric: 43, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { admin: 11, enroll: 32 }, mode: 'files', metric: 15, states: ['ok', 'bad', 'ok', 'bad'] },
    { params: { admin: 12, enroll: 12 }, mode: 'files', metric: 16, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { admin: 32, enroll: 0 }, mode: 'env', metric: 43, states: ['warn', 'ok', 'bad', 'bad'] },
    { params: { admin: 32, enroll: 32 }, mode: 'both', metric: 43, states: ['bad', 'ok', 'ok', 'bad'] },
  ],
};
