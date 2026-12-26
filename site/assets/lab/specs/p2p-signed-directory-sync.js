/**
 * File: site/assets/lab/specs/p2p-signed-directory-sync.js
 * Purpose: Visual Lab spec for one signed gateway record in the public directory. It follows `verifyAdvert` and
 *          `shouldReplace` in decentralized/protocol/src/advert.ts and `publish` in
 *          decentralized/directory/src/store.ts, in the same order as the code.
 * Inputs:  slider values (age of the record, how long it is valid) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); fixed text only (CWE-79).
 *           The lab checks no real signature. The case picked by the reader says if the signature fits.
 * Source of every constant: decentralized/protocol/src/advert.ts sets `MAX_LIFETIME_S` = 86400 s (one day),
 *          `MAX_SKEW_S` = 120 s and `MAX_ADVERT_BYTES` = 4096. The slider start values are the gateway's own:
 *          `discoveryTTLSec` = 3600 s in discovery_advertise.go, and `DiscoveryIntervalSec` = 600 s in config.go,
 *          which is how old a record is when the next one is made.
 */

/** advert.ts: MAX_LIFETIME_S = 86400 seconds, one day. */
const MAX_LIFETIME_S = 86400;
/** advert.ts: MAX_SKEW_S = 120 seconds. */
const MAX_SKEW_S = 120;
/** discovery_advertise.go: discoveryTTLSec = 3600 seconds. Other lifetimes can only come from other software. */
const GATEWAY_TTL_S = 3600;
/** advert.ts: MAX_ADVERT_BYTES = 4096. */
const MAX_ADVERT_BYTES = 4096;

export default {
  id: 'p2p-signed-directory-sync',
  title: 'Checking a signed entry in the gateway directory',
  summary: 'A gateway can list itself in a public directory. It sends a short record that it signs with its own key. The directory checks the format, the signature, the times and the order number before it stores the record. Every reader repeats the checks, so a directory cannot slip in a false record.',
  status: 'opt-in',
  statusNote: 'Off until GATEWAY_DISCOVERY_ADVERTISE=on and GATEWAY_DISCOVERY_DIRECTORIES names a directory. The directory is a separate program in decentralized/directory. GATEWAY_DISCOVERY_INTERVAL_SEC sets how often a new record goes out.',
  sources: [
    { path: 'decentralized/protocol/src/advert.ts', symbols: ['verifyAdvert', 'shouldReplace', 'MAX_LIFETIME_S', 'MAX_SKEW_S', 'MAX_ADVERT_BYTES'] },
    { path: 'decentralized/directory/src/store.ts', symbols: ['Store', 'publish', 'sweep', 'list'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/discovery_advertise.go', symbols: ['discoveryTTLSec', 'advertText', 'buildAdvert', 'publishOnce'] },
    { path: 'P2P-AI-Nodes/Go/internal/node/discovery.go', symbols: ['verifyAdvert', 'fetchAdverts', 'adMaxLifetime', 'adMaxSkew'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['DiscoveryAdvertise', 'DiscoveryIntervalSec'] },
  ],
  formula: 'store if valid_for ≤ 86400 s, id = hash(key), signature fits, −120 s ≤ age < valid_for, and order number > stored number;  then it is listed for valid_for − age',
  archetype: 'journal',
  nodes: ['Gateway signs', 'Format', 'Signature', 'Clock', 'Directory'],
  controls: [
    { id: 'age', label: 'Age of the record', min: -600, max: 5400, step: 60, value: 600, unit: 's' },
    { id: 'life', label: 'Valid for', min: 600, max: 90000, step: 600, value: 3600, unit: 's' },
  ],
  modes: [
    { id: 'fresh', label: 'Genuine new record' },
    { id: 'changed', label: 'Changed after signing' },
    { id: 'replay', label: 'Same record sent again' },
  ],

  /**
   * @param {{age:number, life:number}} p Clean slider values in seconds. A negative age means that the record
   *        was made in the future by the directory's clock.
   * @param {string} mode 'fresh', 'changed' (a field was altered after signing) or 'replay' (already stored).
   */
  model(p, mode) {
    // The order of the refusals is the order in verifyAdvert and publish. The first one that fits wins.
    let refusedAt = 0; // 0 = stored; otherwise the index of the step that refused it
    let code = '';
    if (p.life > MAX_LIFETIME_S) { refusedAt = 1; code = 'bad_time'; }
    else if (mode === 'changed') { refusedAt = 2; code = 'bad_signature'; }
    else if (p.age < -MAX_SKEW_S) { refusedAt = 3; code = 'bad_time'; }
    else if (p.age >= p.life) { refusedAt = 3; code = 'expired'; }
    else if (mode === 'replay') { refusedAt = 4; code = 'stale_seq'; }
    // How long this upload stays listed (Store.sweep drops it at expires_at). A refused upload is never listed.
    const added = refusedAt === 0 ? p.life - p.age : 0;
    const early = refusedAt > 0 && refusedAt < 4;
    const notReached = 'Not reached. The record was already refused.';

    let clockText = `The record is ${p.age} s old and valid for ${p.life} s, so it still counts.`;
    if (refusedAt === 1 || refusedAt === 2) clockText = notReached;
    else if (code === 'expired') clockText = `The record is ${p.age} s old but was valid for only ${p.life} s. It has run out and is refused.`;
    else if (code === 'bad_time') clockText = `The record says it was made ${-p.age} s in the future. Clocks may differ by at most ${MAX_SKEW_S} s, so it is refused.`;
    else if (p.age < 0) clockText = `The record says it was made ${-p.age} s in the future. Clocks may differ by up to ${MAX_SKEW_S} s, so this is still accepted.`;

    let endText = `The entry is listed for ${added} s more. A new record usually replaces it before that. If the gateway goes away, the entry disappears on its own.`;
    if (refusedAt === 4) endText = `Sending the same record twice adds nothing. The stored copy stays and still runs out in ${p.life - p.age} s.`;
    else if (early) endText = 'Nothing is stored. A reader that got this record some other way would refuse it for the same reason.';

    return {
      metric: { label: 'Listed by this upload for', value: added, unit: 's' },
      steps: [
        {
          title: 'The gateway signs a record',
          text: 'The record holds the gateway\'s address, its models, a start time, an end time and an order number. The gateway signs all of it with its own private key, which never leaves the gateway.',
          node: 0,
          state: 'ok',
          kv: [['Valid for', `${p.life} s`], ['Our gateway always sets', `${GATEWAY_TTL_S} s`], ['Order number', 'grows with every new record']],
        },
        {
          title: 'Is the format right?',
          text: refusedAt === 1
            ? `The record wants to be valid for ${p.life} s. The most allowed is ${MAX_LIFETIME_S} s, which is one day. It is refused.`
            : `The record may hold at most ${MAX_ADVERT_BYTES} bytes and no unknown fields. It may be valid for at most ${MAX_LIFETIME_S} s, which is one day. This one fits.`,
          node: 1,
          state: refusedAt === 1 ? 'bad' : 'ok',
          kv: [['Valid for', `${p.life} s`, refusedAt === 1 ? 'bad' : 'good'], ['Most allowed', `${MAX_LIFETIME_S} s`]],
        },
        {
          title: 'Do the key, id and signature fit?',
          text: refusedAt === 1
            ? notReached
            : (refusedAt === 2
              ? 'One field was changed after signing. The signature no longer fits the text, so the record is refused.'
              : 'The gateway id is made from the public key in the record, and the signature fits that key. Only the holder of that key can write this record.'),
          node: 2,
          state: refusedAt === 1 || refusedAt === 2 ? 'bad' : 'ok',
          kv: [['Signature', refusedAt === 1 ? 'not checked' : (refusedAt === 2 ? 'does not fit' : 'fits'), refusedAt === 1 || refusedAt === 2 ? 'bad' : 'good']],
        },
        {
          title: 'Is it valid at this moment?',
          text: clockText,
          node: 3,
          state: early ? 'bad' : 'ok',
          kv: [['Age by the directory\'s clock', `${p.age} s`], ['Clock difference allowed', `${MAX_SKEW_S} s`]],
          meter: {
            title: 'Life of the record',
            total: p.life,
            parts: [
              { value: Math.min(p.life, Math.max(0, p.age)), cls: 'dim' },
              // A record dated slightly in the future has more time left than its own lifetime; the bar stays full.
              { value: Math.min(p.life, added), cls: 'ok' },
            ],
            left: `Used ${Math.min(p.life, Math.max(0, p.age))} s`,
            right: `Valid for ${p.life} s`,
          },
        },
        {
          title: 'Is it newer than the stored one?',
          text: early
            ? notReached
            : (refusedAt === 4
              ? 'The directory already holds a record with this order number. Only a higher number replaces it. This stops someone from bringing back an old record.'
              : 'The order number is higher than the stored one, or the gateway is new here. The record is stored and replaces the old one.'),
          node: 4,
          state: early ? 'bad' : (refusedAt === 4 ? 'warn' : 'ok'),
          kv: [['Answer', refusedAt === 0 ? 'stored' : `refused: ${code}`, refusedAt === 0 ? 'good' : (early ? 'bad' : 'warn')]],
        },
        {
          title: 'What readers see',
          text: `${endText}${refusedAt === 0 ? ' Each reader checks it again.' : ''}`,
          node: 4,
          state: early ? 'bad' : (refusedAt === 4 ? 'warn' : 'ok'),
          kv: [['Listed by this upload for', `${added} s`, added > 0 ? 'good' : 'warn']],
        },
      ],
    };
  },

  // Worked by hand from verifyAdvert, then shouldReplace.
  // 1. New record, 600 s old, valid for 3600 s: 3600 - 600 = 3000 s left.
  // 2. 3600 s old, valid for 3600 s: the end time is reached (now >= expires_at), so it is expired.
  // 3. 120 s in the future: exactly the allowed clock difference. 3600 + 120 = 3720 s.
  // 4. 180 s in the future: over 120, refused.
  // 5. Valid for 90000 s: over 86400, refused before the signature is checked.
  // 6. Changed after signing: the signature does not fit.
  // 7. Sent again: the order number is equal, not higher, so this upload is not stored. 0.
  checks: [
    { params: { age: 600, life: 3600 }, mode: 'fresh', metric: 3000, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { age: 3600, life: 3600 }, mode: 'fresh', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { age: -120, life: 3600 }, mode: 'fresh', metric: 3720, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { age: -180, life: 3600 }, mode: 'fresh', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { age: 600, life: 90000 }, mode: 'fresh', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { age: 600, life: 3600 }, mode: 'changed', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { age: 600, life: 3600 }, mode: 'replay', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'warn', 'warn'] },
  ],
};
