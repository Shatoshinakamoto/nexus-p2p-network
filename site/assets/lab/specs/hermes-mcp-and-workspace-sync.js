/**
 * File: site/assets/lab/specs/hermes-mcp-and-workspace-sync.js
 * Purpose: Visual Lab spec for uploads that can go on after a break. It follows `Create`, `PutPart` and
 *          `ExpectedPartSize` in P2P-AI-Gateways/Go/internal/uploads/manager.go: a file travels in numbered parts,
 *          a complete part with the right checksum is kept, and anything else must be sent again.
 * Inputs:  slider values (file size, amount sent before the break, storage in use) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79); no
 *           loops (CWE-400).
 * Source of every constant: `DefaultLimits` in manager.go and `DefaultConfig` in
 *          P2P-AI-Gateways/Go/internal/gateway/config.go hold the same values: parts of 8 MiB (`PartBytes`),
 *          files up to 1 GiB (`MaxFileBytes`), 10 GiB for one owner (`OwnerQuotaBytes`) and 24 hours for one
 *          upload (`SessionTTL`). The slider starting values are only an example.
 */

/** Size of one part in MiB: `PartBytes` = 8 << 20 bytes in `DefaultLimits`. */
const PART_MIB = 8;

/** Largest file in MiB: `MaxFileBytes` = 1 << 30 bytes in `DefaultLimits`. */
const MAX_FILE_MIB = 1024;

/** Storage of one owner in MiB: `OwnerQuotaBytes` = 10 << 30 bytes in `DefaultLimits`. */
const QUOTA_MIB = 10240;

/** Writes "1 part" or "3 parts". */
const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'hermes-mcp-and-workspace-sync',
  title: 'Large uploads that go on after a break',
  summary: 'A large file is sent to the gateway in parts of 8 MiB. The gateway keeps every part that arrived whole and with the right checksum. A checksum is a short fingerprint of the data. After a lost connection you send only the parts that are missing. An unfinished upload is kept for one day.',
  status: 'on',
  statusNote: 'On by default at /v1/uploads. GATEWAY_UPLOAD_PART_BYTES, GATEWAY_UPLOAD_MAX_FILE_BYTES, GATEWAY_UPLOAD_OWNER_QUOTA_BYTES and GATEWAY_UPLOAD_SESSION_TTL_SEC change the limits.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/uploads/manager.go', symbols: ['DefaultLimits', 'Create', 'PutPart', 'ExpectedPartSize', 'Complete', 'getOwnedLocked', 'ErrChecksum', 'ErrIncomplete'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/uploads_api.go', symbols: ['initUploads', 'uploadPathRe'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/config.go', symbols: ['UploadPartBytes', 'UploadMaxFileBytes', 'UploadSessionTTLSec', 'UploadOwnerQuotaBytes'] },
  ],
  formula: 'refuse if file > 1 GiB or stored + file > 10 GiB;  parts = file ÷ 8 MiB, rounded up;  kept = whole parts that arrived;  still to send = file − kept',
  archetype: 'pipeline',
  nodes: ['Announce the file', 'Send the parts', 'Come back', 'Put it together'],
  controls: [
    { id: 'size', label: 'File size', min: 1, max: 1200, step: 1, value: 100, unit: 'MiB' },
    { id: 'sent', label: 'Sent before the break', min: 0, max: 1200, step: 1, value: 30, unit: 'MiB' },
    { id: 'stored', label: 'Already stored by you', min: 0, max: 10, step: 0.5, value: 0, unit: 'GiB' },
  ],
  modes: [
    { id: 'resume', label: 'Back on the same day' },
    { id: 'late', label: 'Back after two days' },
    { id: 'damaged', label: 'Back, last part is damaged' },
  ],

  /**
   * @param {{size:number, sent:number, stored:number}} p Clean slider values.
   * @param {string} mode 'resume', 'late' (the 24 hours are over) or 'damaged' (the last part arrives changed once).
   */
  model(p, mode) {
    const late = mode === 'late';
    const damaged = mode === 'damaged';
    const storedMib = p.stored * 1024;
    const tooLarge = p.size > MAX_FILE_MIB; // Create: req.Size > MaxFileBytes
    const noRoom = !tooLarge && storedMib + p.size > QUOTA_MIB; // Create: used + staged + size > OwnerQuotaBytes
    const refused = tooLarge || noRoom;
    const parts = Math.ceil(p.size / PART_MIB); // Create: (size + part - 1) / part
    const lastPart = p.size - (parts - 1) * PART_MIB; // ExpectedPartSize of the last part
    const before = Math.min(p.sent, p.size);
    const allSent = before >= p.size;
    // In the case 'damaged' the last part arrives changed the first time. If everything was sent before the
    // break, that happened before the break, so the last part is one of the missing parts afterwards.
    const damagedEarly = damaged && allSent;
    // PutPart keeps a part only when all its bytes arrived; the last part may be shorter than 8 MiB.
    const keptParts = allSent ? parts - (damagedEarly ? 1 : 0) : Math.floor(before / PART_MIB);
    const keptMib = allSent && !damagedEarly ? p.size : keptParts * PART_MIB;
    // getOwnedLocked: after ExpiresAt the upload is not found any more, so it starts from zero.
    const usable = late ? 0 : keptMib;
    const again = p.size - usable;
    const extra = damaged && !damagedEarly ? lastPart : 0;
    const total = refused ? 0 : before + again + extra;
    const waste = refused ? 0 : total - p.size;
    const notReached = 'Not reached. The gateway refused before the first part.';

    return {
      metric: { label: 'Sent in all', value: total, unit: 'MiB', limit: null },
      steps: [
        {
          title: 'Announce the file first',
          text: tooLarge
            ? `The file is larger than ${MAX_FILE_MIB} MiB, which is 1 GiB. The gateway says no before any data is sent.`
            : (noRoom
              ? 'This file would take you over your 10 GiB of storage. The gateway says no before any data is sent.'
              : `You tell the gateway the name, the size and the checksum of the file. It answers with an id for this upload and with the size of the parts.`),
          node: 0,
          state: refused ? 'bad' : 'ok',
          kv: [
            ['File', `${p.size} MiB`, tooLarge ? 'bad' : undefined],
            ['Stored before', `${p.stored} of 10 GiB`, noRoom ? 'bad' : undefined],
            ['Parts', refused ? 'none' : `${parts}`, refused ? 'bad' : 'hot'],
          ],
        },
        {
          title: 'Send the parts until the line breaks',
          text: refused
            ? notReached
            : (allSent && !damagedEarly
              ? 'All parts arrived before the break. Only the last call was missing, the one that says the upload is finished.'
              : `${before} MiB went out before the break, one part after the other. The gateway keeps ${count(keptParts, 'whole part')}. ${damagedEarly ? 'The last part arrived with a wrong checksum, so it is thrown away.' : 'A part that was cut off in the middle is thrown away.'}`),
          node: 1,
          state: refused ? 'bad' : (allSent && !damagedEarly ? 'ok' : 'warn'),
          kv: refused ? [['Sent', '0 MiB']] : [['Sent', `${before} MiB`], ['Kept', `${keptMib} MiB`, 'good'], ['Thrown away', `${before - keptMib} MiB`, before > keptMib ? 'warn' : 'good']],
        },
        {
          title: late ? 'Come back too late' : 'Come back and ask what is missing',
          text: refused
            ? notReached
            : (late
              ? 'An unfinished upload is kept for 24 hours. After that the gateway deletes the parts and does not know the upload any more. You start again from the first part.'
              : 'The gateway lists the parts it has. You send only the others. A part that is sent twice with the same checksum does no harm.'),
          node: 2,
          state: refused ? 'bad' : (late ? 'warn' : 'ok'),
          kv: refused ? [['Still to send', 'nothing']] : [['Parts it still has', late ? '0' : `${keptParts}`, late ? 'warn' : 'good'], ['Still to send', `${again} MiB`, 'hot']],
        },
        {
          title: refused ? 'No file is stored' : (damaged ? 'One part has the wrong checksum' : 'Check the file and store it'),
          text: refused
            ? notReached
            : (damaged
              ? `The last part did not match its checksum, so the gateway did not keep it. You send these ${lastPart} MiB again. Then all parts are joined and the checksum of the whole file is tested.`
              : 'All parts are there. The gateway joins them and tests the checksum of the whole file. Only then does the file count as stored.'),
          node: 3,
          state: refused ? 'bad' : (damaged ? 'warn' : 'ok'),
          kv: refused
            ? [['Sent in all', '0 MiB', 'bad']]
            : [['File', `${p.size} MiB`], ['Sent twice', `${waste} MiB`, waste > 0 ? 'warn' : 'good'], ['Sent in all', `${total} MiB`, 'hot']],
          meter: {
            title: 'Data on the line',
            total: Math.max(1, total),
            parts: [
              { value: refused ? 0 : p.size, cls: 'ok' },
              { value: waste, cls: 'warn' },
            ],
            left: refused ? 'Nothing sent' : `File ${p.size} MiB`,
            right: refused ? '' : `Extra ${waste} MiB`,
          },
        },
      ],
    };
  },

  // Worked by hand from Create, PutPart, ExpectedPartSize and getOwnedLocked.
  // 1. 100 MiB, 30 sent, back the same day: 30 / 8 = 3 whole parts, 24 MiB kept, 6 thrown away.
  //    Still to send 100 - 24 = 76. In all 30 + 76 = 106.
  // 2. The same, back after two days: nothing is left, so 30 + 100 = 130.
  // 3. The same day, last part damaged: 13 parts, the last one is 100 - 12 x 8 = 4 MiB. 106 + 4 = 110.
  // 4. 1025 MiB: more than 1024, refused before any data. 0.
  // 5. 100 MiB with 10 GiB stored: 10240 + 100 > 10240, refused. 0.
  // 6. 100 MiB, all sent before the break: 13 parts kept, nothing left to send. 100.
  // 7. The same, but the last part (4 MiB) arrived changed: 12 parts kept, 4 MiB to send again. 100 + 4 = 104.
  checks: [
    { params: { size: 100, sent: 30, stored: 0 }, mode: 'resume', metric: 106, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { size: 100, sent: 30, stored: 0 }, mode: 'late', metric: 130, states: ['ok', 'warn', 'warn', 'ok'] },
    { params: { size: 100, sent: 30, stored: 0 }, mode: 'damaged', metric: 110, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { size: 1025, sent: 30, stored: 0 }, mode: 'resume', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { size: 100, sent: 30, stored: 10 }, mode: 'resume', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { size: 100, sent: 100, stored: 0 }, mode: 'resume', metric: 100, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 100, sent: 100, stored: 0 }, mode: 'damaged', metric: 104, states: ['ok', 'warn', 'ok', 'warn'] },
  ],
};
