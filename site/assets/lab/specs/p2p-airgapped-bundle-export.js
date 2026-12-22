/**
 * File: site/assets/lab/specs/p2p-airgapped-bundle-export.js
 * Purpose: Visual Lab spec for bringing a signed package into a node from two local files. It follows
 *          `ImportCAR`, `Write` and `Missing` in P2P-AI-Nodes/Go/sharestore/sharestore.go and the commands
 *          `p2pshare import` and `p2pshare check` in P2P-AI-Nodes/Go/cmd/p2pshare/main.go. Both commands work on
 *          files only; neither opens a network connection.
 * Inputs:  slider values (package size, store limit, space already used) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           no loops (CWE-400).
 * Source of every constant: main.go sets defaultStoreBytes 20,000,000,000 (the default of --max-bytes).
 *          filecid.go cuts a file into blocks of fileChunk = 262,144 bytes. sharepkg.go sets MaxManifest to
 *          256 * 1024 bytes. The package size has no default in the code; its start value is only an example.
 *          The lab treats the package as one file. It leaves out the few small index blocks that tie the content
 *          blocks together, so its block count is close to the real one, not exact.
 */

const GB = 1e9; // bytes; main.go counts the store limit in decimal bytes
const BLOCK = 262144; // filecid.go fileChunk: bytes in one block of a file
const DEFAULT_LIMIT_GB = 20; // main.go defaultStoreBytes = 20_000_000_000
const MAX_LIST_KIB = 256; // sharepkg.go MaxManifest = 256 * 1024

/** Same number format everywhere: 12345 becomes "12,345". */
const group = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ',');

export default {
  id: 'p2p-airgapped-bundle-export',
  title: 'Bringing in a signed package from files, without a network',
  summary: 'A shared package is two files: the content, cut into small blocks, and a signed list that names it. You can carry both on any disk. One command checks every block and stores it. A second command checks the signature and says whether the package is complete.',
  status: 'experimental',
  statusNote: 'Part of community sharing, which its documentation calls experimental. Nothing runs until you use the separate command: "p2pshare import", then "p2pshare check".',
  sources: [
    { path: 'P2P-AI-Nodes/Go/sharestore/sharestore.go', symbols: ['ImportCAR', 'Write', 'Verify', 'Missing', 'ReadLimits', 'CID'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2pshare/main.go', symbols: ['importCmd', 'check', 'readManifest', 'defaultStoreBytes'] },
    { path: 'P2P-AI-Nodes/Go/sharestore/filecid.go', symbols: ['fileChunk'] },
    { path: 'P2P-AI-Nodes/Go/sharepkg/sharepkg.go', symbols: ['VerifyManifest', 'MaxManifest'] },
  ],
  formula: 'accept a block if SHA-256(block) matches its name;  store it if used + block ≤ limit, else stop;  complete if the signature is good and no block of the package is missing',
  archetype: 'tiers',
  nodes: ['Two package files', 'Check each block', 'Block store', 'Signed list'],
  controls: [
    { id: 'size', label: 'Package size', min: 1, max: 40, step: 1, value: 5, unit: 'GB' },
    { id: 'limit', label: 'Store limit (--max-bytes)', min: 1, max: 40, step: 1, value: DEFAULT_LIMIT_GB, unit: 'GB' },
    { id: 'used', label: 'Already in the store', min: 0, max: 40, step: 1, value: 0, unit: 'GB' },
  ],
  modes: [
    { id: 'intact', label: 'Files arrive undamaged' },
    { id: 'damaged', label: 'One block is damaged' },
    { id: 'left-out', label: 'One block was left out' },
  ],

  /**
   * @param {{size:number, limit:number, used:number}} p Clean slider values (whole GB).
   * @param {string} mode 'intact', 'damaged' (the block halfway through the file) or 'left-out' (one block is not
   *        in the file at all).
   */
  model(p, mode) {
    const blocks = Math.ceil(p.size * GB / BLOCK);
    const inFile = mode === 'left-out' ? blocks - 1 : blocks;
    // Write: refuse when used + block would pass the limit. A package that fits as a whole always fits.
    const free = Math.max(0, p.limit - p.used) * GB;
    const fits = p.size * GB <= free ? blocks : Math.floor(free / BLOCK);
    // ImportCAR checks a block's name before it looks for room, so a damaged block stops the import first.
    const damagedAt = Math.floor(blocks / 2); // 0-based: this many blocks come before the damaged one
    const last = mode === 'damaged' ? damagedAt : inFile;
    const stored = Math.min(last, fits);
    const full = fits < last;
    const broken = mode === 'damaged' && !full;
    const storedGb = stored === blocks ? p.size : Math.min(p.size, stored * BLOCK / GB);
    const complete = stored === blocks;
    // Both limits are the same number. With an empty store the whole-file limit is the one that trips.
    const fullWord = p.used > 0 ? 'store_full' : 'too_big';

    // Missing walks from the root block, the one the signed list names, and follows the links it finds.
    let listText = 'The signature is good. The list names the first block, and from there the check found every other block in the store. The package is complete, so this node can offer it to others.';
    if (full) listText = 'The signature can still be good, but blocks are missing, so the answer is "complete: false". The blocks that were stored stay. A new import needs more free room or a higher --max-bytes.';
    else if (broken) listText = 'The signature can still be good, but blocks are missing, so the answer is "complete: false". The blocks that were stored stay, so a new import with a good file does not write them again.';
    else if (!complete) listText = 'The import raised no error, because every block in the file was fine. Only this check finds that a block is missing. The answer is "complete: false".';

    return {
      metric: { label: 'Stored from this package', value: storedGb, unit: 'GB', limit: p.size },
      steps: [
        {
          title: 'Two files arrive on a disk',
          text: `content.car holds the package in blocks of ${group(BLOCK)} bytes. manifest.json is the signed list, ${MAX_LIST_KIB} KiB at most. The two commands work on local files and use no network. This lab leaves out a few small index blocks.`,
          node: 0,
          state: 'ok',
          kv: [['Package size', `${p.size} GB`], ['Blocks, about', group(blocks)]],
        },
        {
          title: 'Every block is checked against its name',
          text: broken
            ? `The name of a block is made from its content (a SHA-256 checksum). Block ${group(damagedAt + 1)} does not match its name, so the import stops with "bad_block". The damaged block is not stored.`
            : 'The name of a block is made from its content (a SHA-256 checksum). Any change to a block gives another name. Every block that was read matches its name.',
          node: 1,
          state: broken ? 'bad' : 'ok',
          kv: [['Accepted', group(stored), broken ? 'warn' : 'good'], ['Stopped by a bad block', broken ? 'yes' : 'no', broken ? 'bad' : 'good']],
        },
        {
          title: 'The store must have room',
          text: full
            ? `The next block would pass the limit of ${p.limit} GB, so the import stops with "${fullWord}". The blocks stored before that stay.`
            : `The store may hold ${p.limit} GB. The limit is checked before each block is written. Every block that was accepted had room.`,
          node: 2,
          state: full ? 'bad' : 'ok',
          kv: [['Already in the store', `${p.used} GB`], ['Added', `${storedGb.toFixed(2)} GB`], ['Limit', `${p.limit} GB`, full ? 'bad' : 'good']],
          meter: {
            title: 'Block store',
            total: Math.max(p.limit, p.used + storedGb),
            parts: [
              { value: p.used, cls: 'dim' },
              { value: storedGb, cls: full ? 'warn' : 'ok' },
            ],
            marks: [{ value: p.limit }],
            left: `In use ${(p.used + storedGb).toFixed(2)} GB`,
            right: `Limit ${p.limit} GB`,
          },
        },
        {
          title: 'The signed list says whether it is complete',
          text: listText,
          node: 3,
          state: complete ? 'ok' : 'bad',
          kv: [['Blocks in the store', `${group(stored)} of ${group(blocks)}`, complete ? 'good' : 'bad'], ['Complete', complete ? 'yes' : 'no', complete ? 'good' : 'bad'], ['Signature proves', 'the list was not changed']],
        },
      ],
    };
  },

  // Worked by hand from ImportCAR, Write and Missing. 1 GB is 1,000,000,000 bytes and a block is 262,144 bytes.
  // 1. 5 GB into an empty 20 GB store: everything fits. 5 GB.
  // 2. 5 GB is 19,074 blocks (5,000,000,000 / 262,144 = 19,073.5, rounded up). The damaged block has 9,537 blocks
  //    before it. 9,537 x 262,144 = 2,500,067,328 bytes, about 2.5 GB.
  // 3. 12 GB with 15 of 20 GB used: 5 GB are free, 19,073 whole blocks = 4,999,872,512 bytes, about 5 GB.
  // 4. 5 GB with one block left out: 19,073 blocks are stored, about 5 GB, but the check says it is not complete.
  // 5. 20 GB into an empty 20 GB store: exactly the limit, which is allowed. 20 GB.
  // 6. Nothing is free (20 of 20 GB used): 0 GB, and the damaged block is never reached.
  checks: [
    { params: { size: 5, limit: 20, used: 0 }, mode: 'intact', metric: 5, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 5, limit: 20, used: 0 }, mode: 'damaged', metric: 2.5, states: ['ok', 'bad', 'ok', 'bad'] },
    { params: { size: 12, limit: 20, used: 15 }, mode: 'intact', metric: 5, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { size: 5, limit: 20, used: 0 }, mode: 'left-out', metric: 5, states: ['ok', 'ok', 'ok', 'bad'] },
    { params: { size: 20, limit: 20, used: 0 }, mode: 'intact', metric: 20, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 5, limit: 20, used: 20 }, mode: 'damaged', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
  ],
};
