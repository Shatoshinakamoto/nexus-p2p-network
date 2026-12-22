/**
 * File: site/assets/lab/specs/p2p-artifact-merkle-store.js
 * Purpose: Visual Lab spec for the sharing store, where every block of a file is named by its own SHA-256. It
 *          follows `FileCID` in P2P-AI-Nodes/Go/sharestore/filecid.go (how a file is cut into blocks under one
 *          root) and `ImportCAR`, `Store.Write` and `Missing` in P2P-AI-Nodes/Go/sharestore/sharestore.go (what
 *          is checked, written, skipped and reported).
 * Inputs:  slider values (file size, share of the blocks already stored) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no other files.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           the only loop divides by 174 each turn, so it ends after a few turns (CWE-400).
 * Source of every constant: filecid.go sets `fileChunk` = 262,144 bytes and `fileMaxLinks` = 174.
 *          P2P-AI-Nodes/Go/cmd/p2pshare/main.go sets `defaultStoreBytes` = 20,000,000,000 bytes. The largest
 *          file on the slider (4 GiB) stays below that cap, so `store_full` and `too_big` never happen here.
 */

/** filecid.go `fileChunk`: the size of one piece of a file, in bytes. */
const FILE_CHUNK = 262144;
/** filecid.go `fileMaxLinks`: the most addresses one list block holds. */
const FILE_MAX_LINKS = 174;
const MIB = 1048576;

/** Whole numbers with a thousands comma, the same way the page writes them. */
const num = (v) => v.toLocaleString('en-US');

/**
 * Counts the blocks `FileCID` makes for one file whose pieces are all different.
 * @param {number} mib File size in MiB.
 * @returns {{leaves:number, lists:number, total:number, levels:number}} File pieces, list blocks, both together,
 *          and how many levels of list blocks sit on top of the pieces.
 */
function countBlocks(mib) {
  const leaves = Math.ceil((mib * MIB) / FILE_CHUNK);
  let level = leaves;
  let lists = 0;
  let levels = 0;
  while (level > 1) { // FileCID: group 174 at a time until one root is left
    level = Math.ceil(level / FILE_MAX_LINKS);
    lists += level;
    levels += 1;
  }
  return { leaves, lists, total: leaves + lists, levels };
}

export default {
  id: 'p2p-artifact-merkle-store',
  title: 'A block store that checks every block',
  summary: 'A shared file is cut into blocks. Each block is named by the SHA-256 (a fingerprint) of its own content, and list blocks tie them together under one root. A copied block is stored only if its content matches its name. A block that is already there is not written again.',
  status: 'opt-in',
  statusNote: 'A separate command: "p2pshare import --store DIR --car FILE" copies a package in, and "p2pshare check --store DIR --manifest FILE" counts missing blocks. --max-bytes sets the store limit.',
  sources: [
    { path: 'P2P-AI-Nodes/Go/sharestore/filecid.go', symbols: ['FileCID', 'fileChunk', 'fileMaxLinks', 'joinNodes'] },
    { path: 'P2P-AI-Nodes/Go/sharestore/sharestore.go', symbols: ['Store', 'ImportCAR', 'Write', 'Has', 'Verify', 'Missing', 'bad_block'] },
    { path: 'P2P-AI-Nodes/Go/cmd/p2pshare/main.go', symbols: ['importCmd', 'check', 'defaultStoreBytes'] },
  ],
  formula: 'pieces = size ÷ 256 KiB;  list blocks = ceil(level ÷ 174) for each level until one is left;  new blocks = all blocks − blocks already held;  stop at the first block whose SHA-256 is wrong',
  archetype: 'tree',
  nodes: ['File in blocks', 'Hash check', 'Block store', 'Complete or not'],
  controls: [
    { id: 'size', label: 'File size', min: 8, max: 4096, step: 8, value: 64, unit: 'MiB' },
    { id: 'held', label: 'Blocks already stored', min: 0, max: 100, step: 1, value: 75, unit: '%' },
  ],
  modes: [
    { id: 'intact', label: 'Every block is intact' },
    { id: 'altered', label: 'The last block was changed' },
  ],

  /**
   * @param {{size:number, held:number}} p Clean slider values. The blocks already held are the first ones in the
   *        order of the package, from the root down.
   * @param {string} mode 'intact', or 'altered' (the content of the last block no longer matches its name).
   */
  model(p, mode) {
    const altered = mode === 'altered';
    const b = countBlocks(p.size);
    const held = Math.floor((b.total * p.held) / 100);
    // ImportCAR checks the hash first and stops at a bad block. Write skips blocks the store already has.
    const good = altered ? b.total - 1 : b.total;
    const written = Math.max(0, good - held);
    const missing = b.total - held - written;
    const complete = missing === 0;

    return {
      metric: { label: 'New blocks written', value: written, unit: 'blocks', limit: b.total },
      steps: [
        {
          title: 'The file is cut into blocks',
          text: `A file of ${num(p.size)} MiB makes ${num(b.leaves)} pieces of 256 KiB. Here the package holds only this file and no two pieces are alike. List blocks hold up to ${FILE_MAX_LINKS} addresses each, level by level, until one root is left. The root address stands for the whole file.`,
          node: 0,
          state: 'ok',
          kv: [['File pieces', b.leaves], ['List blocks', b.lists], ['Levels of lists', b.levels], ['All blocks', b.total]],
        },
        {
          title: altered ? 'One block does not match its name' : 'Every block matches its name',
          text: altered
            ? `The SHA-256 of each block is worked out again. ${num(b.total - 1)} blocks match. The last one does not, so the copy stops there with the error bad_block.`
            : 'The SHA-256 of each block is worked out again and compared with the name of the block. All of them match, so all of them may be stored.',
          node: 1,
          state: altered ? 'bad' : 'ok',
          kv: [['Blocks that match', good, 'good'], ['Blocks that do not match', b.total - good, altered ? 'bad' : 'good']],
        },
        {
          title: 'Only new blocks are written',
          text: held > 0
            ? `${num(held)} blocks were already in the store under the same name, so they are not written again. ${num(written)} new blocks are written.`
            : `The store was empty, so every block that matches is written. That is ${num(written)} blocks.`,
          node: 2,
          state: 'ok',
          kv: [['Already stored', held], ['Newly written', written, 'hot']],
          meter: {
            title: 'Blocks of this file',
            total: b.total,
            parts: [{ value: held, cls: 'dim' }, { value: written, cls: 'ok' }, { value: missing, cls: 'over' }],
            left: `Held before ${num(held)}`,
            right: `New ${num(written)}`,
          },
        },
        {
          title: complete ? 'The store has the whole file' : 'The store still lacks a block',
          text: complete
            ? 'The check walks from the root to every block and finds all of them. The file is complete and may be shared with others.'
            : 'The check walks from the root and finds a list that names a block the store does not have. The file is not complete, and the changed block was never stored.',
          node: 3,
          state: complete ? 'ok' : 'bad',
          kv: [['Missing blocks', missing, complete ? 'good' : 'bad'], ['Complete', complete ? 'yes' : 'no', complete ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from FileCID, ImportCAR, Write and Missing.
  // 64 MiB / 256 KiB = 256 pieces. 256 / 174 = 1.47, so 2 list blocks, then 1 root. 256 + 2 + 1 = 259 blocks.
  // 1. 75% held: 259 × 0.75 = 194.25, so 194 blocks are there. 259 − 194 = 65 are written.
  // 2. 8 MiB: 32 pieces and 1 root = 33 blocks. Nothing held, so 33 are written.
  // 3. 1024 MiB: 4096 pieces. 4096 / 174 = 23.5, so 24 lists, then 1 root. 4096 + 24 + 1 = 4121.
  // 4. 64 MiB, nothing held, last block changed: 258 are written, then bad_block. One block is missing.
  // 5. 64 MiB, all held: nothing is written.
  // 6. All held and the last block of the package changed: the copy still stops with bad_block, but the store
  //    already had the good block, so nothing is missing.
  checks: [
    { params: { size: 64, held: 75 }, mode: 'intact', metric: 65, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 8, held: 0 }, mode: 'intact', metric: 33, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 1024, held: 0 }, mode: 'intact', metric: 4121, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 64, held: 0 }, mode: 'altered', metric: 258, states: ['ok', 'bad', 'ok', 'bad'] },
    { params: { size: 64, held: 100 }, mode: 'intact', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { size: 64, held: 100 }, mode: 'altered', metric: 0, states: ['ok', 'bad', 'ok', 'ok'] },
  ],
};
