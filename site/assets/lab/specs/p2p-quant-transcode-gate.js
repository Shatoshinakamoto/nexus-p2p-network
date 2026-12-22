/**
 * File: site/assets/lab/specs/p2p-quant-transcode-gate.js
 * Purpose: Visual Lab spec for the size check of packed model weights. It follows `gguf_type_block`,
 *          `gguf_tensor_byte_size` and the end-of-file check of `GGUFFile::parse` in
 *          P2P-AI-Distributed/CPP/runtime/src/gguf.cpp, which run before a stage loads a model file.
 * Inputs:  slider values (numbers in a row, rows, room left in the file) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: whole-number arithmetic on bounded values, largest product 4096 x 4096 x 2, far below the exact
 *           integer range (CWE-190); text only (CWE-79); no loops (CWE-400).
 * Source of every constant: `gguf_type_block` in gguf.cpp gives the numbers and bytes of one block: F16 {1, 2},
 *          Q8_0 {32, 34}, Q4_K {256, 144}. Slider positions are the reader's own examples.
 */

/** gguf_type_block: `nums` numbers are stored together in `bytes` bytes. */
const TYPES = {
  f16: { name: 'F16', nums: 1, bytes: 2 },
  q80: { name: 'Q8_0', nums: 32, bytes: 34 },
  q4k: { name: 'Q4_K', nums: 256, bytes: 144 },
};

/** Writes a whole number with commas, for example 2048000 as "2,048,000". */
const n = (v) => v.toLocaleString('en-US');

export default {
  id: 'p2p-quant-transcode-gate',
  title: 'Checking packed weights before a model loads',
  summary: 'The weights of a model are tables of numbers. To save space they are often packed in blocks. Before a machine loads its part of a model, the code works out how many bytes each table must take. A table that does not fit whole blocks, or runs past the end of the file, is refused.',
  status: 'opt-in',
  statusNote: 'Off by default. Runs when p2p_stage_head, p2p_stage_worker or infer_cli loads a model file. Loading needs the build option -DP2PGPU_WITH_LLAMA=ON. The check itself has no off switch.',
  sources: [
    { path: 'P2P-AI-Distributed/CPP/runtime/src/gguf.cpp', symbols: ['gguf_type_block', 'gguf_tensor_byte_size', 'GGUFFile', 'parse', 'file_size_', 'byte_size'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/gguf.hpp', symbols: ['GGUFType', 'F16', 'Q8_0', 'Q4_K'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/src/gguf_inference.cpp', symbols: ['validate_gguf_for_inference'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/src/ggml_stage.cpp', symbols: ['GgmlStageExecutor', 'validate_gguf_for_inference'] },
  ],
  formula: 'row length must divide by the block size;  bytes = row length × rows ÷ numbers in a block × bytes in a block;  bytes ≤ room left in the file',
  archetype: 'matrix',
  nodes: ['Table in the file', 'Whole blocks', 'Bytes needed', 'Load or refuse'],
  controls: [
    { id: 'row', label: 'Numbers in one row', min: 16, max: 4096, step: 16, value: 1024, unit: 'numbers' },
    { id: 'rows', label: 'Rows', min: 8, max: 4096, step: 8, value: 1000, unit: 'rows' },
    { id: 'room', label: 'Room left in the file', min: 0, max: 32768, step: 64, value: 2048, unit: 'KiB' },
  ],
  modes: [
    { id: 'f16', label: 'F16, not packed' },
    { id: 'q80', label: 'Q8_0, blocks of 32' },
    { id: 'q4k', label: 'Q4_K, blocks of 256' },
  ],

  /**
   * @param {{row:number, rows:number, room:number}} p Clean slider values; room is in KiB (1,024 bytes).
   * @param {string} mode 'f16', 'q80' or 'q4k': how the numbers of this table are stored.
   */
  model(p, mode) {
    const t = TYPES[mode] ?? TYPES.f16;
    // gguf_tensor_byte_size: rows are packed along the first dimension, so a row must hold whole blocks.
    const rest = p.row % t.nums;
    const aligned = rest === 0;
    const blocks = aligned ? (p.row * p.rows) / t.nums : 0;
    const bytes = blocks * t.bytes;
    // GGUFFile::parse: the end of the table must not lie past the end of the file.
    const room = p.room * 1024;
    const inside = bytes <= room;
    const loads = aligned && inside;

    return {
      metric: { label: 'Bytes the table needs', value: bytes, unit: 'bytes' },
      steps: [
        {
          title: 'The file lists a table of weights',
          text: `The model file uses the GGUF format. For each table it states the type and the size. Here the type is ${t.name} and the table has ${n(p.rows)} rows of ${n(p.row)} numbers. The file could be damaged, so this is checked.`,
          node: 0,
          state: 'ok',
          kv: [['Type', t.name], ['Numbers in the table', n(p.row * p.rows)]],
        },
        {
          title: 'A row must hold whole blocks',
          text: t.nums === 1
            ? 'F16 stores each number by itself in 2 bytes. There are no blocks, so every row length fits.'
            : aligned
              ? `${t.name} packs ${t.nums} numbers together in ${t.bytes} bytes. ${n(p.row)} divides by ${t.nums} with nothing left over.`
              : `${t.name} packs ${t.nums} numbers together in ${t.bytes} bytes. ${n(p.row)} numbers leave ${rest} over, and no block can hold them. The file is refused here.`,
          node: 1,
          state: aligned ? 'ok' : 'bad',
          kv: [['Numbers in one block', `${t.nums}`], ['Bytes in one block', `${t.bytes}`], ['Left over in a row', `${rest}`, aligned ? 'good' : 'bad']],
        },
        {
          title: 'The table must end inside the file',
          text: !aligned
            ? 'The size cannot be worked out, because the blocks do not fit.'
            : inside
              ? `${n(blocks)} blocks of ${t.bytes} bytes make ${n(bytes)} bytes. The file has room for them.`
              : `${n(blocks)} blocks of ${t.bytes} bytes make ${n(bytes)} bytes. That runs past the end of the file. Reading it would read data that is not there, so the file is refused.`,
          node: 2,
          state: loads ? 'ok' : 'bad',
          kv: [['Bytes needed', aligned ? n(bytes) : 'not known', aligned ? 'hot' : 'bad'], ['Bytes left in the file', n(room), loads ? 'good' : 'bad']],
          meter: {
            title: 'Room in the file',
            total: Math.max(room, bytes, 1),
            parts: [
              { value: Math.min(bytes, room), cls: 'ok' },
              { value: Math.max(0, bytes - room), cls: 'over' },
              { value: Math.max(0, room - bytes), cls: 'dim' },
            ],
            left: `Needs ${n(bytes)} bytes`,
            right: `Room ${n(room)} bytes`,
          },
        },
        {
          title: loads ? 'The stage may load the file' : 'The stage does not start',
          text: loads
            ? 'This table passed. Every other table in the file gets the same check. The weights stay packed as they are. They are read from the local file and are not sent to the other machine.'
            : 'One bad table is enough to refuse the whole file. The program stops with an error before it loads any weights.',
          node: 3,
          state: loads ? 'ok' : 'bad',
          kv: [['Result', loads ? 'passed' : 'refused', loads ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from gguf_tensor_byte_size. 2048 KiB is 2,097,152 bytes.
  // 1. F16, 1000 rows of 1024: 1,024,000 numbers x 2 bytes = 2,048,000. It fits in 2,097,152.
  // 2. Q8_0, same table: 1,024,000 / 32 = 32,000 blocks x 34 = 1,088,000. It fits.
  // 3. Q4_K, same table: 1,024,000 / 256 = 4,000 blocks x 144 = 576,000. With 512 KiB (524,288 bytes) left it
  //    runs past the end of the file.
  // 4. Q4_K, rows of 1120: 1120 = 4 x 256 + 96, so 96 numbers are left over. Refused, no size.
  // 5. Q8_0, 1000 rows of 1120: 1,120,000 / 32 = 35,000 blocks x 34 = 1,190,000. It fits.
  checks: [
    { params: { row: 1024, rows: 1000, room: 2048 }, mode: 'f16', metric: 2048000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { row: 1024, rows: 1000, room: 2048 }, mode: 'q80', metric: 1088000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { row: 1024, rows: 1000, room: 512 }, mode: 'q4k', metric: 576000, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { row: 1120, rows: 1000, room: 2048 }, mode: 'q4k', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { row: 1120, rows: 1000, room: 2048 }, mode: 'q80', metric: 1190000, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
