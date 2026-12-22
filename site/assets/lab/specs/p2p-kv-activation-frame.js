/**
 * File: site/assets/lab/specs/p2p-kv-activation-frame.js
 * Purpose: Visual Lab spec for the frame that carries half-finished model results between two machines. It
 *          follows `encode_activation`, `seal_message`, `StageHead::step` and `decode_activation` in
 *          P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp: how big the frame is, and which checks the
 *          receiving machine runs, in the order of the code.
 * Inputs:  slider values (positions in the frame, numbers for each position, positions already done) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers, largest product 320 x 16384 x 4, far below the exact
 *           integer range (CWE-190); text only (CWE-79); no loops (CWE-400).
 * Source of every constant: `StageLimits` in include/p2pgpu/stage_protocol.hpp sets `max_tokens_per_frame` =
 *          256, `max_ctx` = 2048 and `max_embd` = 16384. `encode_activation` writes three 4-byte numbers (12
 *          bytes) and then 4 bytes for each value. `kSig` = 64 bytes in stage_protocol.cpp. `kHeaderSize` = 32
 *          bytes in include/p2pgpu/framing.hpp. `n_ctx` = 512 is the default of --n-ctx in stage_worker.hpp and
 *          stage_head.hpp. Slider positions are the reader's own examples.
 */

/** StageLimits.max_tokens_per_frame: positions one frame may carry. */
const MAX_TOKENS = 256;
/** StageLimits.max_ctx: positions one session may hold. */
const MAX_CTX = 2048;
/** StageWorkerOptions.n_ctx and StageHeadOptions.n_ctx: default of --n-ctx, the program's own limit on positions. */
const DEFAULT_N_CTX = 512;
/** StageLimits.max_embd: numbers for one position. The slider stops here, so this check always passes. */
const MAX_EMBD = 16384;
/** encode_activation: n_past, n_tokens and n_embd, 4 bytes each. */
const BODY_HEADER = 12;
/** encode_activation: every value is a 32-bit floating-point number. */
const BYTES_PER_VALUE = 4;
/** kSig: length of the signature that seal_message adds. */
const SIGNATURE = 64;
/** kHeaderSize: length of the frame header (magic number, sizes, sequence number, checksum). */
const FRAME_HEADER = 32;

/** Writes a whole number with commas, for example 1048684 as "1,048,684". */
const n = (v) => v.toLocaleString('en-US');

export default {
  id: 'p2p-kv-activation-frame',
  title: 'The frame that carries results between two model halves',
  summary: 'A model can be split so one machine runs the first layers and another runs the rest. After its layers, the first machine sends a list of numbers for each piece of text. The frame is signed, limited in size, and checked before the second machine uses it.',
  status: 'opt-in',
  statusNote: 'Off by default. Used only when a model is split in two, for example by p2pshard, p2psplit or GATEWAY_HEAD_DRIVER=on. The C++ programs need the build option -DP2PGPU_WITH_LLAMA=ON.',
  sources: [
    { path: 'P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp', symbols: ['encode_activation', 'decode_activation', 'seal_message', 'open_message', 'StageHead', 'StageServer', 'kSig'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/stage_protocol.hpp', symbols: ['StageLimits', 'max_tokens_per_frame', 'max_ctx', 'max_embd'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/framing.hpp', symbols: ['kHeaderSize', 'kMagic', 'crc32'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/stage_worker.hpp', symbols: ['n_ctx'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/include/p2pgpu/stage_head.hpp', symbols: ['n_ctx'] },
  ],
  formula: 'frame bytes = 32 header + 12 shape + positions × width × 4 + 64 signature;  allowed: positions 1 to 256, done + positions ≤ 2048, exact length, every value finite',
  archetype: 'pipeline',
  nodes: ['First machine', 'Signed frame', 'Checks', 'Second machine'],
  controls: [
    { id: 'tokens', label: 'Positions in the frame', min: 1, max: 320, step: 1, value: 64, unit: 'positions' },
    { id: 'width', label: 'Numbers per position', min: 256, max: MAX_EMBD, step: 256, value: 1024, unit: 'numbers' },
    { id: 'past', label: 'Positions already done', min: 0, max: 2048, step: 64, value: 0, unit: 'positions' },
  ],
  modes: [
    { id: 'normal', label: 'Normal frame' },
    { id: 'short', label: 'One number is missing' },
    { id: 'notfinite', label: 'One value is not a number' },
  ],

  /**
   * @param {{tokens:number, width:number, past:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'normal', 'short' (the signed body lacks its last value) or 'notfinite'.
   */
  model(p, mode) {
    const short = mode === 'short';
    // StageHead::step refuses more than max_tokens_per_frame before it computes or sends anything.
    const sent = p.tokens <= MAX_TOKENS;
    const promised = p.tokens * p.width;
    const values = promised - (short ? 1 : 0);
    const valueBytes = values * BYTES_PER_VALUE;
    const fixed = FRAME_HEADER + BODY_HEADER + SIGNATURE;
    const frame = sent ? fixed + valueBytes : 0;

    // decode_activation, in the order of the code. The first failed check ends it.
    let reason = '';
    if (!sent) reason = 'too many positions';
    else if (p.past > MAX_CTX || p.tokens > MAX_CTX - p.past) reason = 'the session would be too long';
    else if (short) reason = 'the length does not match the shape';
    else if (mode === 'notfinite') reason = 'a value is not a finite number';
    const passed = reason === '';
    // GgmlStageExecutor::run_slot and serve_session also refuse past the program's own --n-ctx. It is an option, so
    // the lab shows the value a run would need instead of refusing.
    const total = p.past + p.tokens;

    let checkText;
    if (!sent) checkText = `Nothing arrives, because the first machine already refused. The second machine has the same limit of ${MAX_TOKENS} positions and would refuse such a frame too.`;
    else if (passed) checkText = 'The checksum, the frame number and the signature are checked first. Then the shape, the length of the session, the exact number of bytes, and every single value. All of them pass.';
    else if (reason.startsWith('the session')) checkText = `${n(p.past)} positions are done and ${n(p.tokens)} more would pass the limit of ${n(MAX_CTX)}. In a normal run the first machine refuses such a long text before it sends anything.`;
    else if (short) checkText = 'The signature is good, but the body is 4 bytes shorter than its own shape says. The frame is refused before any value is read.';
    else checkText = 'The signature and the length are good, but one value is infinite or not a number. It could spoil every later result, so the frame is refused.';

    const steps = [
      {
        title: 'The first machine runs its layers',
        text: sent
          ? `It ends with ${n(p.width)} numbers for ${p.tokens === 1 ? 'the one position' : `each of the ${n(p.tokens)} positions`}. A position is one token, a short piece of text. One frame carries at most ${MAX_TOKENS} positions, so a long prompt is sent in several frames.`
          : `${n(p.tokens)} positions are more than the ${MAX_TOKENS} one frame may carry. The first machine refuses the step. A normal run never does this, because it cuts a long prompt into parts first.`,
        node: 0,
        state: sent ? 'ok' : 'bad',
        kv: [['Positions', `${n(p.tokens)} of at most ${MAX_TOKENS}`, sent ? 'good' : 'bad'], ['Numbers to send', n(promised)]],
      },
      {
        title: 'The numbers are packed and signed',
        text: sent
          ? 'Each number is a 32-bit value of 4 bytes. The frame also holds the shape, a signature that proves who sent it, and a header with a checksum. Optional compression is off here.'
          : 'No frame is built, so nothing is sent.',
        node: 1,
        state: sent ? 'ok' : 'bad',
        kv: sent
          ? [['Numbers', `${n(valueBytes)} bytes`], ['Shape', `${BODY_HEADER} bytes`], ['Signature', `${SIGNATURE} bytes`], ['Frame header', `${FRAME_HEADER} bytes`], ['Whole frame', `${n(frame)} bytes`, 'hot']]
          : [['Whole frame', 'not sent', 'bad']],
      },
      {
        title: 'The second machine checks the frame',
        text: checkText,
        node: 2,
        state: passed ? 'ok' : 'bad',
        kv: [['Result', passed ? 'accepted' : 'refused', passed ? 'good' : 'bad'], ['Reason', passed ? 'every check passed' : reason, passed ? 'good' : 'bad'], ...(sent && total <= MAX_CTX ? [['--n-ctx must allow', `${n(total)} positions, default ${DEFAULT_N_CTX}`, total <= DEFAULT_N_CTX ? 'good' : 'warn']] : [])],
        meter: {
          title: 'Positions in this session',
          total: Math.max(MAX_CTX, total),
          parts: [
            { value: p.past, cls: 'used' },
            { value: p.tokens, cls: passed ? 'ok' : 'over' },
          ],
          marks: [{ value: MAX_CTX }],
          left: `${n(p.past)} done, ${n(p.tokens)} in this frame`,
          right: `Limit ${n(MAX_CTX)}`,
        },
      },
      {
        title: 'The second machine runs the last layers',
        text: passed
          ? 'It runs its own layers on these numbers and sends back one small signed answer with the next token. Each machine keeps its own memory of the text so far. That memory never crosses the network.'
          : 'Nothing is computed from this frame. The run stops with an error. It does not go on with bad or missing numbers.',
        node: 3,
        state: passed ? 'ok' : 'bad',
        kv: [['Positions done after this', passed ? n(total) : `still ${n(p.past)}`, passed ? 'good' : 'bad']],
      },
    ];
    return { metric: { label: 'Size of the frame', value: frame, unit: 'bytes' }, steps };
  },

  // Worked by hand. The fixed part is 32 + 12 + 64 = 108 bytes.
  // 1. 1 position of 1024 numbers: 1024 x 4 = 4,096. 4,096 + 108 = 4,204 bytes. All checks pass.
  // 2. 256 positions of 1024 numbers: 262,144 x 4 = 1,048,576. Plus 108 = 1,048,684 bytes. 256 is still allowed.
  // 3. 300 positions: more than 256, refused by the first machine, 0 bytes sent.
  // 4. 64 positions of 1024 with 2048 done: 65,536 x 4 = 262,144, plus 108 = 262,252 bytes. 64 > 2048 - 2048, so
  //    the second machine refuses.
  // 5. 1 position of 1024 with the last number missing: 1,023 x 4 = 4,092, plus 108 = 4,200 bytes. The shape
  //    says 4,096 bytes of numbers, so the length check refuses it.
  // 6. 1 position of 1024 with one value that is not finite: 4,204 bytes arrive and the last check refuses them.
  checks: [
    { params: { tokens: 1, width: 1024, past: 0 }, mode: 'normal', metric: 4204, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { tokens: 256, width: 1024, past: 0 }, mode: 'normal', metric: 1048684, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { tokens: 300, width: 1024, past: 0 }, mode: 'normal', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { tokens: 64, width: 1024, past: 2048 }, mode: 'normal', metric: 262252, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { tokens: 1, width: 1024, past: 0 }, mode: 'short', metric: 4200, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { tokens: 1, width: 1024, past: 0 }, mode: 'notfinite', metric: 4204, states: ['ok', 'ok', 'bad', 'bad'] },
  ],
};
