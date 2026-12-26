/**
 * File: site/assets/lab/specs/p2p-cwe209-error-sanitizer.js
 * Purpose: Visual Lab spec for what a caller of the gateway sees when something fails inside. It follows three
 *          places in P2P-AI-Gateways/Go/internal/gateway: the crash handler of `handle` and `sendErr` (server.go),
 *          `projectErr` (projects_api.go) and `readAnswer` with `headASCII` (head_driver.go). An inside error
 *          becomes a fixed status, code and sentence. Its own text goes to the gateway's private log or nowhere.
 * Inputs:  slider values (length of the error text, unprintable characters in it) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `readAnswer` accepts a detail of at most 300 bytes from the split-model program
 *          (`atoi(f[3], 300)`). The statuses, codes and sentences are the literal arguments of `newErr` in the
 *          three files. `headASCII` keeps only characters from 0x20 up to 0x7e. The split-model program cuts its
 *          own text at 300 too (`serve_err_message` in P2P-AI-Distributed/CPP/runtime/src/stage_head.cpp).
 * Limits:  the lab shows these three places. A few other handlers add their own error text to an answer, so the words
 *          of the lab claim nothing about every error of the gateway.
 */

/** Largest error detail `readAnswer` reads from the split-model program, in bytes. */
const HEAD_DETAIL_MAX = 300;

/**
 * What the gateway does with one failure.
 * @param {string} mode 'crash', 'head' or 'project'.
 * @param {number} n Length of the error text in characters.
 * @param {number} odd How many of them cannot be printed (never more than n).
 * @returns {{status:number, code:string, message:string, toCaller:number, logged:number}} toCaller and logged count
 *   characters of the error text itself.
 */
function outcome(mode, n, odd) {
  if (mode === 'project') {
    // projectErr, case errProjectInvalid: newErr(400, err.Error(), "invalid_request"). The text passes.
    return { status: 400, code: 'invalid_request', message: '', toCaller: n, logged: 0 };
  }
  if (mode === 'head') {
    if (n > HEAD_DETAIL_MAX) {
      // readAnswer refuses the reply, then crashed("read") stops the program. The text is never read.
      return { status: 502, code: 'head_driver_crashed', message: 'the distributed head failed; the request was not served', toCaller: 0, logged: 0 };
    }
    // headASCII drops what cannot be printed; the rest is logged, never returned. Left out: a text that says the
    // context is full (headContextFull) gets status 400 and another sentence of the gateway, also without the text.
    return { status: 502, code: 'head_driver_error', message: 'the distributed head could not serve this request', toCaller: 0, logged: n - odd };
  }
  // handle: recover() logs fmt.Sprint(rec) and answers newErr(500, "internal error", "internal").
  return { status: 500, code: 'internal', message: 'internal error', toCaller: 0, logged: n };
}

export default {
  id: 'p2p-cwe209-error-sanitizer',
  title: 'What you see when something fails inside the gateway',
  summary: 'An error from inside a program can name files, settings or parts of the system. When the gateway crashes on a request, or the split-model program it started fails, the caller gets only a fixed status, code and sentence. The details go to a private log for the person who runs the gateway.',
  status: 'on',
  statusNote: 'Always on, with no switch. The case with the split-model program can only happen when GATEWAY_HEAD_DRIVER is set to on, which is off by default.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/server.go', symbols: ['apiErr', 'newErr', 'sendErr', 'handle'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/head_driver.go', symbols: ['readAnswer', 'headASCII', 'crashed'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/projects_api.go', symbols: ['projectErr', 'errProjectInvalid', 'errProjectInvalidf'] },
    { path: 'P2P-AI-Distributed/CPP/runtime/src/stage_head.cpp', symbols: ['serve_err_message', 'safe_log'] },
  ],
  formula: 'answer = fixed status + fixed code + fixed sentence;  kept from the caller = whole error text;  only a text the gateway wrote for the caller passes',
  archetype: 'shield',
  nodes: ['Error inside', 'Gateway', 'Private log', 'Caller'],
  controls: [
    { id: 'len', label: 'Length of the error text', min: 40, max: 400, step: 5, value: 120, unit: 'characters' },
    { id: 'odd', label: 'Unprintable among them', min: 0, max: 40, step: 1, value: 5, unit: 'characters' },
  ],
  modes: [
    { id: 'crash', label: 'Crash in the gateway' },
    { id: 'head', label: 'Split-model program fails' },
    { id: 'project', label: 'Mistake in your request' },
  ],

  /**
   * @param {{len:number, odd:number}} p Clean slider values (whole numbers; odd is never above the smallest len).
   * @param {string} mode Which failure happens: 'crash', 'head' or 'project'.
   */
  model(p, mode) {
    const odd = Math.min(p.odd, p.len);
    const r = outcome(mode, p.len, odd);
    const kept = p.len - r.toCaller;
    const own = mode === 'project';
    const tooLong = mode === 'head' && p.len > HEAD_DETAIL_MAX;
    const dropped = own ? 0 : p.len - r.logged;

    return {
      metric: { label: 'Kept from the caller', value: kept, unit: 'characters' },
      steps: [
        {
          title: own ? 'The request itself has a mistake' : 'Something fails inside',
          text: {
            crash: 'A part of the gateway crashes while it works on a request. The crash text can hold details about the inside of the program.',
            head: 'The gateway can start a program that runs one model split over several machines. That program reports an error with its own text.',
            project: 'A person sends files for a project, and two names differ only in upper and lower case. The gateway writes a short text that says so.',
          }[mode],
          node: 0,
          state: own ? 'warn' : 'bad',
          // The project text quotes the caller's file names with Go's %q, so it holds nothing unprintable.
          kv: own
            ? [['Length of the text', `${p.len} characters`]]
            : [['Length of the text', `${p.len} characters`], ['Unprintable among them', `${odd}`]],
        },
        {
          title: 'The gateway picks the answer',
          text: own
            ? 'This text was written for the caller. It is made of fixed sentences and the caller\'s own file names, so it may pass. Any project error the gateway does not know gets the fixed sentence "project operation failed".'
            : `The gateway does not copy the error text. It answers with a sentence that is written in its own code: "${r.message}".`,
          node: 1,
          state: 'ok',
          kv: [['Status', String(r.status), r.status >= 500 ? 'bad' : 'warn'], ['Code', r.code], ['Text comes from', own ? 'the gateway, for this caller' : 'a fixed sentence']],
        },
        {
          title: 'The private log',
          text: own
            ? 'The caller already knows what to fix, so this text needs no log entry of its own.'
            : (tooLong
              ? `The program should cut its text at ${HEAD_DETAIL_MAX} characters, and the gateway accepts no more. A longer text means that something is wrong. The gateway stops the program and logs only that it stopped.`
              : (mode === 'head'
                ? 'The text goes to the log without the characters that cannot be printed, so it cannot fake extra log lines.'
                : 'The crash text goes to the log, next to the id of the request. The caller gets that id too, so the person who runs the gateway can find the entry.')),
          node: 2,
          state: tooLong ? 'warn' : 'ok',
          kv: [['Written to the log', `${r.logged} characters`], ['Left out of the log', `${dropped} characters`, dropped > 0 ? 'warn' : 'good']],
          meter: own ? undefined : { title: 'Error text in the log', total: p.len, parts: [{ value: r.logged, cls: 'ok' }, { value: dropped, cls: 'dim' }], left: `Logged ${r.logged}`, right: `Left out ${dropped}` },
        },
        {
          title: 'What the caller sees',
          text: own
            ? 'The caller reads what is wrong with the request and can fix it. Nothing about the inside of the gateway is in the text.'
            : 'The caller learns that the request failed and gets a code a program can react to. No character of the inside text is in the answer.',
          node: 3,
          state: 'ok',
          kv: [['Error text shown', `${r.toCaller} characters`, 'good'], ['Kept from the caller', `${kept} characters`]],
          meter: { title: 'Error text in the answer', total: p.len, parts: [{ value: r.toCaller, cls: 'accent' }, { value: kept, cls: 'dim' }], left: `Shown ${r.toCaller}`, right: `Kept back ${kept}` },
        },
      ],
    };
  },

  // Worked by hand from the three functions. "Kept" is the length of the error text minus what is copied out.
  // 1. A crash with 120 characters: handle answers "internal error". 120 - 0 = 120 kept, all of it logged.
  // 2. The split-model program sends 300 characters, 5 of them unprintable: 300 is allowed. 300 - 0 = 300 kept,
  //    300 - 5 = 295 logged.
  // 3. It sends 305 characters: 305 > 300, so the reply is refused and nothing of it is logged. 305 kept.
  // 4. A mistake in a project request: err.Error() is the answer. 120 - 120 = 0 kept.
  checks: [
    { params: { len: 120, odd: 5 }, mode: 'crash', metric: 120, states: ['bad', 'ok', 'ok', 'ok'] },
    { params: { len: 300, odd: 5 }, mode: 'head', metric: 300, states: ['bad', 'ok', 'ok', 'ok'] },
    { params: { len: 305, odd: 5 }, mode: 'head', metric: 305, states: ['bad', 'ok', 'warn', 'ok'] },
    { params: { len: 120, odd: 5 }, mode: 'project', metric: 0, states: ['warn', 'ok', 'ok', 'ok'] },
  ],
};
