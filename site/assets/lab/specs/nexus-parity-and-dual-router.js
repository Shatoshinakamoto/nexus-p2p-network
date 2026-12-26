/**
 * File: site/assets/lab/specs/nexus-parity-and-dual-router.js
 * Purpose: Visual Lab spec for the gateway's shortening of long tool output. It follows `rtkCompress` and
 *          `compressToolText` in P2P-AI-Gateways/Go/internal/gateway/routing_rtk.go: repeated lines become one
 *          line and a note, a text over the limit loses its middle, and a text sent twice is kept once.
 * Inputs:  slider values (different text, copies of one line, length limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded whole numbers (CWE-20 handled by the caller); text only (CWE-79);
 *           fixed work for one run, no loop that depends on a slider (CWE-400).
 * Source of every constant: the notes, the rule "3 or more equal lines", the split 6/10 and the smallest length 64
 *          for a repeated text are in routing_rtk.go. `routingRTKDefault` 8000 and `routingRTKMinChars` 1000 are in
 *          routing_setup.go. The text length and the number of copies are examples.
 * What the lab assumes: plain text of one byte per letter without colour codes or spaces at line ends; lines that
 *          differ from their neighbours, then the copies of one line of 79 letters; an earlier message with a
 *          one-digit number.
 */

/** One example line of 79 letters and its line break. */
const LINE = 80;
/** routing_setup.go: routingRTKDefault = 8000 characters for one tool output */
const DEFAULT_LIMIT = 8000;
/** routing_setup.go: routingRTKMinChars = 1000 */
const MIN_LIMIT = 1000;

/** Length of the note "[previous line repeated N more times]" with the line break before it: 37 and N's digits. */
const repeatNote = (n) => 37 + String(n).length;
/** Length of the note "[... N characters of tool output left out by the gateway's RTK ...]" with both line breaks. */
const cutNote = (n) => 68 + String(n).length;
/** Length of "[same text as earlier message N; left out by the gateway's RTK]" when N has one digit. */
const SAME_NOTE = 63;

/**
 * `compressToolText` for the lab's example text, counted in characters.
 * @param {number} text Characters of text in which no line equals the line before it.
 * @param {number} copies How often one more line of 79 letters follows, each time after a line break.
 * @param {number} limit Most characters one tool output may keep.
 * @returns {{folded:number, omitted:number, head:number, tail:number, out:number}} Lengths after each step.
 */
function compress(text, copies, limit) {
  // Three or more equal lines become one line and a note. Two equal lines stay as they are.
  const folded = copies >= 3 ? text + LINE + repeatNote(copies - 1) : text + copies * LINE;
  if (folded <= limit) return { folded, omitted: 0, head: 0, tail: 0, out: folded };
  const head = Math.floor((limit * 6) / 10); // head := maxChars * 6 / 10
  const tail = limit - head;
  const omitted = folded - limit;
  return { folded, omitted, head, tail, out: limit + cutNote(omitted) };
}

export default {
  id: 'nexus-parity-and-dual-router',
  title: 'Shortening long tool output before a model reads it',
  summary: 'An agent sends the output of its tools to the model again on every turn: logs, file lists, search hits. The gateway can shorten that text first. Repeated lines become one line, a very long text loses its middle, and an exact copy of an earlier text in the same request becomes a short note.',
  status: 'opt-in',
  statusNote: 'Off by default. GATEWAY_ROUTING_SETUP_FILE names a setup file with combos (named lists of models). "rtk": true turns this on for requests to that combo ("combo:NAME"). "rtk_max_tool_chars" sets the limit, 1000 to 200000.',
  sources: [
    { path: 'P2P-AI-Gateways/Go/internal/gateway/routing_rtk.go', symbols: ['rtkCompress', 'compressToolText', 'ansiRe', 'utf8Start'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/routing_setup.go', symbols: ['routingRTKDefault', 'routingRTKMinChars', 'routingRTKMaxChars', 'RTKMaxToolChars'] },
    { path: 'P2P-AI-Gateways/Go/internal/gateway/routing_combos.go', symbols: ['rtkCompress', 'RTKMaxToolChars'] },
  ],
  formula: '3 or more equal lines → 1 line + note;  if longer than the limit: first 60 % of the limit + note + last 40 %;  same text as an earlier message → note of 63 characters',
  archetype: 'pipeline',
  nodes: ['Text from the agent', 'Repeated lines', 'Length limit', 'Text for the model'],
  controls: [
    { id: 'text', label: 'Text without repeats', min: 500, max: 40000, step: 500, value: 12000, unit: 'characters' },
    { id: 'copies', label: 'Copies of one more line', min: 0, max: 200, step: 1, value: 50, unit: 'lines' },
    { id: 'limit', label: 'Limit for one output', min: MIN_LIMIT, max: 40000, step: 500, value: DEFAULT_LIMIT, unit: 'characters' },
  ],
  modes: [
    { id: 'once', label: 'Tool output, sent once' },
    { id: 'twice', label: 'Same tool output twice' },
    { id: 'person', label: 'Text written by a person' },
  ],

  /**
   * @param {{text:number, copies:number, limit:number}} p Clean slider values (whole numbers).
   * @param {string} mode 'once', 'twice' (the same output in two messages) or 'person' (a user message).
   */
  model(p, mode) {
    const raw = p.text + p.copies * LINE;
    const person = mode === 'person';
    const twice = mode === 'twice';
    const c = compress(p.text, p.copies, p.limit);
    const before = twice ? 2 * raw : raw;
    // rtkCompress leaves user messages alone. The second equal tool text becomes the 63-character note, because the
    // shortened text is always longer than 64 characters here.
    const sent = person ? raw : (twice ? c.out + SAME_NOTE : c.out);
    const folds = !person && p.copies >= 3;
    const cut = !person && c.omitted > 0;

    return {
      metric: { label: 'Characters sent', value: sent, unit: 'characters' },
      steps: [
        {
          title: person ? 'A person wrote this text' : (twice ? 'The agent sends the same output twice' : 'A tool produced this output'),
          text: person
            ? 'The gateway looks at the role of each message. Text written by a person or by the model is never changed by this rule, however long it is.'
            : 'The gateway looks at the role of each message. This text came from a tool, so it may be shortened. Colour codes and spaces at line ends are removed too. This example has none.',
          node: 0,
          state: 'ok',
          kv: [
            ['Text without repeats', `${p.text} characters`],
            ['Copies of one line', `${p.copies} of 79 letters`],
            ['Messages', twice ? '2' : '1'],
            ['Length before', `${before} characters`],
          ],
        },
        {
          title: person ? 'Repeated lines stay' : (folds ? 'Repeated lines become one' : 'No line repeats often enough'),
          text: person
            ? 'All copies of the line stay in the text.'
            : (folds
              ? `The line stands there ${p.copies} times in a row. The gateway keeps it once and adds a note that it was repeated ${p.copies - 1} more times.`
              : 'Only three or more equal lines in a row are folded into one. Two equal lines stay as they are.'),
          node: 1,
          state: 'ok',
          kv: [
            ['Length before', `${raw} characters`],
            ['Length after', `${person ? raw : c.folded} characters`, folds ? 'good' : ''],
          ],
        },
        {
          title: person ? 'The limit does not apply' : (cut ? 'The middle is left out' : 'The output fits the limit'),
          text: person
            ? 'The limit is for the output of tools only.'
            : (cut
              ? `The text is still longer than ${p.limit} characters. The gateway keeps the first 60 % and the last 40 % of the limit and writes between them how much is missing. The model cannot see the missing part.`
              : `The text is not longer than ${p.limit} characters, so nothing is cut.`),
          node: 2,
          state: cut ? 'warn' : 'ok',
          kv: person
            ? [['Left out', '0 characters', 'good']]
            : (cut
              ? [['Kept from the start', `${c.head} characters`], ['Left out', `${c.omitted} characters`, 'warn'], ['Kept from the end', `${c.tail} characters`], ['Note about the gap', `${cutNote(c.omitted)} characters`]]
              : [['Limit', `${p.limit} characters`], ['Left out', '0 characters', 'good']]),
        },
        {
          title: twice ? 'The second copy becomes a note' : 'What the model gets',
          text: person
            ? 'The model gets the text exactly as it was written.'
            : (twice
              ? 'The gateway compares fingerprints (SHA-256) of the shortened texts. The second one is the same as the first, so only a note of 63 characters with the number of the earlier message is sent.'
              : 'The model gets this text. If the gateway saved any characters, it tells the caller how many in the X-P2P-RTK-Saved header.'),
          node: 3,
          state: cut ? 'warn' : 'ok',
          kv: [
            ['Before', `${before} characters`],
            ['Sent', `${sent} characters`, 'hot'],
            ['Saved', `${before - sent} characters`, before > sent ? 'good' : ''],
          ],
          meter: {
            title: 'Characters before and after',
            total: before,
            parts: [
              { value: sent, cls: 'used' },
              { value: before - sent, cls: 'dim' },
            ],
            left: `Sent ${sent}`,
            right: `Saved ${before - sent}`,
          },
        },
      ],
    };
  },

  // Worked by hand from rtkCompress and compressToolText.
  // The notes without their numbers are 1 + 24 + 12 = 37, 6 + 62 = 68 and 30 + 32 = 62 characters long.
  // 1. 12000 characters and 50 copies: 12000 + 50 x 80 = 16000 before. Folded: 12000 + 80 + 37 + 2 digits of "49" =
  //    12119. Over 8000 by 4119. The gap note has 68 + 4 = 72 characters. 8000 + 72 = 8072.
  // 2. The same output twice: 8072 for the first, 62 + 1 digit = 63 for the second. 8135.
  // 3. The same text from a person: nothing changes, 16000.
  // 4. 2000 characters, no copies: under the limit, nothing to fold, 2000.
  // 5. 2000 characters and 2 copies: two equal lines stay, 2000 + 160 = 2160.
  checks: [
    { params: { text: 12000, copies: 50, limit: 8000 }, mode: 'once', metric: 8072, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { text: 12000, copies: 50, limit: 8000 }, mode: 'twice', metric: 8135, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { text: 12000, copies: 50, limit: 8000 }, mode: 'person', metric: 16000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { text: 2000, copies: 0, limit: 8000 }, mode: 'once', metric: 2000, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { text: 2000, copies: 2, limit: 8000 }, mode: 'once', metric: 2160, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
